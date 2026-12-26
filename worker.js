/**
 * Telegram Verify Bot (Cloudflare Worker + KV `lan`)
 * - Server-side KV verification (no answer leaked in callback_data)
 * - Max 2 attempts before auto-block
 * - Auto-blocks forwarded ads, media/link spam before verification, and spam keywords
 * - Preserves full admin whitelist & /block /unblock /checkblock commands
 */

let TOKEN, WEBHOOK, SECRET, ADMIN_UID, lan, TIMEZONE;

const NOTIFY_INTERVAL = 24 * 3600 * 1000;
const fraudDb = 'https://raw.githubusercontent.com/Squarelan/telegram-verify-bot/main/data/fraud.db';
const notificationUrl = 'https://raw.githubusercontent.com/Squarelan/telegram-verify-bot/main/data/notification.txt';
const enable_notification = false;

const MAX_VERIFY_ATTEMPTS = 2;   // 6选1最多2次机会，超限自动拉黑
const VERIFICATION_TTL = 300;    // 验证码5分钟过期
const VERIFIED_TTL = 259200;     // 验证通过3天有效
const VERIFY_ADD_VALUE_MIN = 1;
const VERIFY_ADD_VALUE_MAX = 9;

// 高危广告关键词（命中即自动拉黑，可按需增删）
const SPAM_KEYWORDS = [
  '退订广告', '购买广告', '百万usdt', '拉新活动', '流量价格',
  '月活用户的选择', '内部5折', '优惠券', '代发广告', '棋牌', '博彩', '跑分', '代收代付'
];

function initConfig(env) {
  TOKEN = env.BOT_TOKEN;
  SECRET = env.BOT_SECRET;
  ADMIN_UID = env.ADMIN_UID;
  WEBHOOK = '/endpoint';
  lan = env.lan;
  TIMEZONE = env.TIMEZONE || 'Asia/Shanghai';

  if (!TOKEN || !SECRET || !ADMIN_UID) {
    throw new Error('❌ 环境变量未配置: BOT_TOKEN, BOT_SECRET, ADMIN_UID');
  }
}

function generateMathProblem() {
  const formatter = new Intl.DateTimeFormat('en-US', {
    timeZone: TIMEZONE,
    hour: '2-digit',
    minute: '2-digit',
    hour12: false
  });
  const parts = formatter.formatToParts(new Date());
  const timeObj = {};
  parts.forEach(part => {
    if (part.type !== 'literal') timeObj[part.type] = part.value;
  });

  const hh = timeObj.hour === '24' ? '00' : timeObj.hour;
  const mm = timeObj.minute;
  const timeDigits = hh + mm;

  // 优先选非 0 位，避免乘除退化为 0
  const nonZeroIdx = [0, 1, 2, 3].filter(i => timeDigits[i] !== '0');
  const pos = nonZeroIdx.length > 0
    ? nonZeroIdx[Math.floor(Math.random() * nonZeroIdx.length)]
    : Math.floor(Math.random() * 4);
  const d = parseInt(timeDigits[pos], 10);
  const label = `第 ${pos + 1} 位`;

  // 收集当前数字可用的干净整数四则运算（结果恒为 0..99 整数）
  const candidates = [];

  // + 加法
  const addN = Math.floor(Math.random() * 25) + 5; // 5..29
  candidates.push({ expr: `${label} + ${addN}`, ans: d + addN });

  // - 减法（确保结果非负）
  const subBase = Math.floor(Math.random() * 15) + 12; // 12..26
  candidates.push({ expr: `${subBase} - ${label}`, ans: subBase - d });
  if (d >= 3) {
    const subN = Math.floor(Math.random() * (d - 1)) + 1;
    candidates.push({ expr: `${label} - ${subN}`, ans: d - subN });
  }

  // × 乘法
  if (d >= 1) {
    const mulN = Math.floor(Math.random() * 8) + 2; // 2..9
    candidates.push({ expr: `${label} × ${mulN}`, ans: d * mulN });
  }

  // ÷ 整除（仅当存在真整除因子时）
  const divisors = [2, 3, 4].filter(k => d >= k && d % k === 0);
  if (divisors.length > 0) {
    const divN = divisors[Math.floor(Math.random() * divisors.length)];
    candidates.push({ expr: `${label} ÷ ${divN}`, ans: d / divN });
  }

  const picked = candidates[Math.floor(Math.random() * candidates.length)];
  const answer = String(picked.ans);
  const question =
    `看本条消息右下角的北京时间（4位数字，如 14:21 → 1421）：\n\n` +
    `${picked.expr} = ?\n\n` +
    `请点击下方的正确答案：`;

  return { question, answer };
}

/**
 * 广告特征检测（同时检查 text 与图文 caption、转发来源、外链）
 */
function detectSpamAd(message) {
  const isForwarded = Boolean(
    message.forward_origin || message.forward_from || message.forward_from_chat || message.forward_date
  );
  const content = `${message.text || ''}\n${message.caption || ''}`.toLowerCase();
  const entities = [...(message.entities || []), ...(message.caption_entities || [])];
  const hasLink = entities.some(e => e.type === 'url' || e.type === 'text_link') || /https?:\/\/|t\.me\//i.test(content);
  const hasMedia = Boolean(message.photo || message.video || message.animation || message.document);

  const matchedKeyword = SPAM_KEYWORDS.find(kw => content.includes(kw.toLowerCase()));
  if (matchedKeyword) {
    return { isSpam: true, reason: `命中广告词「${matchedKeyword}」` };
  }
  if (isForwarded && (hasLink || hasMedia)) {
    return { isSpam: true, reason: '转发消息含外链或媒体广告' };
  }
  return { isSpam: false, isForwarded, hasMedia, hasLink };
}

async function autoBlockUser(chatId, reason, message) {
  await lan.put('isblocked-' + chatId, 'true');
  await lan.delete('verified-v2-' + chatId);
  await lan.delete('verify-v2-' + chatId);
  await lan.delete('verify-attempts-v2-' + chatId);

  const user = message?.from || {};
  const tag = user.username ? `@${user.username}` : (user.first_name || '未知用户');
  return sendMessage({
    chat_id: ADMIN_UID,
    text: `🚫 已自动拦截并拉黑广告号\nUID: ${chatId} (${tag})\n原因: ${reason}\n如需解封可发送: /unblock ${chatId}`
  });
}

function apiUrl(methodName, params = null) {
  const query = params ? '?' + new URLSearchParams(params).toString() : '';
  return `https://api.telegram.org/bot${TOKEN}/${methodName}${query}`;
}

function requestTelegram(methodName, body, params = null) {
  return fetch(apiUrl(methodName, params), body).then(r => r.json());
}

function makeReqBody(body) {
  return {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body)
  };
}

function sendMessage(msg = {}) { return requestTelegram('sendMessage', makeReqBody(msg)); }
function copyMessage(msg = {}) { return requestTelegram('copyMessage', makeReqBody(msg)); }
function forwardMessage(msg) { return requestTelegram('forwardMessage', makeReqBody(msg)); }

export default {
  async fetch(request, env, ctx) {
    initConfig(env);
    const url = new URL(request.url);

    if (url.pathname === WEBHOOK) return handleWebhook(request);
    if (url.pathname === '/registerWebhook') return registerWebhook(request, url, WEBHOOK, SECRET);
    if (url.pathname === '/unRegisterWebhook') return unRegisterWebhook(request);
    return new Response('No handler for this request', { status: 404 });
  }
};

async function handleWebhook(request) {
  if (request.headers.get('X-Telegram-Bot-Api-Secret-Token') !== SECRET) {
    return new Response('Unauthorized', { status: 403 });
  }
  try {
    const update = await request.json();
    await onUpdate(update);
    return new Response('Ok');
  } catch (err) {
    console.error('❌ 处理 Webhook 错误:', err);
    return new Response('Error: ' + err.message, { status: 500 });
  }
}

async function isWhitelisted(userId) {
  return (await lan.get('whitelist-' + userId.toString())) === 'true';
}

async function onMessage(message) {
  const text = message.text || '';

  if (text === '/start') {
    return sendMessage({
      chat_id: message.chat.id,
      text: '你好，这是我的聊天机器人，请通过验证后和我聊天，聊天消息会转发给我。\n\nBot Created Via @bella_wechat_bot'
    });
  }

  // 管理员命令
  if (message.chat.id.toString() === ADMIN_UID) {
    if (/^\/addwhite(?:\s+(\d+))?$/.test(text)) return handleAddWhitelist(message);
    if (/^\/removewhite(?:\s+(\d+))?$/.test(text)) return handleRemoveWhitelist(message);
    if (/^\/checkwhite(?:\s+(\d+))?$/.test(text)) return handleCheckWhitelist(message);
    if (/^\/listwhite$/.test(text)) return handleListWhitelist(message);
    if (/^\/block(?:\s+(\d+))?$/.test(text)) return handleBlock(message);
    if (/^\/unblock(?:\s+(\d+))?$/.test(text)) return handleUnBlock(message);
    if (/^\/checkblock(?:\s+(\d+))?$/.test(text)) return checkBlock(message);
    if (/^\/reverify(?:\s+(\d+))?$/.test(text)) return handleReverify(message);

    if (!message?.reply_to_message?.chat) {
      return sendMessage({
        chat_id: ADMIN_UID,
        text: '使用方法：回复转发的消息即可直接回复对方，或使用指令:\n' +
              '/block [UID] - 屏蔽用户\n' +
              '/unblock [UID] - 解除屏蔽\n' +
              '/checkblock [UID] - 检查屏蔽状态\n' +
              '/reverify [UID] - 强制用户重新答题验证\n' +
              '/addwhite [UID] - 添加到白名单\n' +
              '/removewhite [UID] - 从白名单移除\n' +
              '/checkwhite [UID] - 检查白名单状态\n' +
              '/listwhite - 列出所有白名单用户'
      });
    }

    const guestChatId = await lan.get('msg-map-' + message.reply_to_message.message_id);
    if (!guestChatId) return;
    return copyMessage({
      chat_id: guestChatId,
      from_chat_id: message.chat.id,
      message_id: message.message_id
    });
  }

  return handleGuestMessage(message);
}

async function getTargetUserId(message) {
  const match = (message.text || '').match(/\/\w+\s+(\d+)/);
  if (match) return match[1];
  if (message.reply_to_message) {
    return await lan.get('msg-map-' + message.reply_to_message.message_id);
  }
  return null;
}

async function handleAddWhitelist(message) {
  const guestChatId = await getTargetUserId(message);
  if (!guestChatId) return sendMessage({ chat_id: ADMIN_UID, text: '❌ 用法: /addwhite <UID> 或回复转发消息' });

  await lan.put('whitelist-' + guestChatId, 'true');
  let whitelistData = (await lan.get('whitelist-data')) || '';
  const arr = whitelistData ? whitelistData.split(',').filter(Boolean) : [];
  if (!arr.includes(guestChatId)) {
    arr.push(guestChatId);
    await lan.put('whitelist-data', arr.join(','));
  }
  return sendMessage({ chat_id: ADMIN_UID, text: `✅ UID: ${guestChatId} 已添加到白名单` });
}

async function handleRemoveWhitelist(message) {
  const guestChatId = await getTargetUserId(message);
  if (!guestChatId) return sendMessage({ chat_id: ADMIN_UID, text: '❌ 用法: /removewhite <UID> 或回复转发消息' });

  await lan.delete('whitelist-' + guestChatId);
  let whitelistData = (await lan.get('whitelist-data')) || '';
  const arr = whitelistData.split(',').filter(v => v && v !== guestChatId);
  await lan.put('whitelist-data', arr.join(','));
  return sendMessage({ chat_id: ADMIN_UID, text: `✅ UID: ${guestChatId} 已从白名单移除` });
}

async function handleCheckWhitelist(message) {
  const guestChatId = await getTargetUserId(message);
  if (!guestChatId) return sendMessage({ chat_id: ADMIN_UID, text: '❌ 用法: /checkwhite <UID> 或回复转发消息' });
  const isWhite = await lan.get('whitelist-' + guestChatId);
  return sendMessage({ chat_id: ADMIN_UID, text: `UID: ${guestChatId} ${isWhite === 'true' ? '✅ 在白名单中' : '❌ 不在白名单中'}` });
}

async function handleListWhitelist(message) {
  const whitelistData = (await lan.get('whitelist-data')) || '';
  const arr = whitelistData ? whitelistData.split(',').filter(Boolean) : [];
  if (arr.length === 0) return sendMessage({ chat_id: ADMIN_UID, text: '📋 白名单为空' });
  return sendMessage({ chat_id: ADMIN_UID, text: `📋 白名单用户列表 (共 ${arr.length} 个):\n${arr.join('\n')}` });
}

/**
 * 处理按钮点击：彻底从 KV 校验答案，不再信任 callback_data
 */
async function onCallbackQuery(callbackQuery) {
  try {
    const userId = callbackQuery.from.id.toString();
    const data = callbackQuery.data || '';
    const messageId = callbackQuery.message.message_id;

    if (!data.startsWith('verify_')) return;

    if ((await lan.get('isblocked-' + userId)) === 'true') return;

    const userAnswer = data.slice('verify_'.length);
    const correctAnswer = await lan.get('verify-v2-' + userId);

    if (!correctAnswer) {
      return requestTelegram('answerCallbackQuery', makeReqBody({
        callback_query_id: callbackQuery.id,
        text: '⏱️ 验证码已过期，请重新发送消息获取新题目',
        show_alert: true
      }));
    }

    if (userAnswer === correctAnswer) {
      await lan.put('verified-v2-' + userId, 'true', { expirationTtl: VERIFIED_TTL });
      await lan.delete('verify-v2-' + userId);
      await lan.delete('verify-attempts-v2-' + userId);

      await requestTelegram('editMessageText', makeReqBody({
        chat_id: userId,
        message_id: messageId,
        text: '✅ 验证成功，你现在可以发送消息了！'
      }));
    } else {
      const attempts = parseInt((await lan.get('verify-attempts-v2-' + userId)) || '0', 10) + 1;

      if (attempts >= MAX_VERIFY_ATTEMPTS) {
        await lan.delete('verify-v2-' + userId);
        await lan.delete('verify-attempts-v2-' + userId);
        await lan.put('isblocked-' + userId, 'true');
        await requestTelegram('editMessageText', makeReqBody({
          chat_id: userId,
          message_id: messageId,
          text: '❌ 验证失败次数过多，已屏蔽'
        }));
      } else {
        await lan.put('verify-attempts-v2-' + userId, attempts.toString(), { expirationTtl: VERIFICATION_TTL });
        await requestTelegram('answerCallbackQuery', makeReqBody({
          callback_query_id: callbackQuery.id,
          text: `❌ 回答错误 (${attempts}/${MAX_VERIFY_ATTEMPTS})，请仔细计算后再试`,
          show_alert: true
        }));
      }
    }
  } catch (err) {
    console.error('处理回调查询错误:', err);
  }
}

async function onUpdate(update) {
  try {
    if ('message' in update) await onMessage(update.message);
    if ('callback_query' in update) await onCallbackQuery(update.callback_query);
  } catch (err) {
    console.error('处理更新错误:', err);
  }
}

async function handleGuestMessage(message) {
  try {
    const chatId = message.chat.id.toString();

    // 1. 白名单用户直接放行
    if (await isWhitelisted(chatId)) {
      const forwardReq = await forwardMessage({
        chat_id: ADMIN_UID,
        from_chat_id: message.chat.id,
        message_id: message.message_id
      });
      if (forwardReq.ok) {
        await lan.put('msg-map-' + forwardReq.result.message_id, chatId);
        return handleNotify(message, chatId);
      }
      return;
    }

    // 2. 已屏蔽用户静默丢弃
    if ((await lan.get('isblocked-' + chatId)) === 'true') {
      return;
    }

    // 3. 广告特征检测（命中直接自动拉黑）
    const spamCheck = detectSpamAd(message);
    if (spamCheck.isSpam) {
      return autoBlockUser(chatId, spamCheck.reason, message);
    }

    // 4. 未验证用户检查（v2 键名会让所有旧版通过者自动失效重验）
    const verified = await lan.get('verified-v2-' + chatId);
    if (!verified) {
      if (spamCheck.isForwarded || spamCheck.hasMedia || spamCheck.hasLink) {
        return autoBlockUser(chatId, '未验证直接发送转发/媒体/外链消息', message);
      }

      const expected = await lan.get('verify-v2-' + chatId);
      if (!expected) {
        const { question, answer } = generateMathProblem();
        await lan.put('verify-v2-' + chatId, answer, { expirationTtl: VERIFICATION_TTL });
        await lan.put('verify-attempts-v2-' + chatId, '0', { expirationTtl: VERIFICATION_TTL });

        const options = generateOptions(parseInt(answer, 10));
        const formattedOptions = options.map(opt => String(opt));

        const keyboard = {
          inline_keyboard: [
            [
              { text: formattedOptions[0], callback_data: `verify_${formattedOptions[0]}` },
              { text: formattedOptions[1], callback_data: `verify_${formattedOptions[1]}` },
              { text: formattedOptions[2], callback_data: `verify_${formattedOptions[2]}` }
            ],
            [
              { text: formattedOptions[3], callback_data: `verify_${formattedOptions[3]}` },
              { text: formattedOptions[4], callback_data: `verify_${formattedOptions[4]}` },
              { text: formattedOptions[5], callback_data: `verify_${formattedOptions[5]}` }
            ]
          ]
        };

        return sendMessage({
          chat_id: chatId,
          text: `🔐 请回答以下问题以验证你不是机器人（最多 ${MAX_VERIFY_ATTEMPTS} 次机会）：\n\n${question}`,
          reply_markup: keyboard
        });
      } else {
        return sendMessage({ chat_id: chatId, text: '请点击上面的按钮选择答案' });
      }
    }

    // 5. 诈骗库检查
    if (await isFraud(chatId)) {
      return autoBlockUser(chatId, '命中 fraud.db 诈骗黑名单', message);
    }

    // 6. 已验证且非广告 → 转发给管理员
    const forwardReq = await forwardMessage({
      chat_id: ADMIN_UID,
      from_chat_id: message.chat.id,
      message_id: message.message_id
    });

    if (forwardReq.ok) {
      await lan.put('msg-map-' + forwardReq.result.message_id, chatId);
      return handleNotify(message, chatId);
    }
  } catch (err) {
    console.error('处理客户消息错误:', err);
  }
}

function generateOptions(correctAnswer) {
  const options = [correctAnswer];
  const minVal = Math.max(0, correctAnswer - 12);
  const maxVal = Math.max(minVal + 15, Math.min(99, correctAnswer + 12));
  while (options.length < 6) {
    const wrongAnswer = Math.floor(Math.random() * (maxVal - minVal + 1)) + minVal;
    if (wrongAnswer !== correctAnswer && !options.includes(wrongAnswer)) {
      options.push(wrongAnswer);
    }
  }
  return options.sort(() => Math.random() - 0.5);
}

async function handleNotify(message, chatId) {
  try {
    if (enable_notification) {
      const lastMsgTime = parseInt((await lan.get('lastmsg-' + chatId)) || '0', 10);
      if (!lastMsgTime || Date.now() - lastMsgTime > NOTIFY_INTERVAL) {
        await lan.put('lastmsg-' + chatId, Date.now().toString());
        const notification = await fetch(notificationUrl).then(r => r.text());
        return sendMessage({ chat_id: ADMIN_UID, text: notification });
      }
    }
  } catch (err) {
    console.error('处理通知错误:', err);
  }
}

async function handleBlock(message) {
  const guestChatId = await getTargetUserId(message);
  if (!guestChatId) return sendMessage({ chat_id: ADMIN_UID, text: '❌ 用法: /block <UID> 或回复转发消息' });
  if (guestChatId === ADMIN_UID) return sendMessage({ chat_id: ADMIN_UID, text: '不能屏蔽自己' });
  await lan.put('isblocked-' + guestChatId, 'true');
  await lan.delete('verified-v2-' + guestChatId);
  return sendMessage({ chat_id: ADMIN_UID, text: `✅ UID: ${guestChatId} 屏蔽成功` });
}

async function handleReverify(message) {
  const guestChatId = await getTargetUserId(message);
  if (!guestChatId) return sendMessage({ chat_id: ADMIN_UID, text: '❌ 用法: /reverify <UID> 或回复转发消息' });
  await lan.delete('verified-v2-' + guestChatId);
  await lan.delete('verify-v2-' + guestChatId);
  await lan.delete('verify-attempts-v2-' + guestChatId);
  await lan.delete('isblocked-' + guestChatId);
  return sendMessage({ chat_id: ADMIN_UID, text: `🔄 已重置 UID: ${guestChatId} 的验证状态，下次发消息将重新答题` });
}

async function handleUnBlock(message) {
  const guestChatId = await getTargetUserId(message);
  if (!guestChatId) return sendMessage({ chat_id: ADMIN_UID, text: '❌ 用法: /unblock <UID> 或回复转发消息' });
  await lan.delete('isblocked-' + guestChatId);
  return sendMessage({ chat_id: ADMIN_UID, text: `✅ UID: ${guestChatId} 解除屏蔽成功` });
}

async function checkBlock(message) {
  const guestChatId = await getTargetUserId(message);
  if (!guestChatId) return sendMessage({ chat_id: ADMIN_UID, text: '❌ 用法: /checkblock <UID> 或回复转发消息' });
  const blocked = await lan.get('isblocked-' + guestChatId);
  return sendMessage({ chat_id: ADMIN_UID, text: `UID: ${guestChatId} ${blocked === 'true' ? '🚫 已被屏蔽' : '✅ 未被屏蔽'}` });
}

async function isFraud(id) {
  try {
    const db = await fetch(fraudDb).then(r => r.text());
    return db.split('\n').some(v => v.trim() === id.toString());
  } catch {
    return false;
  }
}

async function registerWebhook(event, requestUrl, suffix, secret) {
  try {
    const webhookUrl = `${requestUrl.protocol}//${requestUrl.hostname}${suffix}`;
    const r = await fetch(apiUrl('setWebhook', { url: webhookUrl, secret_token: secret })).then(r => r.json());
    return new Response('ok' in r && r.ok ? 'Ok' : JSON.stringify(r, null, 2));
  } catch (err) {
    return new Response(JSON.stringify({ error: err.message }, null, 2), { status: 500 });
  }
}

async function unRegisterWebhook() {
  try {
    const r = await fetch(apiUrl('setWebhook', { url: '' })).then(r => r.json());
    return new Response('ok' in r && r.ok ? 'Ok' : JSON.stringify(r, null, 2));
  } catch (err) {
    return new Response(JSON.stringify({ error: err.message }, null, 2), { status: 500 });
  }
}
