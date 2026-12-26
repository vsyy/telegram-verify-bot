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
  const digits = (hh + mm).split('').map(ch => parseInt(ch, 10));

  // 为某一位生成干净的单步运算（结果保持在 0..9，且确实改变该位数字）
  function makeOp(pos) {
    const d = digits[pos];
    const label = `第 ${pos + 1} 位`;
    const ops = [];

    if (d < 9) {
      const n = Math.floor(Math.random() * (9 - d)) + 1; // d + n <= 9
      ops.push({ expr: `${label} + ${n}`, result: d + n });
    }
    if (d > 0) {
      const n = Math.floor(Math.random() * d) + 1; // d - n >= 0
      ops.push({ expr: `${label} - ${n}`, result: d - n });
    }
    if (d >= 1 && d <= 4) {
      const maxMul = Math.floor(9 / d);
      if (maxMul >= 2) {
        const mulN = Math.floor(Math.random() * (maxMul - 1)) + 2; // 2..maxMul
        ops.push({ expr: `${label} × ${mulN}`, result: d * mulN });
      }
    }
    if (d >= 2) {
      const divisors = [];
      for (let k = 2; k <= 9; k++) {
        if (d % k === 0) divisors.push(k);
      }
      if (divisors.length > 0) {
        const divN = divisors[Math.floor(Math.random() * divisors.length)];
        ops.push({ expr: `${label} ÷ ${divN}`, result: d / divN });
      }
    }

    const picked = ops[Math.floor(Math.random() * ops.length)];
    return { pos, expr: picked.expr, result: picked.result };
  }

  // 随机选两个不同位置分别做四则运算，最终拼回 4 位数字
  const positions = [0, 1, 2, 3];
  for (let i = positions.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [positions[i], positions[j]] = [positions[j], positions[i]];
  }
  const opA = makeOp(positions[0]);
  const opB = makeOp(positions[1]);
  const shownOps = Math.random() < 0.5 ? [opA, opB] : [opB, opA];

  const newDigits = [...digits];
  newDigits[opA.pos] = opA.result;
  newDigits[opB.pos] = opB.result;
  const answer = newDigits.join('');

  const question =
    `看本条消息右下角的北京时间（4 位数字，如 14:21 → 1421）：\n\n` +
    `${shownOps[0].expr}\n` +
    `${shownOps[1].expr}\n\n` +
    `（“第 X 位”从左往右数；把计算结果替换回对应位置，其余两位保持不变）\n` +
    `最终得到的 4 位数字是？`;

  return {
    question,
    answer,
    options: generateOptions(answer, digits, opA, opB)
  };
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
  await lan.put('blockinfo-' + chatId, JSON.stringify({ tag, reason, at: Date.now() }));
  return sendMessage({
    chat_id: ADMIN_UID,
    text: `🚫 已自动拦截并拉黑广告号\nUID: ${chatId} (${tag})\n原因: ${reason}\n如需解封可发送: /unblock ${chatId}`
  });
}

function formatBlockTime(ms) {
  if (!ms) return '未知';
  try {
    const parts = new Intl.DateTimeFormat('zh-CN', {
      timeZone: TIMEZONE,
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      hour12: false
    }).formatToParts(new Date(ms));
    const m = {};
    parts.forEach(p => { if (p.type !== 'literal') m[p.type] = p.value; });
    return `${m.year}-${m.month}-${m.day} ${m.hour}:${m.minute}:${m.second}`;
  } catch {
    return new Date(ms).toISOString();
  }
}

async function getTelegramUserTag(uid) {
  try {
    const res = await requestTelegram('getChat', null, { chat_id: uid });
    if (res && res.ok && res.result) {
      const r = res.result;
      const name = [r.first_name, r.last_name].filter(Boolean).join(' ');
      const uname = r.username ? `@${r.username}` : '';
      return [uname, name].filter(Boolean).join(' / ');
    }
  } catch {}
  return '';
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

async function listKvKeys(prefix) {
  const names = [];
  let cursor;
  do {
    const res = await lan.list({ prefix, ...(cursor ? { cursor } : {}) });
    for (const k of res.keys || []) names.push(k.name);
    cursor = res.list_complete ? null : res.cursor;
  } while (cursor);
  return names;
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
    if (/^\/listblock$/.test(text)) return handleListBlocked(message);
    if (/^\/listverified$/.test(text)) return handleListVerified(message);
    if (/^\/reverify(?:\s+(\d+))?$/.test(text)) return handleReverify(message);

    if (!message?.reply_to_message?.chat) {
      return sendMessage({
        chat_id: ADMIN_UID,
        text: '使用方法：回复转发的消息即可直接回复对方，或使用指令:\n' +
              '/block [UID] - 屏蔽用户\n' +
              '/unblock [UID] - 解除屏蔽\n' +
              '/checkblock [UID] - 检查屏蔽状态\n' +
              '/listblock - 列出被屏蔽用户\n' +
              '/listverified - 列出已验证用户\n' +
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
        const user = callbackQuery.from || {};
        const tag = user.username ? `@${user.username}` : (user.first_name || '未知用户');
        await lan.put('blockinfo-' + userId, JSON.stringify({ tag, reason: '验证失败次数过多', at: Date.now() }));
        await requestTelegram('editMessageText', makeReqBody({
          chat_id: userId,
          message_id: messageId,
          text: '❌ 验证失败次数过多，已屏蔽'
        }));
        await sendMessage({
          chat_id: ADMIN_UID,
          text: `🚫 用户验证失败次数过多，已自动拉黑\nUID: ${userId} (${tag})\n原因: 答题错误达到 ${MAX_VERIFY_ATTEMPTS} 次\n如需解封可发送: /unblock ${userId}`
        });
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

    // 2. 已屏蔽用户静默丢弃；如缺用户名资料则顺手补记，方便管理员识别
    if ((await lan.get('isblocked-' + chatId)) === 'true') {
      if (!(await lan.get('blockinfo-' + chatId))) {
        const u = message.from || {};
        const tag = u.username ? `@${u.username}` : (u.first_name || '');
        if (tag) {
          await lan.put('blockinfo-' + chatId, JSON.stringify({ tag, reason: '被屏蔽后再次发言', at: 0, backfilledAt: Date.now() }));
        }
      }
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
        const { question, answer, options } = generateMathProblem();
        await lan.put('verify-v2-' + chatId, answer, { expirationTtl: VERIFICATION_TTL });
        await lan.put('verify-attempts-v2-' + chatId, '0', { expirationTtl: VERIFICATION_TTL });

        const formattedOptions = options.map(opt => String(opt).padStart(4, '0'));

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

function generateOptions(correctAnswer, digits, opA, opB) {
  const options = new Set([correctAnswer]);
  const toCode = arr => arr.join('');

  const original = toCode(digits);
  if (original !== correctAnswer) options.add(original);

  // 常见错误：只做了其中一个运算
  for (const op of [opA, opB]) {
    if (options.size >= 6) break;
    const tmp = [...digits];
    tmp[op.pos] = op.result;
    const code = toCode(tmp);
    if (code !== correctAnswer) options.add(code);
  }

  // 常见错误：两个结果放反位置
  if (options.size < 6) {
    const swapped = [...digits];
    swapped[opA.pos] = opB.result;
    swapped[opB.pos] = opA.result;
    const code = toCode(swapped);
    if (code !== correctAnswer) options.add(code);
  }

  // 常见错误：某一位算错 ±1
  let guard = 0;
  while (options.size < 6 && guard++ < 100) {
    const arr = correctAnswer.split('');
    const idx = Math.floor(Math.random() * 4);
    const old = parseInt(arr[idx], 10);
    const delta = Math.random() < 0.5 ? -1 : 1;
    const next = old + delta;
    if (next < 0 || next > 9) continue;
    arr[idx] = String(next);
    options.add(arr.join(''));
  }

  // 兜底随机 4 位数字
  while (options.size < 6) {
    options.add(String(Math.floor(Math.random() * 10000)).padStart(4, '0'));
  }

  const arr = [...options];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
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
  const user = message.reply_to_message?.from || {};
  const tag = user.username ? `@${user.username}` : (user.first_name || (await getTelegramUserTag(guestChatId)) || '未知用户');
  await lan.put('blockinfo-' + guestChatId, JSON.stringify({ tag, reason: '管理员手动屏蔽', at: Date.now() }));
  return sendMessage({ chat_id: ADMIN_UID, text: `✅ UID: ${guestChatId} 屏蔽成功` });
}

async function handleReverify(message) {
  const guestChatId = await getTargetUserId(message);
  if (!guestChatId) return handleListVerified(message);
  await lan.delete('verified-v2-' + guestChatId);
  await lan.delete('verified-' + guestChatId);
  await lan.delete('verify-v2-' + guestChatId);
  await lan.delete('verify-attempts-v2-' + guestChatId);
  await lan.delete('isblocked-' + guestChatId);
  await lan.delete('blockinfo-' + guestChatId);
  return sendMessage({ chat_id: ADMIN_UID, text: `🔄 已重置 UID: ${guestChatId} 的验证状态，下次发消息将重新答题` });
}

async function handleUnBlock(message) {
  const guestChatId = await getTargetUserId(message);
  if (!guestChatId) return handleListBlocked(message);
  await lan.delete('isblocked-' + guestChatId);
  await lan.delete('blockinfo-' + guestChatId);
  return sendMessage({ chat_id: ADMIN_UID, text: `✅ UID: ${guestChatId} 解除屏蔽成功` });
}

async function handleListBlocked(message) {
  const ids = (await listKvKeys('isblocked-')).map(k => k.slice('isblocked-'.length));
  if (ids.length === 0) return sendMessage({ chat_id: ADMIN_UID, text: '📋 当前没有被屏蔽用户' });
  const lines = [];
  for (const id of ids) {
    let tag = '';
    let reason = '';
    let at = 0;
    let backfilledAt = 0;
    const raw = await lan.get('blockinfo-' + id);
    if (raw) {
      try {
        const info = JSON.parse(raw);
        if (info.tag) tag = info.tag;
        if (info.reason) reason = info.reason;
        if (info.at) at = info.at;
        if (info.backfilledAt) backfilledAt = info.backfilledAt;
      } catch {}
    }
    if (!tag) {
      tag = await getTelegramUserTag(id);
      if (tag) {
        await lan.put('blockinfo-' + id, JSON.stringify({ tag, reason: reason || '历史拉黑', at: at || Date.now(), backfilledAt: Date.now() }));
      }
    }
    const timeLabel = at
      ? `拉黑时间 ${formatBlockTime(at)}`
      : (backfilledAt ? `拉黑时间未记录（旧版，资料补记于 ${formatBlockTime(backfilledAt)}）` : '拉黑时间未记录（旧版）');
    const desc = `${tag || '名字未知'}${reason ? ' | ' + reason : ''} | ${timeLabel}`;
    lines.push(`${id}  ${desc}`);
  }
  return sendMessage({
    chat_id: ADMIN_UID,
    text: `🚫 被屏蔽用户列表 (共 ${ids.length} 个):\n${lines.join('\n')}\n\n解封: /unblock <UID>\n重置验证并解封: /reverify <UID>`
  });
}

async function handleListVerified(message) {
  const allVerified = await listKvKeys('verified-');
  const v2ids = allVerified.filter(k => k.startsWith('verified-v2-')).map(k => k.slice('verified-v2-'.length));
  const legacyIds = allVerified.filter(k => !k.startsWith('verified-v2-')).map(k => k.slice('verified-'.length));
  if (v2ids.length === 0 && legacyIds.length === 0) {
    return sendMessage({ chat_id: ADMIN_UID, text: '📋 当前没有已验证用户' });
  }
  let text = `✅ 已验证用户列表 (共 ${v2ids.length} 个):\n${v2ids.join('\n') || '无'}`;
  if (legacyIds.length > 0) {
    text += `\n\n旧版已验证(新版需重验):\n${legacyIds.join('\n')}`;
  }
  text += '\n\n重置重答: /reverify <UID>';
  return sendMessage({ chat_id: ADMIN_UID, text });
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
