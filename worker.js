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
  '退订广告', '回t退订', '购买广告', '代发广告', '广告位', '推广引流',
  '百万usdt', 'usdt', '拉新活动', '拉新', '流量价格', '流量渠道',
  '月活用户的选择', '内部5折', '优惠券', '棋牌', '博彩', '跑分', '代收代付',
  '刷单', '返佣', '日赚', '兼职日结', '色情', '约炮', '裸聊', '外挂', '私服',
  '加粉', '精准粉', '接码', '跑量'
];

// 机器人菜单指令（普通用户 / 管理员分别注册）
const GUEST_COMMANDS = [
  { command: 'start', description: '开始使用 / 查看说明' },
  { command: 'help', description: '查看使用说明' },
  { command: 'about', description: '关于本机器人' }
];

const ADMIN_COMMANDS = [
  { command: 'start', description: '开始使用' },
  { command: 'help', description: '查看管理员功能与全部指令说明' },
  { command: 'about', description: '关于本机器人' },
  { command: 'block', description: '屏蔽用户：/block <UID> 或回复转发消息' },
  { command: 'unblock', description: '解除屏蔽：/unblock <UID>（不带 UID 列出全部）' },
  { command: 'checkblock', description: '检查屏蔽状态：/checkblock <UID>' },
  { command: 'listblock', description: '列出被屏蔽用户（名字/原因/时间）' },
  { command: 'listverified', description: '列出已验证用户' },
  { command: 'reverify', description: '强制重新答题：/reverify <UID>' },
  { command: 'addwhite', description: '加入白名单（免验证）：/addwhite <UID>' },
  { command: 'removewhite', description: '移出白名单：/removewhite <UID>' },
  { command: 'checkwhite', description: '检查白名单状态：/checkwhite <UID>' },
  { command: 'listwhite', description: '列出所有白名单用户' }
];

const ADMIN_HELP_TEXT = [
  '📖 管理员功能与指令说明',
  '',
  '• 直接回复转发来的消息：把内容回复给对方',
  '• /block [UID] — 屏蔽用户（也可回复对方转发消息发送）',
  '• /unblock [UID] — 解除屏蔽（不带 UID 时列出被屏蔽用户）',
  '• /checkblock [UID] — 检查指定用户是否被屏蔽',
  '• /listblock — 列出被屏蔽用户（含名字/用户名、原因、拉黑时间）',
  '• /listverified — 列出已验证用户',
  '• /reverify [UID] — 强制用户重新答题验证（同时解除屏蔽）',
  '• /addwhite [UID] — 加入白名单（免验证直接转发）',
  '• /removewhite [UID] — 移出白名单',
  '• /checkwhite [UID] — 检查白名单状态',
  '• /listwhite — 列出所有白名单用户',
  '• /help — 查看本说明',
  '• /about — 关于本机器人',
  '',
  '自动防护：广告词、未验证发媒体/外链、任何转发消息、答题错满 2 次都会自动屏蔽并通知你。'
].join('\n');

const GUEST_HELP_TEXT = [
  '📖 使用说明',
  '',
  '1. 首次发消息时，机器人会出一道北京时间数字计算题（6 选 1，最多 2 次机会）。',
  '2. 答对后即可发送消息，消息会转发给管理员；验证有效期内无需重复答题。',
  '3. 未验证前发送图片、视频、文件、外链或转发消息，会被直接屏蔽。',
  '4. 发送广告或命中广告词的消息会被自动屏蔽，不再转发。',
  '5. 被屏蔽后将无法继续发送消息。',
  '',
  '直接发送任意消息即可开始验证。'
].join('\n');

const GUEST_ABOUT_TEXT = [
  'ℹ️ 关于本机器人',
  '',
  '这是一个私聊验证转发机器人：通过简单算术验证过滤机器人和广告账号，验证通过后，你的消息会转发给管理员。',
  '',
  '发送 /help 查看使用说明。'
].join('\n');

const ADMIN_ABOUT_TEXT = 'ℹ️ 关于本机器人\n\n私聊验证与防广告转发机器人。\n发送 /help 查看全部管理员指令说明。';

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
    message.forward_origin || message.forward_from || message.forward_from_chat ||
    message.forward_date || message.forward_sender_name
  );
  const forwardFromChannel = message.forward_origin?.type === 'channel' ||
    message.forward_origin?.type === 'chat' ||
    Boolean(message.forward_from_chat);
  const content = `${message.text || ''}\n${message.caption || ''}`.toLowerCase();
  const compact = content.replace(/[\s\u200b-\u200f\u2060\ufeff]+/g, '');
  const entities = [...(message.entities || []), ...(message.caption_entities || [])];
  const hasLink = entities.some(e => e.type === 'url' || e.type === 'text_link') ||
    /(?:https?:\/\/|tg:\/\/|t\.me\/|www\.|[a-z0-9-]+\.(?:com|cn|net|org|io|cc|xyz|top|vip|me|tv|info|biz|site|online|shop|club|app|link|ru|su)(?![a-z0-9-]))/i.test(content);
  const hasMedia = Boolean(
    message.photo || message.video || message.animation || message.document ||
    message.sticker || message.voice || message.audio || message.video_note ||
    message.poll || message.location || message.contact
  );

  const matchedKeyword = SPAM_KEYWORDS.find(kw => {
    const k = kw.toLowerCase();
    return content.includes(k) || compact.includes(k);
  });
  if (matchedKeyword) {
    return { isSpam: true, reason: `命中广告词「${matchedKeyword}」` };
  }
  if (forwardFromChannel) {
    return { isSpam: true, reason: '转发频道/群组消息' };
  }
  if (isForwarded && (hasLink || hasMedia)) {
    return { isSpam: true, reason: '转发消息含外链或媒体广告' };
  }
  return { isSpam: false, isForwarded, hasMedia, hasLink };
}

function getSafeBlockReason(reason) {
  if (!reason) return '';
  if (reason.includes('广告') || reason.includes('转发') || reason.includes('渠道')) {
    return '消息包含广告/违规内容或发送了转发消息';
  }
  if (reason.includes('未验证')) return '未通过验证前发送了受限消息';
  if (reason.includes('诈骗') || reason.includes('fraud')) return '触发安全风控';
  return '触发自动防护规则';
}

async function notifyBlockedUser(chatId, reasonText) {
  try {
    const text = reasonText
      ? `🚫 你已被屏蔽，无法继续发送消息。\n原因：${reasonText}`
      : '🚫 你已被屏蔽，无法继续发送消息。';
    await sendMessage({ chat_id: chatId, text });
    await lan.put('blocknotice-' + chatId, '1', { expirationTtl: 86400 });
  } catch (err) {
    console.error('通知被屏蔽用户失败:', err);
  }
}

async function autoBlockUser(chatId, reason, message) {
  await lan.put('isblocked-' + chatId, 'true');
  await lan.delete('verified-v2-' + chatId);
  await lan.delete('verify-v2-' + chatId);
  await lan.delete('verify-attempts-v2-' + chatId);

  const user = message?.from || {};
  const tag = user.username ? `@${user.username}` : (user.first_name || '未知用户');
  await lan.put('blockinfo-' + chatId, JSON.stringify({ tag, reason, at: Date.now() }));

  // 通知被屏蔽用户（不暴露 UID）
  await notifyBlockedUser(chatId, getSafeBlockReason(reason));

  try {
    await sendMessage({
      chat_id: ADMIN_UID,
      text: `🚫 已自动拦截并拉黑广告号\nUID: ${chatId} (${tag})\n原因: ${reason}\n如需解封可发送: /unblock ${chatId}`
    });
  } catch (err) {
    console.error('通知管理员拉黑失败:', err);
  }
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
    if (url.pathname === '/registerCommands') return handleRegisterCommands();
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

function normalizeCommandText(raw) {
  return (raw || '').trim().replace(/^\/([a-zA-Z0-9_]+)@\w+/, '/$1');
}

async function onMessage(message) {
  const chatId = message.chat.id.toString();
  const isAdmin = chatId === String(ADMIN_UID);
  const text = normalizeCommandText(message.text || '');

  // 被屏蔽的普通用户发命令时提示已屏蔽（不暴露 UID）
  if (!isAdmin && /^\/(?:start|help|about)$/.test(text)) {
    if ((await lan.get('isblocked-' + chatId)) === 'true') {
      return notifyBlockedUser(chatId, '');
    }
  }

  if (text === '/start') {
    return sendMessage({
      chat_id: message.chat.id,
      text: isAdmin
        ? '你好，管理员。\n\n直接回复转发过来的消息即可回复对方；发送 /help 查看全部指令说明。'
        : '你好，这是私聊验证转发机器人。\n\n直接发送你想说的话，机器人会弹出算术验证题；答对后消息会转发给管理员。\n\n发送 /help 查看使用说明，/about 查看机器人简介。\n\nBot Created Via @bella_wechat_bot'
    });
  }

  if (text === '/help') {
    return sendMessage({
      chat_id: message.chat.id,
      text: isAdmin ? ADMIN_HELP_TEXT : GUEST_HELP_TEXT
    });
  }

  if (text === '/about') {
    return sendMessage({
      chat_id: message.chat.id,
      text: isAdmin ? ADMIN_ABOUT_TEXT : GUEST_ABOUT_TEXT
    });
  }

  // 管理员命令
  if (isAdmin) {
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
        text: ADMIN_HELP_TEXT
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
  const match = normalizeCommandText(message.text || '').match(/\/\w+\s+(\d+)/);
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

    if ((await lan.get('isblocked-' + userId)) === 'true') {
      return requestTelegram('answerCallbackQuery', makeReqBody({
        callback_query_id: callbackQuery.id,
        text: '🚫 你已被屏蔽，无法继续验证或发送消息',
        show_alert: true
      }));
    }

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
        await lan.put('blocknotice-' + userId, '1', { expirationTtl: 86400 });
        await requestTelegram('editMessageText', makeReqBody({
          chat_id: userId,
          message_id: messageId,
          text: '❌ 验证失败次数过多，已屏蔽，无法继续发送消息'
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
      if (!(await lan.get('blocknotice-' + chatId))) {
        await notifyBlockedUser(chatId, '');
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

    // 6. 已验证用户也禁止转发消息，防止通过转发广告绕过关键词检测
    if (spamCheck.isForwarded) {
      return autoBlockUser(chatId, '转发消息（防转发广告策略）', message);
    }

    // 7. 已验证且非广告 → 转发给管理员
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
  if (guestChatId === String(ADMIN_UID)) return sendMessage({ chat_id: ADMIN_UID, text: '不能屏蔽自己' });
  await lan.put('isblocked-' + guestChatId, 'true');
  await lan.delete('verified-v2-' + guestChatId);
  const user = message.reply_to_message?.from || {};
  const tag = user.username ? `@${user.username}` : (user.first_name || (await getTelegramUserTag(guestChatId)) || '未知用户');
  await lan.put('blockinfo-' + guestChatId, JSON.stringify({ tag, reason: '管理员手动屏蔽', at: Date.now() }));
  await notifyBlockedUser(guestChatId, '管理员已将你屏蔽');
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
  await lan.delete('blocknotice-' + guestChatId);
  return sendMessage({ chat_id: ADMIN_UID, text: `🔄 已重置 UID: ${guestChatId} 的验证状态，下次发消息将重新答题` });
}

async function handleUnBlock(message) {
  const guestChatId = await getTargetUserId(message);
  if (!guestChatId) return handleListBlocked(message);
  await lan.delete('isblocked-' + guestChatId);
  await lan.delete('blockinfo-' + guestChatId);
  await lan.delete('blocknotice-' + guestChatId);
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

async function registerBotCommands() {
  try {
    const adminChatId = /^-?\d+$/.test(String(ADMIN_UID)) ? Number(ADMIN_UID) : String(ADMIN_UID);
    const defaultRes = await requestTelegram('setMyCommands', makeReqBody({
      commands: GUEST_COMMANDS,
      scope: { type: 'default' }
    }));
    const adminRes = await requestTelegram('setMyCommands', makeReqBody({
      commands: ADMIN_COMMANDS,
      scope: { type: 'chat', chat_id: adminChatId }
    }));
    // 同步机器人简介（个人资料/菜单里的 About 说明）
    await requestTelegram('setMyShortDescription', makeReqBody({
      short_description: '私聊验证与防广告转发机器人：答对验证题后消息转发给管理员。'
    }));
    await requestTelegram('setMyDescription', makeReqBody({
      description: '这是一个私聊验证转发机器人：陌生人先答对算术验证题，消息才会转发给管理员；广告/转发/违规消息会自动屏蔽。'
    }));
    return { ok: Boolean(defaultRes?.ok && adminRes?.ok), defaultRes, adminRes };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

async function handleRegisterCommands() {
  try {
    const cmd = await registerBotCommands();
    return new Response(cmd.ok ? 'Ok' : JSON.stringify(cmd, null, 2), { status: cmd.ok ? 200 : 500 });
  } catch (err) {
    return new Response(JSON.stringify({ error: err.message }, null, 2), { status: 500 });
  }
}

async function registerWebhook(event, requestUrl, suffix, secret) {
  try {
    const webhookUrl = `${requestUrl.protocol}//${requestUrl.hostname}${suffix}`;
    const r = await fetch(apiUrl('setWebhook', { url: webhookUrl, secret_token: secret })).then(r => r.json());
    const cmd = await registerBotCommands();
    if ('ok' in r && r.ok && cmd.ok) return new Response('Ok');
    return new Response(JSON.stringify({ webhook: r, commands: cmd }, null, 2));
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
