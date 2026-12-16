'use strict';
/**
 * GeoUy — Telegram orqali kirish (telefon raqam + 5 xonali kod)
 *
 * Oqim:
 *  1) Sayt  -> POST /api/auth/telegram/start  : bir martalik "challenge" yaratiladi,
 *             foydalanuvchi t.me/<bot>?start=<token> ga yo'naltiriladi.
 *  2) Bot   -> /start <token> : "📱 Profildagi raqamni kiritish" tugmasini yuboradi.
 *  3) Bot   -> foydalanuvchi tugmani bosadi (request_contact). Bot raqam o'zinikimi
 *             (contact.user_id === from.id) ekanini tekshiradi va 5 xonali kod yuboradi.
 *  4) Sayt  -> foydalanuvchi "Raqam" va "Kod" ni kiritadi -> POST /api/auth/telegram/verify.
 *             Ikkalasi ham to'g'ri bo'lsagina sessiya beriladi.
 *
 * Xavfsizlik:
 *  - Kod faqat HMAC xesh ko'rinishida saqlanadi (ochiq matnda emas).
 *  - Kod 2 daqiqa amal qiladi, bir marta ishlatiladi.
 *  - Har bir kod uchun 5 ta urinish, undan keyin so'rov bekor qilinadi.
 *  - Challenge brauzerga cookie orqali bog'lanadi (boshqa qurilmadan tekshirib bo'lmaydi).
 *  - Faqat foydalanuvchining O'Z raqami qabul qilinadi (boshqaning kontakti rad etiladi).
 *  - Taqqoslashlar timingSafeEqual bilan.
 */

const crypto = require('crypto');

const CHALLENGE_TTL_MS = 10 * 60 * 1000; // botga o'tib raqam yuborish uchun jami vaqt
const CODE_TTL_MS = 2 * 60 * 1000;       // kod amal qilish muddati
const MAX_CODE_ATTEMPTS = 5;             // bitta kod uchun urinishlar
const MAX_CODES_PER_CHALLENGE = 3;       // bitta so'rovda nechta kod berish mumkin
const MAX_CODES_PER_CHAT_10MIN = 5;      // bitta Telegram chatga 10 daqiqada kodlar
const MAX_ACTIVE_CHALLENGES = 5000;      // xotirani to'ldirib yuborishdan himoya

const BTN_SHARE_PHONE = '📱 Profildagi raqamni kiritish';

// ---------------------------------------------------------------- yordamchilar
function normalizePhone(input) {
    const s = String(input == null ? '' : input).trim();
    if (!s || s.length > 32) return null;
    if (!/^[+\d\s()\-.]+$/.test(s)) return null;

    let digits = s.replace(/\D/g, '');
    const hasPlus = s.startsWith('+');
    if (!hasPlus && s.startsWith('00')) digits = digits.slice(2);
    // O'zbekiston: 90 123 45 67 (9 ta raqam) -> +998901234567
    if (!hasPlus && digits.length === 9) digits = '998' + digits;

    if (digits.length < 8 || digits.length > 15) return null;
    if (digits[0] === '0') return null;
    return '+' + digits;
}

function safeEqualStr(a, b) {
    const ha = crypto.createHash('sha256').update(String(a)).digest();
    const hb = crypto.createHash('sha256').update(String(b)).digest();
    return crypto.timingSafeEqual(ha, hb);
}

function escapeHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// ---------------------------------------------------------------- asosiy fabrika
/**
 * @param {object}   opts
 * @param {string}   opts.secret   - HMAC uchun maxfiy kalit (SESSION_SECRET dan hosil qilinadi)
 * @param {Function} opts.api      - async (method, body) => Telegram javobi {ok, ...}
 * @param {Function} [opts.now]    - test uchun vaqt manbai
 */
function createTelegramAuth({ secret, api, now = Date.now }) {
    const challenges = new Map();  // token -> challenge
    const chatBindings = new Map(); // chatId -> token
    const chatCodeLog = new Map();  // chatId -> [timestamp, ...]

    const hmac = (data) => crypto.createHmac('sha256', secret).update(data).digest('hex');

    function isExpired(ch) {
        return !ch || ch.expiresAt <= now();
    }

    function destroy(token) {
        const ch = challenges.get(token);
        if (ch && ch.chatId != null && chatBindings.get(ch.chatId) === token) {
            chatBindings.delete(ch.chatId);
        }
        challenges.delete(token);
    }

    function cleanup() {
        const t = now();
        for (const [token, ch] of challenges) {
            if (ch.expiresAt <= t) destroy(token);
        }
        for (const [chatId, list] of chatCodeLog) {
            const fresh = list.filter((x) => x > t - 10 * 60 * 1000);
            if (fresh.length) chatCodeLog.set(chatId, fresh);
            else chatCodeLog.delete(chatId);
        }
    }

    function browserMatches(ch, browserSecret) {
        if (!ch || typeof browserSecret !== 'string' || browserSecret.length < 16) return false;
        return safeEqualStr(hmac('browser:' + browserSecret), ch.browserHash);
    }

    // ------------------------------------------------------------ sayt tomoni
    function startChallenge() {
        if (challenges.size >= MAX_ACTIVE_CHALLENGES) cleanup();
        if (challenges.size >= MAX_ACTIVE_CHALLENGES) {
            const err = new Error('busy');
            err.code = 'busy';
            throw err;
        }
        const token = 'g' + crypto.randomBytes(16).toString('hex'); // 33 belgi, start parametri uchun mos
        const browserSecret = crypto.randomBytes(24).toString('hex');
        challenges.set(token, {
            token,
            browserHash: hmac('browser:' + browserSecret),
            state: 'waiting_bot', // waiting_bot -> waiting_contact -> code_sent
            createdAt: now(),
            expiresAt: now() + CHALLENGE_TTL_MS,
            chatId: null,
            tgUserId: null,
            tgName: '',
            tgUsername: '',
            phone: null,
            codeHash: null,
            codeExpiresAt: 0,
            attempts: 0,
            issued: 0
        });
        return { token, browserSecret, expiresInSec: Math.round(CHALLENGE_TTL_MS / 1000) };
    }

    function getStatus(token, browserSecret) {
        const ch = challenges.get(String(token || ''));
        if (!ch || isExpired(ch) || !browserMatches(ch, browserSecret)) {
            return { status: 'expired' };
        }
        const out = { status: ch.state, expiresInSec: Math.max(0, Math.ceil((ch.expiresAt - now()) / 1000)) };
        if (ch.state === 'code_sent') {
            out.codeExpiresInSec = Math.max(0, Math.ceil((ch.codeExpiresAt - now()) / 1000));
        }
        return out;
    }

    function verify(token, browserSecret, phoneRaw, codeRaw) {
        token = String(token || '');
        const ch = challenges.get(token);

        if (!ch || isExpired(ch) || !browserMatches(ch, browserSecret)) {
            if (ch && isExpired(ch)) destroy(token);
            return { ok: false, code: 'expired', error: "So'rov muddati tugagan. Qaytadan boshlang." };
        }
        if (ch.state !== 'code_sent') {
            return {
                ok: false,
                code: 'not_ready',
                error: `Avval Telegram botda «${BTN_SHARE_PHONE}» tugmasini bosing — bot sizga kod yuboradi.`
            };
        }
        if (ch.codeExpiresAt <= now()) {
            return { ok: false, code: 'code_expired', error: "Kod muddati tugagan. Botga /kod deb yozing — yangi kod yuboriladi." };
        }

        const phone = normalizePhone(phoneRaw);
        if (!phone) {
            return { ok: false, code: 'bad_input', error: "Telefon raqamni to'g'ri kiriting (masalan: +998 90 123 45 67)." };
        }
        const code = String(codeRaw == null ? '' : codeRaw).replace(/\s+/g, '');
        if (!/^\d{5}$/.test(code)) {
            return { ok: false, code: 'bad_input', error: "Kod aynan 5 ta raqamdan iborat bo'lishi kerak." };
        }

        // Ikkalasini ham doim tekshiramiz (qaysi biri xato ekanini oshkor qilmaymiz)
        const phoneOk = safeEqualStr(phone, ch.phone);
        const codeOk = safeEqualStr(hmac(`code:${ch.token}:${code}`), ch.codeHash);

        if (!(phoneOk && codeOk)) {
            ch.attempts += 1;
            if (ch.attempts >= MAX_CODE_ATTEMPTS) {
                destroy(token);
                return {
                    ok: false,
                    code: 'locked',
                    error: "5 marta xato kiritdingiz. Xavfsizlik uchun so'rov bekor qilindi. Qaytadan boshlang."
                };
            }
            return {
                ok: false,
                code: 'invalid',
                remaining: MAX_CODE_ATTEMPTS - ch.attempts,
                error: `Raqam yoki kod noto'g'ri. ${MAX_CODE_ATTEMPTS - ch.attempts} ta urinish qoldi.`
            };
        }

        const identity = {
            phone: ch.phone,
            telegramId: ch.tgUserId,
            name: ch.tgName,
            username: ch.tgUsername
        };
        destroy(token); // bir martalik
        return { ok: true, identity };
    }

    // ------------------------------------------------------------ bot tomoni
    const send = (chatId, text, extra = {}) =>
        api('sendMessage', { chat_id: chatId, text, ...extra });

    const contactKeyboard = () => ({
        reply_markup: {
            keyboard: [[{ text: BTN_SHARE_PHONE, request_contact: true }]],
            resize_keyboard: true,
            one_time_keyboard: true
        }
    });

    async function issueCode(ch, chatId) {
        const t = now();
        if (ch.issued >= MAX_CODES_PER_CHALLENGE) {
            await send(chatId, "⛔ Bu so'rov uchun kodlar limiti tugadi. Saytga qaytib, «Telegram orqali kirish» ni qaytadan bosing.", {
                reply_markup: { remove_keyboard: true }
            });
            return false;
        }
        const log = (chatCodeLog.get(chatId) || []).filter((x) => x > t - 10 * 60 * 1000);
        if (log.length >= MAX_CODES_PER_CHAT_10MIN) {
            await send(chatId, "⛔ Juda ko'p kod so'raldi. Iltimos, 10 daqiqadan keyin urinib ko'ring.");
            return false;
        }

        const code = String(crypto.randomInt(10000, 100000)); // 5 xonali: 10000..99999
        const prev = { codeHash: ch.codeHash, codeExpiresAt: ch.codeExpiresAt, attempts: ch.attempts, state: ch.state, issued: ch.issued };

        ch.codeHash = hmac(`code:${ch.token}:${code}`);
        ch.codeExpiresAt = t + CODE_TTL_MS;
        ch.attempts = 0;
        ch.issued += 1;
        ch.state = 'code_sent';

        const res = await send(
            chatId,
            `✅ Raqamingiz tasdiqlandi: ${escapeHtml(ch.phone)}\n\n` +
            `🔐 GeoUy tasdiqlash kodi: <code>${code}</code>\n\n` +
            `Saytga qaytib, «Raqam» va «Kod» maydonlariga shu raqam va kodni kiriting.\n` +
            `⏱ Kod 2 daqiqa amal qiladi.\n\n` +
            `⚠️ Bu kodni hech kimga bermang! Agar siz saytga kirmoqchi bo'lmagan bo'lsangiz, bu xabarga e'tibor bermang.`,
            { parse_mode: 'HTML', reply_markup: { remove_keyboard: true } }
        );

        if (!res || !res.ok) {
            Object.assign(ch, prev); // yuborilmadi — holatni qaytaramiz
            return false;
        }
        log.push(t);
        chatCodeLog.set(chatId, log);
        return true;
    }

    function activeChallengeForChat(chatId) {
        const token = chatBindings.get(chatId);
        const ch = token ? challenges.get(token) : null;
        if (!ch || isExpired(ch)) {
            if (token) destroy(token);
            return null;
        }
        return ch;
    }

    async function onStart(msg, token) {
        const chatId = msg.chat.id;
        const from = msg.from;
        const name = [from.first_name, from.last_name].filter(Boolean).join(' ').trim() || 'Foydalanuvchi';

        if (!token) {
            await send(chatId,
                `👋 Salom, ${name}!\n\nGeoUy saytiga kirish uchun saytdagi «Telegram orqali kirish» tugmasini bosing — u sizni shu botga qaytaradi.`);
            return;
        }

        const ch = challenges.get(token);
        if (!ch || isExpired(ch)) {
            await send(chatId, "⏳ Bu kirish so'rovining muddati tugagan. Saytga qaytib, «Telegram orqali kirish» ni qaytadan bosing.");
            return;
        }
        if (ch.chatId != null && ch.chatId !== chatId) {
            await send(chatId, "⛔ Bu so'rov boshqa Telegram hisobiga bog'langan. Saytdan yangi so'rov yarating.");
            return;
        }
        if (ch.state === 'code_sent' && ch.codeExpiresAt > now()) {
            await send(chatId, "ℹ️ Kod allaqachon yuborilgan. Uni saytga kiriting. Yangi kod kerak bo'lsa /kod deb yozing.");
            return;
        }

        ch.chatId = chatId;
        ch.tgUserId = from.id;
        ch.tgName = name;
        ch.tgUsername = from.username ? '@' + from.username : '';
        ch.state = 'waiting_contact';
        chatBindings.set(chatId, token);

        await send(
            chatId,
            `👋 Salom, ${name}! GeoUy saytiga kirish uchun pastdagi «${BTN_SHARE_PHONE}» tugmasini bosing.\n\n` +
            `Bot Telegram profilingizdagi raqamni oladi va shu raqamga 5 xonali kod yuboradi.`,
            contactKeyboard()
        );
    }

    async function onContact(msg) {
        const chatId = msg.chat.id;
        const ch = activeChallengeForChat(chatId);
        if (!ch) {
            await send(chatId, "ℹ️ Avval saytda «Telegram orqali kirish» tugmasini bosing, so'ng shu botga qayting.", {
                reply_markup: { remove_keyboard: true }
            });
            return;
        }

        const contact = msg.contact;
        // Faqat o'z raqami: boshqa odamning kontaktini ulashib bo'lmaydi
        if (!contact || contact.user_id !== msg.from.id || ch.tgUserId !== msg.from.id) {
            await send(chatId, `❌ Faqat o'zingizning raqamingizni yuboring. Pastdagi «${BTN_SHARE_PHONE}» tugmasidan foydalaning.`, contactKeyboard());
            return;
        }

        const phone = normalizePhone('+' + String(contact.phone_number || '').replace(/\D/g, ''));
        if (!phone) {
            await send(chatId, "❌ Raqamni o'qib bo'lmadi. Qaytadan urinib ko'ring.", contactKeyboard());
            return;
        }

        ch.phone = phone;
        await issueCode(ch, chatId);
    }

    async function onResend(msg) {
        const chatId = msg.chat.id;
        const ch = activeChallengeForChat(chatId);
        if (!ch) {
            await send(chatId, "ℹ️ Faol kirish so'rovi yo'q. Saytda «Telegram orqali kirish» tugmasini bosing.");
            return;
        }
        if (!ch.phone) {
            await send(chatId, `Avval «${BTN_SHARE_PHONE}» tugmasini bosing.`, contactKeyboard());
            return;
        }
        await issueCode(ch, chatId);
    }

    async function handleUpdate(update) {
        const msg = update && update.message;
        if (!msg || !msg.chat || msg.chat.type !== 'private' || !msg.from || msg.from.is_bot) return;

        if (msg.contact) return onContact(msg);

        const text = String(msg.text || '').trim();
        const m = text.match(/^\/start(?:@\w+)?(?:\s+([A-Za-z0-9_-]{1,64}))?$/);
        if (m) return onStart(msg, m[1] || '');
        if (/^\/(kod|code)(?:@\w+)?$/i.test(text)) return onResend(msg);

        const ch = activeChallengeForChat(msg.chat.id);
        if (ch && ch.state === 'waiting_contact') {
            await send(msg.chat.id, `Davom etish uchun pastdagi «${BTN_SHARE_PHONE}» tugmasini bosing.`, contactKeyboard());
        } else if (ch && ch.state === 'code_sent') {
            await send(msg.chat.id, "Kodni saytga kiriting. Yangi kod kerak bo'lsa /kod deb yozing.");
        } else {
            await send(msg.chat.id, "GeoUy saytiga kirish uchun saytdagi «Telegram orqali kirish» tugmasini bosing.");
        }
    }

    return { startChallenge, getStatus, verify, handleUpdate, cleanup, _challenges: challenges };
}

module.exports = {
    createTelegramAuth,
    normalizePhone,
    CHALLENGE_TTL_MS,
    CODE_TTL_MS,
    MAX_CODE_ATTEMPTS,
    BTN_SHARE_PHONE
};
