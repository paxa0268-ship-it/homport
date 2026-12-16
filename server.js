'use strict';
require('dotenv').config();

const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { createTelegramAuth, CHALLENGE_TTL_MS } = require('./telegramAuth');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// Render.com (Cloudflare + Render proksi) ortida haqiqiy HTTPS va IP ni olish.
// Kerak bo'lsa TRUST_PROXY env bilan o'zgartiriladi (masalan 2).
const TRUST_PROXY = process.env.TRUST_PROXY || '1';
app.set('trust proxy', /^\d+$/.test(TRUST_PROXY) ? Number(TRUST_PROXY) : TRUST_PROXY === 'true');
app.disable('x-powered-by');

// ------------------------------------------------------------------ SOZLAMALAR
let SESSION_SECRET = (process.env.SESSION_SECRET || '').trim();
if (SESSION_SECRET.length < 32) {
    if (IS_PROD) {
        console.warn("[Xavfsizlik] SESSION_SECRET yo'q yoki 32 belgidan qisqa! Vaqtinchalik tasodifiy kalit ishlatiladi — " +
            "server qayta ishga tushganda hamma sessiyalar o'chadi. Render > Environment ga uzun SESSION_SECRET qo'shing.");
    }
    SESSION_SECRET = crypto.randomBytes(32).toString('hex');
}
const GOOGLE_CLIENT_ID = (process.env.GOOGLE_CLIENT_ID || '').trim();
const TELEGRAM_BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
let TELEGRAM_BOT_USERNAME = (process.env.TELEGRAM_BOT_USERNAME || '').replace(/^@/, '').trim();

// Render o'zi RENDER_EXTERNAL_URL ni beradi (https://xxx.onrender.com)
const PUBLIC_URL = (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || '').trim().replace(/\/+$/, '');
const FORCE_POLLING = process.env.TELEGRAM_USE_POLLING === '1';

const SESSION_COOKIE_NAME = 'geouy_session';
const TG_COOKIE_NAME = 'geouy_tg';
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 soat
const MAX_AUTH_ATTEMPTS = 5;
const LOCKOUT_MS = 60 * 1000; // 60 soniya

// ------------------------------------------------------------------ XAVFSIZLIK SARLAVHALARI
app.use(helmet({
    contentSecurityPolicy: {
        useDefaults: false,
        directives: {
            'default-src': ["'self'"],
            // Tailwind CDN, Leaflet, Google Sign-In ishlashi uchun kerakli manbalar
            'script-src': ["'self'", "'unsafe-inline'", "'unsafe-eval'",
                'https://cdn.tailwindcss.com', 'https://unpkg.com', 'https://accounts.google.com', 'https://cdnjs.cloudflare.com'],
            'script-src-attr': ["'unsafe-inline'"],
            'style-src': ["'self'", "'unsafe-inline'",
                'https://fonts.googleapis.com', 'https://unpkg.com', 'https://cdnjs.cloudflare.com', 'https://accounts.google.com'],
            'font-src': ["'self'", 'data:', 'https://fonts.gstatic.com', 'https://cdnjs.cloudflare.com'],
            'img-src': ["'self'", 'data:', 'blob:', 'https:'],
            'connect-src': ["'self'", 'https://accounts.google.com'],
            'frame-src': ['https://accounts.google.com'],
            'object-src': ["'none'"],
            'base-uri': ["'self'"],
            'form-action': ["'self'"],
            'frame-ancestors': ["'self'"]
        }
    },
    crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' }
}));

// Telegram webhook JSON uchun ham shu parser ishlaydi
app.use(express.json({ limit: '100kb' }));
app.use(cookieParser());

// API javoblari hech qachon keshlanmasin
app.use('/api', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
});

// CSRF himoyasi: o'zgartiruvchi so'rovlar faqat shu saytning o'zidan kelishi kerak
app.use('/api', (req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    const origin = req.get('origin');
    if (origin) {
        let ok = false;
        try { ok = new URL(origin).host === req.get('host'); } catch (e) { ok = false; }
        if (!ok) return res.status(403).json({ error: "Ruxsat etilmagan manba (Origin)." });
    }
    const hasBody = Number(req.get('content-length') || 0) > 0 || Boolean(req.get('transfer-encoding'));
    if (hasBody && !req.is('application/json')) {
        return res.status(415).json({ error: "Content-Type application/json bo'lishi kerak." });
    }
    next();
});

// ------------------------------------------------------------------ MA'LUMOTLAR BAZASI (JSON FAYL)
// Render Disk ulangan bo'lsa DATA_DIR=/var/data qilib qo'ying, aks holda ma'lumot qayta deploy'da o'chadi.
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');

function ensureDb() {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    if (!fs.existsSync(DB_PATH)) {
        fs.writeFileSync(DB_PATH, JSON.stringify({ users: [], properties: [] }, null, 2), 'utf8');
    }
}

function readDb() {
    ensureDb();
    try {
        const parsed = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
        return {
            users: Array.isArray(parsed.users) ? parsed.users : [],
            properties: Array.isArray(parsed.properties) ? parsed.properties : []
        };
    } catch (e) {
        return { users: [], properties: [] };
    }
}

function writeDb(db) {
    ensureDb();
    const tmpPath = `${DB_PATH}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(db, null, 2), 'utf8');
    fs.renameSync(tmpPath, DB_PATH);
}

// ------------------------------------------------------------------ PAROL XESHLASH VA SESSIYA IMZOLASH
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
    const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
    return { salt, hash: derived };
}

function verifyPassword(password, salt, expectedHash) {
    try {
        const derived = crypto.scryptSync(String(password), salt, 64);
        const expected = Buffer.from(expectedHash, 'hex');
        if (derived.length !== expected.length) return false;
        return crypto.timingSafeEqual(derived, expected);
    } catch (e) {
        return false;
    }
}

function signSessionToken(payloadObj) {
    const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payloadB64).digest('base64url');
    return `${payloadB64}.${sig}`;
}

function verifySessionToken(token) {
    if (!token || typeof token !== 'string' || !token.includes('.')) return null;
    const [payloadB64, sig] = token.split('.');
    if (!payloadB64 || !sig) return null;
    const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payloadB64).digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
    try {
        const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
        if (!payload || !payload.expiresAt || payload.expiresAt <= Date.now()) return null;
        return payload;
    } catch (e) {
        return null;
    }
}

function setSessionCookie(res, user, providerOverride) {
    const issuedAt = Date.now();
    const expiresAt = issuedAt + SESSION_TTL_MS;
    const sessionObj = {
        id: user.id,
        name: user.name,
        contact: user.contact,
        picture: user.picture || '',
        provider: providerOverride || user.provider || 'password',
        issuedAt,
        expiresAt
    };
    res.cookie(SESSION_COOKIE_NAME, signSessionToken(sessionObj), {
        httpOnly: true,
        secure: IS_PROD,
        sameSite: 'lax',
        maxAge: SESSION_TTL_MS,
        path: '/'
    });
    return sessionObj;
}

// ------------------------------------------------------------------ BRUTE-FORCE / RATE LIMITING
const attemptMap = new Map();

function getClientKey(req, extra = '') {
    return `${req.ip || 'unknown'}:${String(extra).toLowerCase()}`;
}

function isRateLimited(key) {
    const rec = attemptMap.get(key);
    if (!rec) return 0;
    if (rec.lockedUntil && rec.lockedUntil > Date.now()) {
        return Math.ceil((rec.lockedUntil - Date.now()) / 1000);
    }
    if (rec.lockedUntil && rec.lockedUntil <= Date.now()) attemptMap.delete(key);
    return 0;
}

function recordFailedAttempt(key) {
    const rec = attemptMap.get(key) || { attempts: 0, lockedUntil: 0 };
    rec.attempts += 1;
    if (rec.attempts >= MAX_AUTH_ATTEMPTS) {
        rec.attempts = 0;
        rec.lockedUntil = Date.now() + LOCKOUT_MS;
        attemptMap.set(key, rec);
        return { locked: true, remainingAttempts: 0 };
    }
    attemptMap.set(key, rec);
    return { locked: false, remainingAttempts: MAX_AUTH_ATTEMPTS - rec.attempts };
}

function clearAttempts(key) {
    attemptMap.delete(key);
}

// IP bo'yicha umumiy tezlik cheklovi (flood himoyasi)
function makeLimiter(name, windowMs, max) {
    const hits = new Map();
    setInterval(() => {
        const now = Date.now();
        for (const [k, v] of hits) if (v.resetAt <= now) hits.delete(k);
    }, windowMs).unref();
    return (req, res, next) => {
        const now = Date.now();
        const key = req.ip || 'unknown';
        let rec = hits.get(key);
        if (!rec || rec.resetAt <= now) {
            rec = { count: 0, resetAt: now + windowMs };
            hits.set(key, rec);
        }
        rec.count += 1;
        if (rec.count > max) {
            res.set('Retry-After', String(Math.ceil((rec.resetAt - now) / 1000)));
            return res.status(429).json({ error: "So'rovlar juda ko'p. Birozdan keyin urinib ko'ring." });
        }
        next();
    };
}

setInterval(() => {
    // Muddati o'tgan bloklash yozuvlarini tozalash
    const now = Date.now();
    for (const [k, v] of attemptMap) {
        if (v.lockedUntil && v.lockedUntil <= now) attemptMap.delete(k);
    }
}, 5 * 60 * 1000).unref();

const tgStartLimiter = makeLimiter('tg-start', 10 * 60 * 1000, 20);
const tgVerifyLimiter = makeLimiter('tg-verify', 10 * 60 * 1000, 60);
const tgStatusLimiter = makeLimiter('tg-status', 10 * 60 * 1000, 600);
const authLimiter = makeLimiter('auth', 10 * 60 * 1000, 60);
const propertyLimiter = makeLimiter('property', 60 * 60 * 1000, 30);

// ------------------------------------------------------------------ TELEGRAM BOT
async function tgApi(method, body = {}, timeoutMs = 10000) {
    if (!TELEGRAM_BOT_TOKEN) return { ok: false, description: 'no token' };
    try {
        const resp = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/${method}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(timeoutMs)
        });
        return await resp.json();
    } catch (e) {
        // Tokenni logga chiqarmaslik uchun faqat qisqa xabar
        console.warn(`[Telegram] ${method} xatolik: ${e.name || 'Error'}`);
        return { ok: false, description: e.name || 'network error' };
    }
}

// Kodlarni xeshlash uchun alohida kalit (SESSION_SECRET dan hosil qilinadi)
const tgAuth = createTelegramAuth({
    secret: crypto.createHmac('sha256', SESSION_SECRET).update('geouy-telegram-otp-v1').digest('hex'),
    api: tgApi
});
setInterval(() => tgAuth.cleanup(), 60 * 1000).unref();

// Webhook yo'li va sarlavha kaliti bot tokenidan hosil qilinadi (qayta ishga tushganda ham o'zgarmaydi)
const WEBHOOK_PATH_SECRET = TELEGRAM_BOT_TOKEN
    ? crypto.createHmac('sha256', TELEGRAM_BOT_TOKEN).update('geouy-webhook-path-v1').digest('hex').slice(0, 40) : '';
const WEBHOOK_HEADER_SECRET = TELEGRAM_BOT_TOKEN
    ? crypto.createHmac('sha256', TELEGRAM_BOT_TOKEN).update('geouy-webhook-header-v1').digest('hex').slice(0, 48) : '';

function safeStrEq(a, b) {
    const ha = crypto.createHash('sha256').update(String(a)).digest();
    const hb = crypto.createHash('sha256').update(String(b)).digest();
    return crypto.timingSafeEqual(ha, hb);
}

let tgMode = 'off'; // off | webhook | polling
const botReady = () => Boolean(TELEGRAM_BOT_TOKEN && TELEGRAM_BOT_USERNAME && tgMode !== 'off');

// Telegram webhook (Render uchun tavsiya etilgan usul: bepul tarifda ham uxlab qolgan serverni uyg'otadi)
app.post(`/telegram/webhook/:secret`, (req, res) => {
    if (!TELEGRAM_BOT_TOKEN || !safeStrEq(req.params.secret, WEBHOOK_PATH_SECRET) ||
        !safeStrEq(req.get('x-telegram-bot-api-secret-token') || '', WEBHOOK_HEADER_SECRET)) {
        return res.sendStatus(404);
    }
    res.sendStatus(200); // Telegram'ga darhol javob beramiz
    tgAuth.handleUpdate(req.body).catch((e) => console.error('[Telegram] handleUpdate xatolik:', e.message));
});

let pollingActive = false;
async function startPolling() {
    if (pollingActive) return;
    pollingActive = true;
    tgMode = 'polling';
    console.log('[Telegram Bot] Polling rejimi yoqildi.');
    let offset = 0;
    let conflictLogged = false;
    while (pollingActive) {
        const res = await tgApi('getUpdates', { offset, timeout: 25, allowed_updates: ['message'] }, 35000);
        if (res && res.ok && Array.isArray(res.result)) {
            conflictLogged = false;
            for (const upd of res.result) {
                offset = upd.update_id + 1;
                try { await tgAuth.handleUpdate(upd); } catch (e) { console.error('[Telegram] update xatolik:', e.message); }
            }
        } else {
            if (res && res.error_code === 409 && !conflictLogged) {
                console.error('[Telegram Bot] 409 Conflict: shu token bilan boshqa joyda bot ishlayapti (kompyuter yoki ikkinchi servis). Uni to\'xtating.');
                conflictLogged = true;
            }
            await new Promise((r) => setTimeout(r, 5000));
        }
    }
}

async function setupTelegram() {
    if (!TELEGRAM_BOT_TOKEN) {
        console.warn('[Telegram Bot] TELEGRAM_BOT_TOKEN berilmagan — Telegram orqali kirish o\'chirilgan.');
        return;
    }
    const me = await tgApi('getMe');
    if (!me.ok || !me.result) {
        console.error("[Telegram Bot] Token noto'g'ri yoki Telegramga ulanib bo'lmadi:", me.description || '');
        return;
    }
    TELEGRAM_BOT_USERNAME = me.result.username || TELEGRAM_BOT_USERNAME;
    console.log(`[Telegram Bot] Ulandi: @${TELEGRAM_BOT_USERNAME}`);

    await tgApi('setMyCommands', {
        commands: [
            { command: 'start', description: 'Saytga kirishni boshlash' },
            { command: 'kod', description: 'Yangi tasdiqlash kodini olish' }
        ]
    });

    if (!FORCE_POLLING && /^https:\/\//i.test(PUBLIC_URL)) {
        const hook = await tgApi('setWebhook', {
            url: `${PUBLIC_URL}/telegram/webhook/${WEBHOOK_PATH_SECRET}`,
            secret_token: WEBHOOK_HEADER_SECRET,
            allowed_updates: ['message'],
            max_connections: 10,
            drop_pending_updates: true
        });
        if (hook.ok) {
            tgMode = 'webhook';
            console.log(`[Telegram Bot] Webhook o'rnatildi: ${PUBLIC_URL}/telegram/webhook/***`);
            return;
        }
        console.warn("[Telegram Bot] Webhook o'rnatilmadi, polling'ga o'tilmoqda:", hook.description || '');
    }
    await tgApi('deleteWebhook', { drop_pending_updates: false });
    startPolling();
}

// ------------------------------------------------------------------ API ROUTELAR
app.get('/health', (req, res) => {
    res.json({ ok: true, uptime: Math.round(process.uptime()) });
});

app.get('/api/config', (req, res) => {
    res.json({
        googleClientId: GOOGLE_CLIENT_ID,
        googleEnabled: Boolean(GOOGLE_CLIENT_ID),
        telegramBotEnabled: Boolean(TELEGRAM_BOT_TOKEN),
        telegramBotUsername: TELEGRAM_BOT_USERNAME
    });
});

app.get('/api/auth/session', (req, res) => {
    const session = verifySessionToken(req.cookies[SESSION_COOKIE_NAME]);
    if (!session) return res.json({ authenticated: false, user: null });
    return res.json({ authenticated: true, user: session });
});

app.post('/api/auth/logout', (req, res) => {
    res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    res.json({ ok: true });
});

app.post('/api/auth/register', authLimiter, (req, res) => {
    const name = String(req.body.name || '').trim().slice(0, 80);
    const contact = String(req.body.contact || '').trim().slice(0, 120);
    const password = String(req.body.password || '');

    if (name.length < 2) return res.status(400).json({ error: "Iltimos, to'liq ismingizni kiriting." });
    if (contact.length < 5) return res.status(400).json({ error: "Telefon raqam yoki email manzilini to'g'ri kiriting." });
    if (password.length < 6 || password.length > 200) {
        return res.status(400).json({ error: "Parol kamida 6 ta belgidan iborat bo'lishi kerak." });
    }

    const db = readDb();
    const normContact = contact.toLowerCase();
    if (db.users.some((u) => String(u.contact).toLowerCase() === normContact)) {
        return res.status(409).json({ error: "Bu telefon raqam yoki email allaqachon ro'yxatdan o'tgan." });
    }

    const { salt, hash } = hashPassword(password);
    const newUser = {
        id: crypto.randomUUID(),
        name,
        contact,
        salt,
        passwordHash: hash,
        provider: 'password',
        createdAt: Date.now()
    };
    db.users.push(newUser);
    writeDb(db);

    const session = setSessionCookie(res, newUser);
    return res.status(201).json({ ok: true, user: session });
});

app.post('/api/auth/login', authLimiter, (req, res) => {
    const contact = String(req.body.contact || '').trim().toLowerCase().slice(0, 120);
    const password = String(req.body.password || '').slice(0, 200);
    const key = getClientKey(req, contact);

    const waitSec = isRateLimited(key);
    if (waitSec > 0) {
        return res.status(429).json({ error: `Juda ko'p noto'g'ri urinish! ${waitSec} soniyadan keyin urinib ko'ring.` });
    }

    const db = readDb();
    const user = db.users.find((u) => String(u.contact).toLowerCase() === contact);
    if (!user || !user.passwordHash || !user.salt || !verifyPassword(password, user.salt, user.passwordHash)) {
        const r = recordFailedAttempt(key);
        if (r.locked) {
            return res.status(429).json({ error: "5 marta noto'g'ri urinish! Xavfsizlik uchun 60 soniyaga bloklandi." });
        }
        return res.status(401).json({ error: `Telefon/email yoki parol noto'g'ri (${r.remainingAttempts} ta urinish qoldi).` });
    }

    clearAttempts(key);
    const session = setSessionCookie(res, user);
    return res.json({ ok: true, user: session });
});

// HAQIQIY GOOGLE ID TOKENNI SERVERDA TEKSHIRISH
app.post('/api/auth/google', authLimiter, async (req, res) => {
    if (!GOOGLE_CLIENT_ID) return res.status(503).json({ error: 'Serverda GOOGLE_CLIENT_ID sozlanmagan.' });
    const idToken = String(req.body.credential || '').trim();
    if (!idToken || idToken.length > 4096) return res.status(400).json({ error: 'Google tokeni yuborilmadi.' });

    try {
        const resp = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`, {
            signal: AbortSignal.timeout(10000)
        });
        if (!resp.ok) return res.status(401).json({ error: 'Google tokeni haqiqiy emas yoki muddati tugagan.' });
        const payload = await resp.json();
        if (payload.aud !== GOOGLE_CLIENT_ID) return res.status(401).json({ error: 'Google Client ID mos kelmadi.' });
        if (payload.email_verified !== 'true' && payload.email_verified !== true) {
            return res.status(401).json({ error: 'Google email manzili tasdiqlanmagan.' });
        }

        const email = String(payload.email || '').toLowerCase();
        const name = String(payload.name || email.split('@')[0]).slice(0, 80);
        const picture = String(payload.picture || '');

        const db = readDb();
        let user = db.users.find((u) => String(u.contact).toLowerCase() === email);
        if (!user) {
            user = {
                id: crypto.randomUUID(), name, contact: email, picture,
                googleSub: payload.sub || '', provider: 'google', createdAt: Date.now()
            };
            db.users.push(user);
        } else {
            user.name = name;
            user.picture = picture;
            user.provider = 'google';
        }
        writeDb(db);

        const session = setSessionCookie(res, user);
        return res.json({ ok: true, user: session });
    } catch (err) {
        console.error('[Google Auth] Xatolik:', err.message);
        return res.status(500).json({ error: "Google serveri bilan bog'lanishda xatolik." });
    }
});

// ---------------------------------------------------------------- TELEGRAM: raqam + 5 xonali kod
const TG_TOKEN_RE = /^g[a-f0-9]{32}$/;
const tgCookieOpts = () => ({
    httpOnly: true,
    secure: IS_PROD,
    sameSite: 'lax',
    path: '/api/auth/telegram'
});

app.post('/api/auth/telegram/start', tgStartLimiter, (req, res) => {
    if (!TELEGRAM_BOT_TOKEN) {
        return res.status(503).json({ error: 'Serverda TELEGRAM_BOT_TOKEN sozlanmagan.' });
    }
    if (!botReady()) {
        return res.status(503).json({ error: "Telegram bot hali tayyor emas. Bir necha soniyadan keyin qayta urinib ko'ring." });
    }
    try {
        const c = tgAuth.startChallenge();
        res.cookie(TG_COOKIE_NAME, c.browserSecret, { ...tgCookieOpts(), maxAge: CHALLENGE_TTL_MS });
        return res.json({
            ok: true,
            token: c.token,
            botUsername: TELEGRAM_BOT_USERNAME,
            botDeepLink: `https://t.me/${TELEGRAM_BOT_USERNAME}?start=${c.token}`,
            expiresInSec: c.expiresInSec
        });
    } catch (e) {
        return res.status(503).json({ error: "Server band. Birozdan keyin urinib ko'ring." });
    }
});

app.get('/api/auth/telegram/status', tgStatusLimiter, (req, res) => {
    const token = String(req.query.token || '');
    if (!TG_TOKEN_RE.test(token)) return res.json({ status: 'expired' });
    return res.json(tgAuth.getStatus(token, req.cookies[TG_COOKIE_NAME]));
});

app.post('/api/auth/telegram/verify', tgVerifyLimiter, (req, res) => {
    const token = String(req.body.token || '');
    if (!TG_TOKEN_RE.test(token)) {
        return res.status(400).json({ code: 'expired', error: "So'rov muddati tugagan. Qaytadan boshlang." });
    }

    const result = tgAuth.verify(token, req.cookies[TG_COOKIE_NAME], req.body.phone, req.body.code);
    if (!result.ok) {
        const status = result.code === 'invalid' ? 401 : (result.code === 'locked' ? 429 : 400);
        if (result.code === 'locked' || result.code === 'expired') {
            res.clearCookie(TG_COOKIE_NAME, tgCookieOpts());
        }
        return res.status(status).json({ code: result.code, error: result.error, remaining: result.remaining });
    }

    // Raqam va kod to'g'ri — foydalanuvchini topamiz yoki yaratamiz
    const { phone, telegramId, name } = result.identity;
    const db = readDb();
    let user = db.users.find((u) => u.telegramId && String(u.telegramId) === String(telegramId)) ||
        db.users.find((u) => String(u.contact) === phone);
    if (!user) {
        user = {
            id: crypto.randomUUID(),
            name: name || phone,
            contact: phone,
            provider: 'telegram',
            telegramId,
            createdAt: Date.now()
        };
        db.users.push(user);
    } else {
        user.telegramId = telegramId;
        if (user.provider === 'telegram') user.contact = phone;
    }
    writeDb(db);

    res.clearCookie(TG_COOKIE_NAME, tgCookieOpts());
    const session = setSessionCookie(res, user, 'telegram');
    return res.json({ ok: true, user: session });
});

// ---------------------------------------------------------------- UYLAR API
app.get('/api/properties', (req, res) => {
    const db = readDb();
    res.json({ properties: db.properties });
});

app.post('/api/properties', propertyLimiter, (req, res) => {
    const session = verifySessionToken(req.cookies[SESSION_COOKIE_NAME]);
    if (!session) return res.status(401).json({ error: "Uy qo'shish uchun avval tizimga kiring." });

    const item = req.body || {};
    const price = Number(item.price);
    if (!item.title || !item.city || !Number.isFinite(price) || price <= 0) {
        return res.status(400).json({ error: "Majburiy maydonlarni to'g'ri to'ldiring." });
    }
    const num = (v, d) => (Number.isFinite(Number(v)) && v !== '' && v != null ? Number(v) : d);
    const newHome = {
        id: Date.now(),
        title: String(item.title).slice(0, 140),
        city: String(item.city).slice(0, 60),
        country: String(item.country || "Yangi E'lon").slice(0, 60),
        address: String(item.address || item.city).slice(0, 160),
        price,
        type: String(item.type || 'Kvartira').slice(0, 40),
        rooms: num(item.rooms, 1),
        area: num(item.area, 50),
        lat: num(item.lat, 41.3111),
        lng: num(item.lng, 69.2797),
        contact: String(item.contact || session.contact).slice(0, 80),
        image: 'https://images.unsplash.com/photo-1600585154340-be6161a56a0c?auto=format&fit=crop&w=800&q=80',
        description: String(item.description || '').slice(0, 1000),
        ownerId: session.id
    };

    const db = readDb();
    db.properties.unshift(newHome);
    writeDb(db);
    return res.status(201).json({ ok: true, property: newHome });
});

// Noma'lum /api yo'llari
app.use('/api', (req, res) => res.status(404).json({ error: 'Topilmadi.' }));

// Statik frontend
app.use(express.static(path.join(__dirname, 'public'), {
    maxAge: '1h',
    setHeaders: (res, filePath) => {
        if (filePath.endsWith('.html')) res.setHeader('Cache-Control', 'no-cache');
    }
}));

app.get('*', (req, res) => {
    res.set('Cache-Control', 'no-cache');
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Xatolar (masalan, noto'g'ri JSON)
app.use((err, req, res, next) => {
    if (err && err.type === 'entity.parse.failed') return res.status(400).json({ error: "Noto'g'ri JSON." });
    if (err && err.type === 'entity.too.large') return res.status(413).json({ error: "So'rov juda katta." });
    console.error('[Server xatolik]', err && err.message);
    res.status(500).json({ error: 'Server xatoligi.' });
});

process.on('unhandledRejection', (e) => console.error('[unhandledRejection]', e && e.message));

const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`[GeoUy Server] ${PORT}-portda ishga tushdi (${IS_PROD ? 'production' : 'development'})`);
    setupTelegram().catch((e) => console.error('[Telegram Bot] Sozlashda xatolik:', e.message));
});

function shutdown() {
    pollingActive = false;
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
