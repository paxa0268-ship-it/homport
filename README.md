# GeoUy — Render.com uchun tayyor loyiha

Node.js + Express server, Google OAuth 2.0 va **Telegram bot orqali kirish (telefon raqam + 5 xonali kod)**.

## Telegram orqali kirish qanday ishlaydi

1. Saytda **«Telegram orqali kirish»** bosiladi → foydalanuvchi avtomatik **Telegram botga** yo'naltiriladi.
2. Botda **Start** bosiladi → bot **«📱 Profildagi raqamni kiritish»** tugmasini yuboradi.
3. Foydalanuvchi tugmani bosadi → bot Telegram profilidagi raqamni oladi va shu raqamga **5 xonali kod** yuboradi.
4. Saytda **«Raqam»** maydoniga raqam, **«Kod»** maydoniga kod kiritiladi.
5. Server ikkalasini tekshiradi: **ikkalasi to'g'ri bo'lsagina** sayt ochiladi, aks holda kirish rad etiladi.

Kod muddati tugasa, botga `/kod` deb yozing — yangi kod yuboriladi.

## Xavfsizlik

| Himoya | Tavsif |
|---|---|
| Faqat o'z raqami | Bot `contact.user_id === from.id` ni tekshiradi — boshqa odamning kontaktini yuborib bo'lmaydi |
| Kod | 5 xonali, `crypto.randomInt`, xotirada faqat **HMAC xesh** sifatida saqlanadi |
| Muddat va bir martalik | Kod 2 daqiqa amal qiladi, muvaffaqiyatli kirishdan keyin o'chadi |
| Brute-force | Har bir kodga 5 ta urinish, undan keyin so'rov bekor; 1 so'rovda ko'pi bilan 3 ta kod; 1 chatga 10 daqiqada 5 ta kod |
| Brauzerga bog'lash | So'rov `HttpOnly` cookie bilan brauzerga bog'lanadi — kodni boshqa qurilmadan tekshirib bo'lmaydi |
| Webhook himoyasi | Yo'l va `X-Telegram-Bot-Api-Secret-Token` sarlavhasi tekshiriladi (taqqoslash `timingSafeEqual`) |
| Sessiya | HMAC bilan imzolangan, `HttpOnly`, `Secure`, `SameSite=Lax` cookie, 24 soat |
| Parollar | `scrypt` + tuz |
| CSRF | Barcha `POST /api/*` so'rovlarda `Origin` va `Content-Type: application/json` tekshiriladi |
| Sarlavhalar | Helmet: CSP, HSTS, `frame-ancestors`, `Referrer-Policy` va boshqalar |
| Flood | IP bo'yicha tezlik cheklovlari, `/api` javoblari keshlanmaydi |

## 1. Telegram bot yaratish

1. Telegramda **@BotFather** → `/newbot` → nom va username bering.
2. Olingan **token** ni saqlang (`123456:ABC...`).

## 2. Render.com ga joylash

1. Papkadagi hamma fayllarni GitHub'ga yuklang (bu `render.yaml` bilan **Blueprint** sifatida ham ulanadi).
2. Render → **New + → Web Service** (yoki Blueprint). Sozlamalar:
   - Build Command: `npm install --omit=dev`
   - Start Command: `npm start`
   - Health Check Path: `/health`
3. **Environment** bo'limiga qo'shing:
   - `NODE_ENV` = `production`
   - `SESSION_SECRET` = kamida 32 belgili tasodifiy matn (Blueprint'da avtomatik)
   - `TELEGRAM_BOT_TOKEN` = BotFather tokeni
   - `GOOGLE_CLIENT_ID` = (ixtiyoriy) Google Cloud'dan
4. **Deploy**. Logda quyidagilar chiqishi kerak:
   ```
   [Telegram Bot] Ulandi: @SizningBotingiz
   [Telegram Bot] Webhook o'rnatildi: https://.../telegram/webhook/***
   ```

Bot Render'da **webhook** rejimida ishlaydi (Render `RENDER_EXTERNAL_URL` ni o'zi beradi). Bu bepul tarifda ham ishonchli: server uxlab qolsa, Telegram xabari uni uyg'otadi.

> **Muhim:** bitta token bilan faqat **bitta** joyda bot ishlashi kerak. Kompyuterda yoki eski Render servisida shu token bilan bot yoqilgan bo'lsa, o'chiring (aks holda `409 Conflict`).

## 3. Google kirish (ixtiyoriy)

Google Cloud Console → Credentials → OAuth client ID (Web application). **Authorized JavaScript origins** ga Render manzilini qo'shing (`https://geouy-app.onrender.com`).

## Kompyuterda ishga tushirish

```bash
npm install
cp .env.example .env     # TELEGRAM_BOT_TOKEN ni yozing
npm start                # http://localhost:3000  (bot polling rejimida ishlaydi)
npm test                 # Telegram kirish mantig'i testlari
```

## Eslatmalar

- **Bepul tarifda ma'lumotlar saqlanmaydi:** foydalanuvchilar va e'lonlar `data/db.json` da turadi, Render bepul tarifida u har deploy/restartda o'chadi. Doimiy saqlash uchun Render **Disk** ulab `DATA_DIR=/var/data` qo'ying (pullik tarif) yoki tashqi baza (PostgreSQL) ishlating.
- Bepul servis 15 daqiqa harakatsizlikdan keyin uxlaydi; birinchi kirish 30–60 soniya olishi mumkin.
- `SESSION_SECRET` o'zgarsa, hamma sessiyalar tugaydi.
