'use strict';
const assert = require('assert');
const { createTelegramAuth, normalizePhone, BTN_SHARE_PHONE } = require('../telegramAuth');

let passed = 0;
async function test(name, fn) {
    try { await fn(); passed++; console.log('  ✓', name); }
    catch (e) { console.error('  ✗', name, '\n   ', e.message); process.exitCode = 1; }
}

function setup() {
    const sent = [];
    let t = 1_000_000;
    const api = async (method, body) => { sent.push({ method, ...body }); return { ok: true }; };
    const auth = createTelegramAuth({ secret: 'x'.repeat(40), api, now: () => t });
    const lastCode = () => {
        const m = sent.filter(s => /tasdiqlash kodi/.test(s.text || '')).pop();
        return m ? m.text.match(/<code>(\d{5})<\/code>/)[1] : null;
    };
    return { auth, sent, lastCode, tick: (ms) => { t += ms; } };
}
const upd = (chatId, extra, userId = chatId) => ({
    update_id: 1,
    message: { chat: { id: chatId, type: 'private' }, from: { id: userId, first_name: 'Jasur', username: 'jasur' }, ...extra }
});

(async () => {
    console.log('normalizePhone');
    await test('turli yozuvlar bir xil raqamga keladi', () => {
        assert.strictEqual(normalizePhone('+998 90 123-45-67'), '+998901234567');
        assert.strictEqual(normalizePhone('998901234567'), '+998901234567');
        assert.strictEqual(normalizePhone('90 123 45 67'), '+998901234567');
        assert.strictEqual(normalizePhone('00998901234567'), '+998901234567');
        assert.strictEqual(normalizePhone('+1 (415) 555-2671'), '+14155552671');
    });
    await test('yaroqsiz raqamlar rad etiladi', () => {
        assert.strictEqual(normalizePhone(''), null);
        assert.strictEqual(normalizePhone('abc'), null);
        assert.strictEqual(normalizePhone('+12'), null);
        assert.strictEqual(normalizePhone('+998901234567890123'), null);
        assert.strictEqual(normalizePhone("<script>"), null);
    });

    console.log('to\'liq oqim');
    await test('to\'g\'ri raqam + to\'g\'ri kod -> kirish', async () => {
        const { auth, sent, lastCode } = setup();
        const c = auth.startChallenge();
        assert.strictEqual(auth.getStatus(c.token, c.browserSecret).status, 'waiting_bot');
        await auth.handleUpdate(upd(7, { text: '/start ' + c.token }));
        assert.strictEqual(auth.getStatus(c.token, c.browserSecret).status, 'waiting_contact');
        const kb = sent.pop().reply_markup.keyboard[0][0];
        assert.strictEqual(kb.request_contact, true);
        assert.strictEqual(kb.text, BTN_SHARE_PHONE);
        await auth.handleUpdate(upd(7, { contact: { phone_number: '998901234567', user_id: 7 } }));
        const code = lastCode();
        assert.match(code, /^\d{5}$/);
        assert.strictEqual(auth.getStatus(c.token, c.browserSecret).status, 'code_sent');
        const r = auth.verify(c.token, c.browserSecret, '90 123 45 67', code);
        assert.strictEqual(r.ok, true);
        assert.strictEqual(r.identity.phone, '+998901234567');
        assert.strictEqual(r.identity.telegramId, 7);
        // bir martalik
        assert.strictEqual(auth.verify(c.token, c.browserSecret, '+998901234567', code).ok, false);
    });

    await test('noto\'g\'ri kod rad etiladi, 5 urinishdan keyin bekor', async () => {
        const { auth, lastCode } = setup();
        const c = auth.startChallenge();
        await auth.handleUpdate(upd(7, { text: '/start ' + c.token }));
        await auth.handleUpdate(upd(7, { contact: { phone_number: '+998901234567', user_id: 7 } }));
        const good = lastCode();
        const bad = good === '11111' ? '22222' : '11111';
        for (let i = 1; i <= 4; i++) {
            const r = auth.verify(c.token, c.browserSecret, '+998901234567', bad);
            assert.strictEqual(r.code, 'invalid');
            assert.strictEqual(r.remaining, 5 - i);
        }
        assert.strictEqual(auth.verify(c.token, c.browserSecret, '+998901234567', bad).code, 'locked');
        // to'g'ri kod ham endi ishlamaydi
        assert.strictEqual(auth.verify(c.token, c.browserSecret, '+998901234567', good).ok, false);
    });

    await test('to\'g\'ri kod, lekin boshqa raqam -> rad', async () => {
        const { auth, lastCode } = setup();
        const c = auth.startChallenge();
        await auth.handleUpdate(upd(7, { text: '/start ' + c.token }));
        await auth.handleUpdate(upd(7, { contact: { phone_number: '+998901234567', user_id: 7 } }));
        const r = auth.verify(c.token, c.browserSecret, '+998911112233', lastCode());
        assert.strictEqual(r.ok, false);
        assert.strictEqual(r.code, 'invalid');
    });

    await test('format xatosi urinishni sarflamaydi', async () => {
        const { auth, lastCode } = setup();
        const c = auth.startChallenge();
        await auth.handleUpdate(upd(7, { text: '/start ' + c.token }));
        await auth.handleUpdate(upd(7, { contact: { phone_number: '+998901234567', user_id: 7 } }));
        for (let i = 0; i < 10; i++) {
            assert.strictEqual(auth.verify(c.token, c.browserSecret, '+998901234567', '12ab').code, 'bad_input');
            assert.strictEqual(auth.verify(c.token, c.browserSecret, 'salom', '12345').code, 'bad_input');
        }
        assert.strictEqual(auth.verify(c.token, c.browserSecret, '+998901234567', lastCode()).ok, true);
    });

    await test('boshqa brauzer (cookie yo\'q/noto\'g\'ri) kira olmaydi', async () => {
        const { auth, lastCode } = setup();
        const c = auth.startChallenge();
        await auth.handleUpdate(upd(7, { text: '/start ' + c.token }));
        await auth.handleUpdate(upd(7, { contact: { phone_number: '+998901234567', user_id: 7 } }));
        const code = lastCode();
        assert.strictEqual(auth.verify(c.token, undefined, '+998901234567', code).ok, false);
        assert.strictEqual(auth.verify(c.token, 'a'.repeat(48), '+998901234567', code).ok, false);
        assert.strictEqual(auth.getStatus(c.token, 'a'.repeat(48)).status, 'expired');
        assert.strictEqual(auth.verify(c.token, c.browserSecret, '+998901234567', code).ok, true);
    });

    await test('boshqa odamning kontakti qabul qilinmaydi', async () => {
        const { auth, sent, lastCode } = setup();
        const c = auth.startChallenge();
        await auth.handleUpdate(upd(7, { text: '/start ' + c.token }));
        await auth.handleUpdate(upd(7, { contact: { phone_number: '+998905556677', user_id: 999 } }));
        assert.strictEqual(lastCode(), null);
        assert.match(sent.pop().text, /o'zingizning raqamingizni/);
        await auth.handleUpdate(upd(7, { contact: { phone_number: '+998905556677' } })); // user_id yo'q
        assert.strictEqual(lastCode(), null);
    });

    await test('boshqa chat challenge ni egallay olmaydi', async () => {
        const { auth, sent } = setup();
        const c = auth.startChallenge();
        await auth.handleUpdate(upd(7, { text: '/start ' + c.token }));
        await auth.handleUpdate(upd(8, { text: '/start ' + c.token }));
        assert.match(sent.pop().text, /boshqa Telegram hisobiga/);
        await auth.handleUpdate(upd(8, { contact: { phone_number: '+998901112233', user_id: 8 } }));
        assert.strictEqual(auth.getStatus(c.token, c.browserSecret).status, 'waiting_contact');
    });

    await test('kod 2 daqiqadan keyin eskiradi, /kod yangisini beradi', async () => {
        const { auth, lastCode, tick } = setup();
        const c = auth.startChallenge();
        await auth.handleUpdate(upd(7, { text: '/start ' + c.token }));
        await auth.handleUpdate(upd(7, { contact: { phone_number: '+998901234567', user_id: 7 } }));
        const old = lastCode();
        tick(121_000);
        assert.strictEqual(auth.verify(c.token, c.browserSecret, '+998901234567', old).code, 'code_expired');
        await auth.handleUpdate(upd(7, { text: '/kod' }));
        const fresh = lastCode();
        assert.strictEqual(auth.verify(c.token, c.browserSecret, '+998901234567', fresh).ok, true);
    });

    await test('challenge 10 daqiqadan keyin o\'chadi', async () => {
        const { auth, tick } = setup();
        const c = auth.startChallenge();
        tick(10 * 60 * 1000 + 1);
        assert.strictEqual(auth.getStatus(c.token, c.browserSecret).status, 'expired');
        assert.strictEqual(auth.verify(c.token, c.browserSecret, '+998901234567', '12345').code, 'expired');
    });

    await test('kodlar limiti (3 ta) ishlaydi', async () => {
        const { auth, sent, lastCode } = setup();
        const c = auth.startChallenge();
        await auth.handleUpdate(upd(7, { text: '/start ' + c.token }));
        await auth.handleUpdate(upd(7, { contact: { phone_number: '+998901234567', user_id: 7 } }));
        await auth.handleUpdate(upd(7, { text: '/kod' }));
        await auth.handleUpdate(upd(7, { text: '/kod' }));
        const before = lastCode();
        await auth.handleUpdate(upd(7, { text: '/kod' }));
        assert.strictEqual(lastCode(), before);
        assert.match(sent.pop().text, /limiti tugadi/);
    });

    await test('kod xeshlanib saqlanadi (ochiq matn yo\'q)', async () => {
        const { auth, lastCode } = setup();
        const c = auth.startChallenge();
        await auth.handleUpdate(upd(7, { text: '/start ' + c.token }));
        await auth.handleUpdate(upd(7, { contact: { phone_number: '+998901234567', user_id: 7 } }));
        const stored = JSON.stringify([...auth._challenges.values()]);
        assert.ok(!stored.includes(lastCode() + '"'));
        assert.ok(!stored.includes(c.browserSecret));
    });

    await test('guruh chatidan kelgan xabarlar e\'tiborsiz', async () => {
        const { auth, sent } = setup();
        const c = auth.startChallenge();
        await auth.handleUpdate({ message: { chat: { id: 5, type: 'group' }, from: { id: 5 }, text: '/start ' + c.token } });
        assert.strictEqual(sent.length, 0);
    });

    console.log(`\n${passed} ta test o'tdi`);
})();
