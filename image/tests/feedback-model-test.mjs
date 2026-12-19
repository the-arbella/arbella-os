// Unit tests for the Feedback dialog's pure logic (os-login@arbellalabs.com/feedback-model.js, the same file in
// os-managed@arbellalabs.com). The wire format is the agent's support socket (plan 2026-11-05 Task 5).
// Run with: bash image/tests/feedback-model-test.sh

import test from 'node:test';
import assert from 'node:assert/strict';

// feedback-model-test.sh copies feedback-model.js to a .mjs first: node before 22 reads a bare .js as CommonJS.
const M = await import(process.env.ARBELLA_OS_FEEDBACK_MODEL_MJS);
const {
    COPY, MAX_TEXT, MAX_SCREENSHOT_BYTES, POLL_MS, POLL_LIMIT_MS,
    afterStatus, afterSubmit, b64Bytes, buildSubmit, canSend, collectingFor, counterText, encode, message, parseReply,
    statusRequest, textLength, validReplyEmail, fabPosition, CORNER_RESERVE, FAB_MARGIN,
} = M;

const form = (over = {}) => ({text: 'It keeps dropping', session: 'login', replyEmail: '', screenshot: null, attach: false,
    ...over});

test('there are no categories, no disabled outcome and no support.json switch any more', () => {
    for (const gone of ['CATEGORIES', 'supportEnabled'])
        assert.equal(M[gone], undefined, gone);
    assert.equal('disabled' in COPY, false);
});

test('the fixed English copy, word for word', () => {
    assert.equal(COPY.entry, 'Feedback');
    assert.equal(COPY.title, 'Send feedback');
    assert.equal(COPY.replyEmail, 'Your email address, if you want an answer (optional)');
    assert.equal(COPY.replyEmailInvalid, "This email address doesn't look right.");
    assert.equal(COPY.placeholder, "What happened? Please don't include passwords or personal details.");
    assert.equal(COPY.attach, 'Attach a screenshot');
    assert.equal(COPY.cancel, 'Cancel');
    assert.equal(COPY.send, 'Send');
    assert.equal(COPY.collecting, 'IT is collecting diagnostic info from this computer.');
});

test('limits and timing', () => {
    assert.equal(MAX_TEXT, 1000);
    assert.equal(MAX_SCREENSHOT_BYTES, 5 * 1024 * 1024);
    assert.equal(POLL_MS, 3000);
    assert.equal(POLL_LIMIT_MS, 60000);
});

test('buildSubmit: exactly op, text, session, reply_email, screenshot_png_b64, in that order', () => {
    assert.equal(JSON.stringify(buildSubmit(form())),
        '{"op":"submit","text":"It keeps dropping","session":"login","reply_email":null,"screenshot_png_b64":null}');
    const withShot = buildSubmit(form({session: 'desktop', screenshot: 'iVBORw0KGgo=', attach: true}));
    assert.deepEqual(Object.keys(withShot), ['op', 'text', 'session', 'reply_email', 'screenshot_png_b64']);
    assert.equal(withShot.screenshot_png_b64, 'iVBORw0KGgo=');
    assert.equal(withShot.session, 'desktop');
});

test('reply_email: only the sign-in screen sends one, trimmed; an empty field is null', () => {
    assert.equal(buildSubmit(form({replyEmail: '  a@b.example '})).reply_email, 'a@b.example');
    assert.equal(buildSubmit(form({replyEmail: '   '})).reply_email, null);
    assert.equal(buildSubmit(form({replyEmail: undefined})).reply_email, null);
    assert.equal(buildSubmit(form({session: 'desktop', replyEmail: 'a@b.example'})).reply_email, null);
    assert.throws(() => buildSubmit(form({replyEmail: 'nobody'})), /email/);
});

test('validReplyEmail: exactly one @, no whitespace or control characters, at most 254 bytes', () => {
    for (const ok of ['a@b', 'sam.lee@school.example', 'ß@例え.jp'])
        assert.equal(validReplyEmail(ok), true, ok);
    for (const bad of ['', 'a', 'a@', '@b', 'a@@b', 'a@b@c', 'a @b', 'a@b\n', 'a@b\tc', 'a\u0000@b', 'a\u007f@b', 'a\u00a0@b'])
        assert.equal(validReplyEmail(bad), false, JSON.stringify(bad));
    const local = 'x'.repeat(254 - '@b'.length);
    assert.equal(validReplyEmail(`${local}@b`), true);
    assert.equal(validReplyEmail(`${local}x@b`), false);
    // Bytes, not characters: 3 bytes each.
    assert.equal(validReplyEmail(`${'例'.repeat(84)}@b`), true); // 252 + 2
    assert.equal(validReplyEmail(`${'例'.repeat(85)}@b`), false); // 255 + 2
});

test('buildSubmit: the screenshot goes only when ticked', () => {
    assert.equal(buildSubmit(form({screenshot: 'iVBORw0KGgo=', attach: false})).screenshot_png_b64, null);
    assert.equal(buildSubmit(form({screenshot: null, attach: true})).screenshot_png_b64, null);
});

test('buildSubmit: a screenshot over 5 MiB is refused', () => {
    const big = 'A'.repeat(Math.ceil(MAX_SCREENSHOT_BYTES / 3) * 4 + 4);
    assert.ok(b64Bytes(big) > MAX_SCREENSHOT_BYTES);
    assert.throws(() => buildSubmit(form({screenshot: big, attach: true})), /screenshot/);
    const fits = 'A'.repeat(Math.floor(MAX_SCREENSHOT_BYTES / 3) * 4);
    assert.ok(b64Bytes(fits) <= MAX_SCREENSHOT_BYTES);
    assert.equal(buildSubmit(form({screenshot: fits, attach: true})).screenshot_png_b64, fits);
});

test('b64Bytes counts the decoded bytes', () => {
    assert.equal(b64Bytes(''), 0);
    assert.equal(b64Bytes('QQ=='), 1);
    assert.equal(b64Bytes('QUI='), 2);
    assert.equal(b64Bytes('QUJD'), 3);
});

test('the text is required: Send needs something after trimming', () => {
    assert.equal(canSend(form()), true);
    assert.equal(canSend(form({text: ''})), false);
    assert.equal(canSend(form({text: '   \n '})), false);
    assert.throws(() => buildSubmit(form({text: ''})), /empty/);
    assert.throws(() => buildSubmit(form({text: '   \n '})), /empty/);
});

test('a filled-in but invalid answer email blocks Send; an empty one does not', () => {
    assert.equal(canSend(form({replyEmail: ''})), true);
    assert.equal(canSend(form({replyEmail: 'a@b.example'})), true);
    assert.equal(canSend(form({replyEmail: 'nobody'})), false);
    assert.equal(canSend(form({replyEmail: 'a b@c'})), false);
});

test('the description is trimmed, its inner lines kept', () => {
    assert.equal(buildSubmit(form({text: '  line one\nline two  '})).text, 'line one\nline two');
});

test('at most 1000 characters, counted as Unicode code points', () => {
    assert.equal(textLength('😀😀'), 2);
    assert.equal(textLength('ภาษาไทย'), 7);
    const emoji = '😀'.repeat(1000); // 2000 UTF-16 units
    assert.equal(canSend(form({text: emoji})), true);
    assert.equal(buildSubmit(form({text: emoji})).text, emoji);
    assert.equal(canSend(form({text: `${emoji}x`})), false);
    assert.throws(() => buildSubmit(form({text: 'x'.repeat(1001)})), /1000/);
});

test('the counter shows only near the limit', () => {
    assert.equal(counterText('x'.repeat(899)), null);
    assert.equal(counterText('x'.repeat(900)), '900/1000');
    assert.equal(counterText('😀'.repeat(1000)), '1000/1000');
});

test('session is login or desktop', () => {
    assert.throws(() => buildSubmit(form({session: 'kiosk:exam'})), /session/);
    assert.throws(() => buildSubmit(form({session: ''})), /session/);
});

test('encode: one JSON line', () => {
    assert.equal(encode({op: 'enabled'}), '{"op":"enabled"}\n');
    assert.equal(encode(statusRequest('c-1')), '{"op":"status","client_id":"c-1"}\n');
});

test('parseReply: one JSON object, or null', () => {
    assert.deepEqual(parseReply('{"ok":true,"enabled":true}\n'), {ok: true, enabled: true});
    assert.equal(parseReply(''), null);
    assert.equal(parseReply('not json'), null);
    assert.equal(parseReply('[1]'), null);
    assert.equal(parseReply(null), null);
});

test('afterSubmit: queued with its client id, or the error kind', () => {
    assert.deepEqual(afterSubmit({ok: true, client_id: 'c-1', state: 'queued'}), {state: 'queued', clientId: 'c-1'});
    assert.deepEqual(afterSubmit({ok: false, error: 'rate_limited'}), {state: 'rate_limited'});
    // The platform being unable to take the ticket is not a refusal here: the agent answers "queued".
    assert.deepEqual(afterSubmit({ok: false, error: 'disabled'}), {state: 'error'});
    assert.deepEqual(afterSubmit({ok: false, error: 'invalid'}), {state: 'error'});
    assert.deepEqual(afterSubmit({ok: false, error: 'something new'}), {state: 'error'});
    assert.deepEqual(afterSubmit({ok: true}), {state: 'error'});
    // No socket, a refused connection, a broken reply.
    assert.deepEqual(afterSubmit(null), {state: 'error'});
});

test('afterStatus: a ticket ends it, queued keeps polling until 60 s', () => {
    assert.deepEqual(afterStatus({ok: true, state: 'sent', ticket: '1042'}, 3000), {state: 'sent', ticket: '1042'});
    assert.deepEqual(afterStatus({ok: true, state: 'sent', ticket: 1042}, 3000), {state: 'sent', ticket: '1042'});
    assert.deepEqual(afterStatus({ok: true, state: 'queued'}, 3000), {state: 'poll'});
    assert.deepEqual(afterStatus({ok: true, state: 'queued'}, 57000), {state: 'poll'});
    assert.deepEqual(afterStatus({ok: true, state: 'queued'}, 60000), {state: 'queued'});
    assert.deepEqual(afterStatus({ok: true, state: 'disabled'}, 3000), {state: 'poll'});
    assert.deepEqual(afterStatus({ok: true, state: 'failed'}, 3000), {state: 'error'});
});

test('afterStatus: the request is saved, so anything unclear is polled again, then "saved"', () => {
    assert.deepEqual(afterStatus(null, 3000), {state: 'poll'});
    assert.deepEqual(afterStatus({ok: false, error: 'invalid'}, 3000), {state: 'poll'});
    assert.deepEqual(afterStatus(null, 60000), {state: 'queued'});
    // A ticket that is not a short plain id is not shown.
    assert.deepEqual(afterStatus({ok: true, state: 'sent', ticket: '<b>1</b>'}, 3000), {state: 'poll'});
    assert.deepEqual(afterStatus({ok: true, state: 'sent'}, 60000), {state: 'queued'});
});

test('message: each outcome has its exact words', () => {
    assert.equal(message({state: 'sent', ticket: '1042'}), 'Sent. Ticket #1042. Support has been told.');
    assert.equal(message({state: 'queued'}), 'Saved. It will be sent when this computer is online.');
    assert.equal(message({state: 'rate_limited'}), "You've sent 3 requests this hour. Please try again later.");
    assert.equal(message({state: 'error'}), "Couldn't send. Please tell a teacher.");
    assert.equal(message({state: 'sending'}), 'Sending…');
});

test('message: through the gettext it is given, %s filled in after', () => {
    const fr = {'Sent. Ticket #%s. Support has been told.': 'Envoyé. Ticket n° %s.'};
    assert.equal(message({state: 'sent', ticket: '7'}, s => fr[s] ?? s), 'Envoyé. Ticket n° 7.');
});

test('collectingFor: how long the collecting notice stays up', () => {
    const now = Date.parse('2026-11-05T10:00:00Z');
    assert.equal(collectingFor({diag_collecting_until: '2026-11-05T10:05:00Z'}, now), 300000);
    assert.equal(collectingFor({diag_collecting_until: '2026-11-05T10:05:00+00:00'}, now), 300000);
    assert.equal(collectingFor({diag_collecting_until: '2026-11-05T09:59:59Z'}, now), 0);
    assert.equal(collectingFor({diag_collecting_until: null}, now), 0);
    assert.equal(collectingFor({diag_collecting_until: 'soon'}, now), 0);
    assert.equal(collectingFor({}, now), 0);
    assert.equal(collectingFor(null, now), 0);
    // A clock far off (or a bad file) never pins the notice for days.
    assert.equal(collectingFor({diag_collecting_until: '2026-11-09T10:00:00Z'}, now), 24 * 3600 * 1000);
});

// The sign-in screen's accessibility button sits in the far bottom corner (a circle of about 49 px, 31 px from both edges,
// measured on the lab VM 2026-12-19 at 1280x800; the corner is mirrored in a right-to-left language). The Feedback button
// must not cover it: on the login screen it stands CORNER_RESERVE above the bottom edge. The desktop has nothing there.
const overlaps = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
const a11yCorner = (mon, rtl) => ({
    x: rtl ? mon.x + 31 : mon.x + mon.width - 31 - 49, y: mon.y + mon.height - 31 - 49, w: 49, h: 49,
});

for (const mon of [{x: 0, y: 0, width: 1280, height: 800}, {x: 1920, y: 100, width: 3840, height: 2160}]) {
    for (const rtl of [false, true]) {
        test(`fabPosition on the login screen clears the accessibility button (${mon.width}x${mon.height}, rtl ${rtl})`, () => {
            const size = {w: 40, h: 40};
            const at = fabPosition(mon, size, rtl, CORNER_RESERVE);
            assert.equal(overlaps({...at, ...size}, a11yCorner(mon, rtl)), false, JSON.stringify(at));
            assert.ok(at.x >= mon.x && at.x + size.w <= mon.x + mon.width, 'inside the monitor');
            assert.ok(at.y >= mon.y && at.y + size.h <= mon.y + mon.height, 'inside the monitor');
            assert.equal(at.x, rtl ? mon.x + FAB_MARGIN : mon.x + mon.width - FAB_MARGIN - size.w, 'same side as before');
        });
    }
}

test('fabPosition on the desktop keeps the plain corner margin', () => {
    const mon = {x: 0, y: 0, width: 1280, height: 800};
    assert.deepEqual(fabPosition(mon, {w: 40, h: 40}, false), {x: 1216, y: 736});
});
