// The Feedback dialog's pure logic (plan 2026-11-05 Ruling P3, renamed by design 2026-12-18 §6.11): the request it sends to the agent's support socket, what it
// accepts, and what it says afterwards. No GNOME imports: image/tests/feedback-model-test.mjs runs it under node. The same file
// is in os-login@arbellalabs.com and os-managed@arbellalabs.com (check-tree.sh asserts they are identical).
//
// Socket protocol (agent side: core/agent/src/support/): one JSON line in, one JSON line out.
//   {"op":"submit","text":…,"session":"login|desktop","reply_email":null|"…","screenshot_png_b64":null|"…"}
//     → {"ok":true,"client_id":"…","state":"queued"} | {"ok":false,"error":"rate_limited|invalid"}
//   {"op":"status","client_id":"…"} → {"ok":true,"state":"queued|sent|failed","ticket":"1042"?}
// reply_email is the sign-in screen's optional answer address; every other session sends null.
// Who is asking comes from the socket's peer credentials, never from the request.
//
// Every text here is an English msgid of the os-login catalogue, marked N_ so that check-tree.sh finds it in
// login-i18n/os-login.pot; the caller passes its gettext.

const N_ = s => s;

export const COPY = {
    entry: N_('Feedback'),
    title: N_('Send feedback'),
    placeholder: N_("What happened? Please don't include passwords or personal details."),
    replyEmail: N_('Your email address, if you want an answer (optional)'),
    replyEmailInvalid: N_("This email address doesn't look right."),
    attach: N_('Attach a screenshot'),
    cancel: N_('Cancel'),
    send: N_('Send'),
    close: N_('Close'),
    sending: N_('Sending…'),
    sent: N_('Sent. Ticket #%s. Support has been told.'),
    queued: N_('Saved. It will be sent when this computer is online.'),
    rateLimited: N_("You've sent 3 requests this hour. Please try again later."),
    error: N_("Couldn't send. Please tell a teacher."),
    collecting: N_('IT is collecting diagnostic info from this computer.'),
};

export const SESSIONS = ['login', 'desktop'];
export const MAX_TEXT = 1000;
export const MAX_EMAIL_BYTES = 254;
// The counter appears from here on.
export const COUNTER_FROM = 900;
export const MAX_SCREENSHOT_BYTES = 5 * 1024 * 1024;
export const POLL_MS = 3000;
export const POLL_LIMIT_MS = 60000;
// The longest the collecting notice stays up from one status.json, whatever its clock says.
const COLLECTING_CAP_MS = 24 * 3600 * 1000;
const TICKET = /^[A-Za-z0-9-]{1,32}$/;

// Unicode code points, the way the agent counts (Rust chars), not UTF-16 units.
export function textLength(text) {
    return [...text ?? ''].length;
}

export function counterText(text) {
    const n = textLength(text);
    return n >= COUNTER_FROM ? `${n}/${MAX_TEXT}` : null;
}

// Decoded size of a base64 string.
export function b64Bytes(b64) {
    const s = b64 ?? '';
    const pad = s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0;
    return Math.floor(s.length / 4) * 3 - pad;
}

// The answer address, as the agent checks it: exactly one @ with something on each side, no whitespace or control
// characters (Unicode White_Space, Cc), at most 254 bytes. Not an address parser: the platform has the last word.
export function validReplyEmail(email) {
    if (typeof email !== 'string' || /[\s\p{Cc}]/u.test(email))
        return false;
    const parts = email.split('@');
    return parts.length === 2 && parts[0] !== '' && parts[1] !== '' &&
        new TextEncoder().encode(email).length <= MAX_EMAIL_BYTES;
}

// What goes on the wire: the trimmed address, null for an empty field.
function replyEmailOrNull(replyEmail) {
    const email = (replyEmail ?? '').trim();
    return email === '' ? null : email;
}

// The Send button: some text, not too long, and an answer address that is empty or valid.
export function canSend({text, replyEmail}) {
    const email = replyEmailOrNull(replyEmail);
    return (text ?? '').trim() !== '' && textLength(text) <= MAX_TEXT && (email === null || validReplyEmail(email));
}

// The submit request, keys in the order of the protocol and no others (the agent refuses unknown fields). Throws when the
// form cannot be sent; the dialog never lets that happen. Only the sign-in screen sends an answer address.
export function buildSubmit({text, session, replyEmail, screenshot, attach}) {
    const body = (text ?? '').trim();
    if (body === '')
        throw new Error('feedback: the text is empty');
    if (textLength(body) > MAX_TEXT)
        throw new Error(`feedback: the text is over ${MAX_TEXT} characters`);
    if (!SESSIONS.includes(session))
        throw new Error(`feedback: no such session: ${session}`);
    const email = session === 'login' ? replyEmailOrNull(replyEmail) : null;
    if (email !== null && !validReplyEmail(email))
        throw new Error('feedback: the answer email address is not valid');
    const png = attach && screenshot ? screenshot : null;
    if (png !== null && b64Bytes(png) > MAX_SCREENSHOT_BYTES)
        throw new Error('feedback: the screenshot is over 5 MiB');
    return {op: 'submit', text: body, session, reply_email: email, screenshot_png_b64: png};
}

export function statusRequest(clientId) {
    return {op: 'status', client_id: clientId};
}

export function encode(request) {
    return `${JSON.stringify(request)}\n`;
}

export function parseReply(line) {
    try {
        const v = JSON.parse(line);
        return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
    } catch {
        return null;
    }
}

// null (no socket, refused, a broken reply) is an error: nothing was saved.
export function afterSubmit(reply) {
    if (reply?.ok === true && typeof reply.client_id === 'string' && reply.client_id)
        return {state: 'queued', clientId: reply.client_id};
    if (reply?.ok === false && reply.error === 'rate_limited')
        return {state: 'rate_limited'};
    return {state: 'error'};
}

// After a submit the request is in the agent's queue: anything short of a ticket or a failure is asked again every
// POLL_MS, and after POLL_LIMIT_MS the student is told it is saved.
export function afterStatus(reply, elapsedMs) {
    if (reply?.ok === true) {
        const ticket = typeof reply.ticket === 'number' ? String(reply.ticket) : reply.ticket;
        if (reply.state === 'sent' && typeof ticket === 'string' && TICKET.test(ticket))
            return {state: 'sent', ticket};
        if (reply.state === 'failed')
            return {state: 'error'};
    }
    return elapsedMs >= POLL_LIMIT_MS ? {state: 'queued'} : {state: 'poll'};
}

const MESSAGES = {
    sending: COPY.sending,
    sent: COPY.sent,
    queued: COPY.queued,
    rate_limited: COPY.rateLimited,
    error: COPY.error,
};

export function message(outcome, gettext = s => s) {
    const text = gettext(MESSAGES[outcome.state] ?? COPY.error);
    return outcome.state === 'sent' ? text.split('%s').join(outcome.ticket) : text;
}

// status.json's diag_collecting_until (RFC 3339): how many ms the notice stays up from now, 0 for none.
export function collectingFor(status, nowMs) {
    const until = status?.diag_collecting_until;
    const t = typeof until === 'string' ? Date.parse(until) : NaN;
    if (!Number.isFinite(t) || t <= nowMs)
        return 0;
    return Math.min(t - nowMs, COLLECTING_CAP_MS);
}

// Where the floating Feedback button stands: `mon` is the monitor's {x, y, width, height}, `size` the button's {w, h}, `bottom`
// the distance from its bottom edge to the monitor's. On the login screen the stock accessibility button fills the far bottom
// corner, so the button goes CORNER_RESERVE above the bottom edge there; the desktop has nothing in that corner. At the bottom
// right, bottom left in a right-to-left language (where the corner is mirrored).
export const FAB_MARGIN = 24;
export const CORNER_RESERVE = 88;

export function fabPosition(mon, size, rtl, bottom = FAB_MARGIN) {
    return {
        x: rtl ? mon.x + FAB_MARGIN : mon.x + mon.width - FAB_MARGIN - size.w,
        y: mon.y + mon.height - bottom - size.h,
    };
}
