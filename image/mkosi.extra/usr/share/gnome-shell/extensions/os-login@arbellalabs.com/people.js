// Who the login screen's one entry finds as the person types (design 2026-11-03, login single field), and why a person who
// signed in was refused.
// Pure computation, no gi:// imports: extension.js and image/tests/login-people-test.mjs share it.

export const LIMIT = 5;

// Guest, the locked apps and the IT account have their own ways in and are never offered.
export const HIDDEN = name => name === 'guest' || name.startsWith('kiosk-');

// Scripts written without spaces between words (Thai, Chinese ...): any part of the name may be what the person types.
const UNSPACED = /[^\u0000-\u024f]/u;

function matches(p, q) {
    const user = p.userName.toLowerCase();
    const real = (p.realName || '').toLowerCase();
    if (user.startsWith(q) || real.startsWith(q))
        return true;
    if (real.split(/\s+/u).some(word => word.startsWith(q)))
        return true;
    return UNSPACED.test(real) && real.includes(q);
}

// Typing someone's whole user name or name signs that person in, not a more recent "Bobby" for "bob". 2: the whole user
// name; 1: the real name; 0: neither.
const exact = (p, q) => {
    if (p.userName.toLowerCase() === q)
        return 2;
    return (p.realName || '').toLowerCase() === q ? 1 : 0;
};

// people: [{userName, realName, loginTime}]. Nothing before the first character; an exact match, then the most recent
// sign-in first.
export function matchPeople(people, query) {
    const q = (query ?? '').trim().toLowerCase();
    if (!q)
        return {shown: [], more: false};
    const found = people
        .filter(p => !HIDDEN(p.userName) && matches(p, q))
        .sort((a, b) => (exact(b, q) - exact(a, q)) || (b.loginTime - a.loginTime) ||
            (a.realName || '').localeCompare(b.realName || ''));
    return {shown: found.slice(0, LIMIT), more: found.length > LIMIT};
}

// The person Enter signs in without arrow keys: the first one shown, none while an address is being typed (it may be
// someone new).
export function preselect(query, shown) {
    return !shown.length || (query ?? '').includes('@') ? -1 : 0;
}

// Why the person was refused for who they are rather than for what they typed, from the broker's or the agent's English text:
//   'not-allowed'   a member of another organisation than the school this computer joined (patch 0007);
//   'unverified'    the school's provider does not say the email address is verified (authd-oidc's generic provider);
//   'wrong-account' the school's page signed in another account than the one picked here (patch 0004);
//   null            anything else.
const REFUSALS = [
    ['not-allowed', /not allowed in broker configuration|not a member of this school/i],
    ['unverified', /email not verified/i],
    ['wrong-account', /does not match the authenticated user/i],
];

export function refusalKind(message) {
    return REFUSALS.find(([, re]) => re.test(message ?? ''))?.[0] ?? null;
}

// What the agent's pam-session and pam-check say here starts with an invisible mark (core/agent/src/system/login.rs
// REFUSAL_MARK and PROGRESS_MARK): the text itself is already in the computer's language, so it cannot be told by its words.
//   {kind: 'refusal', text}   the sign-in ended, and why;
//   {kind: 'progress', text}  the sign-in goes on by itself once the computer is ready;
//   null                      the agent did not say it.
const MARKS = {'\u2063': 'refusal', '\u2064': 'progress'};

export function agentMessage(message) {
    const kind = MARKS[message?.[0]];
    const text = message?.slice(1).trim();
    return kind && text ? {kind, text} : null;
}
