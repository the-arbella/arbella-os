// Unit tests for the login screen's person search and refusals (os-login@arbellalabs.com/people.js).
// Run with: bash image/tests/login-people-test.sh (from any directory: it runs from the repository root)

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

// login-people-test.sh copies people.js to a .mjs first: node before 22 reads a bare .js as CommonJS.
const {HIDDEN, LIMIT, agentMessage, matchPeople, preselect, refusalKind} = await import(process.env.ARBELLA_OS_PEOPLE_MJS);

const person = (userName, realName, loginTime = 0) => ({userName, realName, loginTime});
const names = r => r.shown.map(p => p.userName);

const P = [
    person('ann@school.org', 'Ann Lim', 10),
    person('bob', 'Bob Stone', 20),
    person('somchai@school.org', 'สมชาย', 5),
    person('ming@school.org', '李小明', 1),
];

test('empty query shows nobody', () => {
    assert.deepEqual(matchPeople(P, '  '), {shown: [], more: false});
    assert.deepEqual(matchPeople(P, ''), {shown: [], more: false});
});

test('prefix of any word in the real name', () => {
    assert.deepEqual(names(matchPeople(P, 'li')), ['ann@school.org']);
    assert.deepEqual(names(matchPeople(P, 'sto')), ['bob']);
    assert.deepEqual(names(matchPeople(P, 'im')), []);
});

test('prefix of the user name / email', () => {
    assert.deepEqual(names(matchPeople(P, 'ann@')), ['ann@school.org']);
    assert.deepEqual(names(matchPeople(P, 'school')), []);
});

test('case-insensitive', () => {
    assert.deepEqual(names(matchPeople(P, 'ANN')), ['ann@school.org']);
});

test('substring for names without spaces', () => {
    assert.deepEqual(names(matchPeople(P, 'ชาย')), ['somchai@school.org']);
    assert.deepEqual(names(matchPeople(P, '明')), ['ming@school.org']);
});

test('hidden accounts never match', () => {
    const all = [...P, person('guest', 'Guest'), person('kiosk-nwea', 'NWEA')];
    assert.deepEqual(names(matchPeople(all, 'g')), []);
    assert.deepEqual(names(matchPeople(all, 'nwea')), []);
    assert.equal(HIDDEN('guest'), true);
    assert.equal(HIDDEN('kiosk-x'), true);
    assert.equal(HIDDEN('ann@school.org'), false);
});

test('most recent first, then by name', () => {
    const r = matchPeople([person('a1', 'Dan A', 1), person('a2', 'Dan B', 9), person('a3', 'Dan C', 9)], 'dan');
    assert.deepEqual(names(r), ['a2', 'a3', 'a1']);
});

test('at most five, then more', () => {
    const many = n => Array.from({length: n}, (_, i) => person(`u${i}`, `Kim ${i}`, i));
    const seven = matchPeople(many(7), 'kim');
    assert.equal(LIMIT, 5);
    assert.equal(seven.shown.length, 5);
    assert.equal(seven.more, true);
    const five = matchPeople(many(5), 'kim');
    assert.equal(five.shown.length, 5);
    assert.equal(five.more, false);
});

test('preselect', () => {
    const x = person('dan', 'Dan', 0);
    assert.equal(preselect('d', [x]), 0);
    assert.equal(preselect('d@', [x]), -1);
    assert.equal(preselect('d', []), -1);
});

test('an exact user name or full name comes first', () => {
    const r = matchPeople([person('bobby', 'Bobby Lee', 9), person('bob', 'Bob Stone', 1)], 'bob');
    assert.deepEqual(names(r), ['bob', 'bobby']);
    const n = matchPeople([person('u1', 'Ann Lim Two', 9), person('u2', 'Ann Lim', 1)], 'ann lim');
    assert.deepEqual(names(n), ['u2', 'u1']);
});

// The English half of a pam-check refusal in core/agent/src/system/login.rs ("中文 / English").
function agentRefusal(name) {
    const src = readFileSync('core/agent/src/system/login.rs', 'utf8');
    const m = src.match(new RegExp(`pub const ${name}: &str =\\s*"([^"]*)"`));
    assert.ok(m, `${name} not found in login.rs`);
    return m[1].split(' / ').pop();
}

test('refusals for who the person is, in the words the broker and the agent use', () => {
    // The broker: allowed_users, the generic provider's email_verified, patch 0004.
    assert.equal(refusalKind('Authentication failure: user not allowed in broker configuration'), 'not-allowed');
    assert.equal(refusalKind('Authentication failure: email not verified'), 'unverified');
    assert.equal(refusalKind('Authentication failure: requested username "a@s.org" does not match the authenticated user "b@s.org"'),
        'wrong-account');
});

test('other messages are no refusal of the person', () => {
    for (const m of ['Error retrieving access token. Please try again.', 'Error connecting to provider', '', null, undefined,
        agentRefusal('DENY_LOCAL')])
        assert.equal(refusalKind(m), null, String(m));
});

test('the broker refusing another organisation is a not-allowed refusal', () => {
    assert.equal(refusalKind('Authentication failure: this account is not a member of this school'), 'not-allowed');
});

test('the broker refusing an address of another account (patch 0013) says a sentence of the catalogues', () => {
    const patch = readFileSync('image/patches/authd-oidc/0013-same-person.patch', 'utf8');
    const said = patch.match(/^\+const arbellaOtherPersonDenial = "([^"]*)"$/m)?.[1];
    assert.ok(said, 'arbellaOtherPersonDenial not found in the patch');
    const js = readFileSync('image/mkosi.extra/usr/share/gnome-shell/extensions/os-login@arbellalabs.com/strings.js', 'utf8');
    assert.ok(js.includes(`_('${said}')`), 'strings.js');
    assert.ok(readFileSync('image/login-i18n/os-login.pot', 'utf8').includes(`msgid "${said}"`), 'os-login.pot');
});

test('a bare name nobody on this computer has preselects nobody: Enter takes it as typed', () => {
    assert.equal(preselect('alice', matchPeople([], 'alice').shown), -1);
});

test('a local account named exactly as typed wins over a more recent school account', () => {
    const people = [person('bobby@school.example', 'Bobby Lee', 9), person('bob', 'Bob Local', 1)];
    const r = matchPeople(people, 'bob');
    assert.equal(r.shown[preselect('bob', r.shown)].userName, 'bob');
});

test('a user name with regex characters is compared as text', () => {
    const people = [person('bxb', 'X', 9), person('b.bby', 'Y', 8), person('b.b', 'Z', 1)];
    assert.deepEqual(names(matchPeople(people, 'b.b')), ['b.b', 'b.bby']);
});

// The marks pam-session and pam-check put before their text (login.rs), as the character itself.
function agentMark(name) {
    const src = readFileSync('core/agent/src/system/login.rs', 'utf8');
    const m = src.match(new RegExp(`pub const ${name}: char = '\\\\u\\{([0-9a-f]+)\\}'`));
    assert.ok(m, `${name} not found in login.rs`);
    return String.fromCodePoint(parseInt(m[1], 16));
}

test('what the agent says at the sign-in is known by its mark, in any language', () => {
    const refusal = agentMark('REFUSAL_MARK'), progress = agentMark('PROGRESS_MARK');
    assert.notEqual(refusal, progress);
    for (const text of ['This computer is not ready yet.', '这台电脑尚未准备就绪。', 'เครื่องนี้ยังไม่พร้อม']) {
        assert.deepEqual(agentMessage(`${refusal}${text}`), {kind: 'refusal', text});
        assert.deepEqual(agentMessage(`${progress}${text}`), {kind: 'progress', text});
        assert.equal(agentMessage(text), null, 'no mark: somebody else said it');
    }
    for (const nothing of ['', null, undefined, refusal, progress])
        assert.equal(agentMessage(nothing), null);
});
