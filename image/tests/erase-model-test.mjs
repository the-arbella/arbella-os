// Unit tests for the erase shortcut and confirmation (os-login@arbellalabs.com/erase-model.js).
// Run with: bash image/tests/erase-model-test.sh

import test from 'node:test';
import assert from 'node:assert/strict';

const {ALLOWED_REQUEST, COPY, ERASE_REQUEST, eraseAllowed, eraseConfirmed, eraseStarted, isEraseShortcut} =
    await import(process.env.ARBELLA_OS_ERASE_MODEL_MJS);

const SHIFT = 1, LOCK = 2, CONTROL = 4, ALT = 8, MOD2 = 16, SUPER = 64;
const R = 0x52, r = 0x72;

test('Ctrl+Alt+Shift+R is the shortcut, with either case of the key', () => {
    assert.equal(isEraseShortcut(R, SHIFT | CONTROL | ALT), true);
    assert.equal(isEraseShortcut(r, SHIFT | CONTROL | ALT), true);
});

test('caps lock and num lock do not matter', () => {
    assert.equal(isEraseShortcut(R, SHIFT | CONTROL | ALT | LOCK | MOD2), true);
});

test('any missing modifier, or another key, is not the shortcut', () => {
    for (const state of [0, SHIFT, CONTROL, ALT, CONTROL | ALT, SHIFT | CONTROL, SHIFT | ALT])
        assert.equal(isEraseShortcut(R, state), false, `state ${state}`);
    assert.equal(isEraseShortcut(0x53, SHIFT | CONTROL | ALT), false);
    assert.equal(isEraseShortcut(R, SHIFT | CONTROL | ALT | SUPER), true);
});

test('only the exact, case-sensitive word confirms', () => {
    assert.equal(eraseConfirmed('ERASE'), true);
    for (const t of ['erase', 'Erase', 'ERASE ', ' ERASE', 'ERAS', 'ERASEE', '', 'ERASE\n', null, undefined])
        assert.equal(eraseConfirmed(t), false, JSON.stringify(t));
});

test('the requests carry only their op', () => {
    assert.deepEqual(ALLOWED_REQUEST, {op: 'erase_allowed'});
    assert.deepEqual(ERASE_REQUEST, {op: 'erase'});
});

test('only a clear yes from the agent allows the erase', () => {
    assert.equal(eraseAllowed({ok: true, erase: true}), true);
    for (const reply of [null, undefined, {ok: true}, {ok: true, erase: false}, {ok: false, error: 'invalid'},
        {ok: false, erase: true}, {ok: true, erase: 'yes'}])
        assert.equal(eraseAllowed(reply), false, JSON.stringify(reply));
});

test('the erase has started only when the agent says ok', () => {
    assert.equal(eraseStarted({ok: true}), true);
    for (const reply of [null, {ok: false, error: 'locked'}, {ok: false, error: 'failed'}, {}])
        assert.equal(eraseStarted(reply), false);
});

test('the confirmation text names the word that must be typed', () => {
    assert.ok(COPY.body.includes('ERASE'));
});
