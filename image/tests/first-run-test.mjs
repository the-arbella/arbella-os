// Unit tests for the login screen's first run (os-login@arbellalabs.com/first-run.js).
// Run with: bash image/tests/first-run-test.sh (from any directory: it runs from the repository root)

import test from 'node:test';
import assert from 'node:assert/strict';

// first-run-test.sh copies first-run.js to a .mjs first: node before 22 reads a bare .js as CommonJS.
const {firstRunStep, shouldAskLanguage} = await import(process.env.ARBELLA_OS_FIRST_RUN_MJS);

const idle = {chosen: false, ask: false, shown: false, signingIn: false};

test('a computer with no agent files asks for the language', () => {
    assert.equal(shouldAskLanguage(null, null), true);
});

test('a computer waiting for its first settings does not ask yet', () => {
    assert.equal(shouldAskLanguage(null, {settings: 'waiting'}), false);
    assert.equal(shouldAskLanguage({}, {settings: 'unreachable'}), false);
});

test('settings in, language not the school\'s: ask', () => {
    assert.equal(shouldAskLanguage(null, {settings: 'ok'}), true);
    assert.equal(shouldAskLanguage({locale_managed: false}, {settings: 'ok'}), true);
});

test('the school keeps the language: never ask', () => {
    assert.equal(shouldAskLanguage({locale_managed: true}, {settings: 'ok'}), false);
    assert.equal(shouldAskLanguage({locale_managed: true}, null), false);
});

test('nothing to do while nothing changed', () => {
    assert.equal(firstRunStep(idle), null);
    assert.equal(firstRunStep({...idle, ask: true, shown: true}), null);
});

test('show the language screen when it is asked for and nobody is signing in', () => {
    assert.equal(firstRunStep({...idle, ask: true}), 'show');
});

test('close the language screen when it is no longer asked for', () => {
    assert.equal(firstRunStep({...idle, shown: true}), 'close');
});

test('the language is set: restart the greeter in it', () => {
    assert.equal(firstRunStep({...idle, chosen: true}), 'restart');
    assert.equal(firstRunStep({...idle, chosen: true, shown: true}), 'restart');
});

// 2026-12-18 lab: the first sign-in on a free computer joined a school; its settings said "ok" while GDM was opening the
// session, the language screen came up, its reset cancelled the authentication and the new session closed 0.25 s later.
test('a sign-in under way is never cut short by the language screen', () => {
    assert.equal(firstRunStep({...idle, ask: true, signingIn: true}), null);
});

// The same for a school that sets the language: the agent writes locale.conf during the join, and restarting the greeter
// then would end the session being opened.
test('a sign-in under way is never cut short by a greeter restart', () => {
    assert.equal(firstRunStep({...idle, chosen: true, signingIn: true}), null);
});
