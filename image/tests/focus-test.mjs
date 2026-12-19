// Unit tests for where the sign-in screen puts the keyboard focus (os-login@arbellalabs.com/focus.js).
// Run with: bash image/tests/focus-test.sh

import test from 'node:test';
import assert from 'node:assert/strict';

const {focusable} = await import(process.env.ARBELLA_OS_FOCUS_MJS);

const actor = (name, over = {}) => ({name, mapped: true, reactive: true, can_focus: true, ...over});

test('the first actor that can take the focus now is chosen', () => {
    const menu = actor('school menu');
    const entry = actor('entry');
    assert.equal(focusable([menu, entry]), menu);
});

test('an actor that is not on screen is skipped: the entry takes the focus after the school menu is gone', () => {
    const entry = actor('entry');
    assert.equal(focusable([actor('school menu', {mapped: false}), entry]), entry);
});

test('an insensitive actor, or one that cannot take the focus, is skipped', () => {
    const entry = actor('entry');
    assert.equal(focusable([actor('a', {reactive: false}), actor('b', {can_focus: false}), entry]), entry);
});

test('nothing can take the focus: null, so the caller keeps GNOME\'s own choice', () => {
    assert.equal(focusable([actor('entry', {mapped: false}), null, undefined]), null);
});
