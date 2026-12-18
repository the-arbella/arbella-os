// The sign-in screen's erase (settings design 6.6, Ctrl+Alt+Shift+R): the shortcut, the confirmation word and the agent's
// answers. No GNOME imports: image/tests/erase-model-test.mjs runs it under node. The agent side is
// core/agent/src/support/host.rs (ops erase_allowed and erase on the support socket, the same channel as Get help).
//
// Every text here is an English msgid of the os-login catalogue, marked N_ so that check-tree.sh finds it in
// login-i18n/os-login.pot; the caller passes its gettext. The confirmation word is never translated.

const N_ = s => s;

export const CONFIRM_WORD = 'ERASE';

export const COPY = {
    title: N_('Erase this computer?'),
    body: N_('This deletes everything on this computer: all accounts, files and settings. It cannot be undone. Type ERASE to confirm.'),
    erase: N_('Erase'),
    error: N_("Couldn't erase this computer."),
};

// X11 modifier masks (Clutter.ModifierType): shift, control, mod1 (alt). Caps and num lock bits are ignored.
const SHIFT = 1;
const CONTROL = 4;
const ALT = 8;
const KEY_R = 0x52;
const KEY_r = 0x72;

export function isEraseShortcut(symbol, state) {
    return (symbol === KEY_R || symbol === KEY_r) && (state & (SHIFT | CONTROL | ALT)) === (SHIFT | CONTROL | ALT);
}

// Exactly the word, case-sensitive, nothing around it.
export function eraseConfirmed(text) {
    return text === CONFIRM_WORD;
}

export const ALLOWED_REQUEST = {op: 'erase_allowed'};
export const ERASE_REQUEST = {op: 'erase'};

// Only a clear yes opens the dialog: no socket, a refusal or a broken reply all mean nothing happens.
export function eraseAllowed(reply) {
    return reply?.ok === true && reply.erase === true;
}

export function eraseStarted(reply) {
    return reply?.ok === true;
}
