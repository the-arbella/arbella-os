// Where the sign-in screen puts the keyboard focus, apart from the shell so node can test it (image/tests/focus-test.sh).

// The first of `actors` that can take the key focus now: on screen, sensitive and focusable. Null when none can.
export function focusable(actors) {
    return actors.find(a => a?.mapped && a.reactive && a.can_focus) ?? null;
}

// Where Tab (`backward`: Shift+Tab) goes from the notice's Retry button, which is in no focus group. Null: nowhere.
export function leavingRetry(backward, guest, entry) {
    return focusable(backward ? [entry, guest] : [guest, entry]);
}
