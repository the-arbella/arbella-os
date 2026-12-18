// The first run of the login screen, before anyone has chosen a language (setup.js has the screen). Pure: no GNOME imports,
// so the tests run it under node.

// Whether to ask for the language now that nobody has chosen one. A machine with neither file has no school. A machine with a
// school waits for its first settings: only they can say the school keeps the language (the seed cannot), and the agent's status
// says "ok" once there are any.
export function shouldAskLanguage(branding, status) {
    if (branding?.locale_managed === true)
        return false;
    return (branding === null && status === null) || status?.settings === 'ok';
}

// What the first-run check does now: 'restart' the greeter in the language that is set, 'show' or 'close' the language
// screen, or null. Nothing while a sign-in is under way (the card, or GDM opening the session): the language screen resets
// the prompt, which cancels the authentication, and a restart ends the greeter; the next check after it comes back to the
// email step does it.
export function firstRunStep({chosen, ask, shown, signingIn}) {
    if (signingIn)
        return null;
    if (chosen)
        return 'restart';
    if (ask)
        return shown ? null : 'show';
    return shown ? 'close' : null;
}
