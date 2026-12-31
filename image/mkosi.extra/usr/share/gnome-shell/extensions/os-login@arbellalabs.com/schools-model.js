// The sign-in screen with several schools (settings design 6.10, 6.7): what /var/lib/os-public/schools.json says, which
// school a typed person needs, the school menu, and the agent's requests. No GNOME imports: image/tests/schools-model-test.mjs
// runs it under node. The agent side is core/agent (ops select, remove and new_person on the support socket, the same
// channel as Get help; docs/superpowers/plans/2026-12-18-settings-v2.md, "Interface between the agent and the sign-in screen").
//
// Every text here is an English msgid of the os-login catalogue, marked N_ so that check-tree.sh finds it in
// login-i18n/os-login.pot; the caller passes its gettext. The confirmation word is never translated.

import {cleanText, fmt} from './text.js';

const N_ = s => s;

export const REMOVE_WORD = 'REMOVE';

export const COPY = {
    switching: N_('Switching to %s…'),
    switchFailed: N_("Couldn't switch to %s. Try again."),
    free: N_('This computer has not joined a school. Sign in with your school account to join it, or use Guest.'),
    remove: N_('Remove %s…'),
    removeTitle: N_('Remove %s from this computer?'),
    removeBody: N_('This removes %s from this computer. The files of its accounts stay here for now, and each person gets their own files back after signing in to the school here again. Type REMOVE to confirm.'),
    removeButton: N_('Remove'),
    removeFailed: N_("Couldn't remove %s."),
};

// schools.json as the agent writes it: {"selected": id, "schools": [{id, name, logo}], "people": {login name: school id}}.
// null (a file that is not one of these) is "no school". A school without an id is dropped,
// and so are people of a school that is not in the list; a logo is a path or nothing.
export function readSchools(data) {
    if (!data || typeof data !== 'object' || !Array.isArray(data.schools))
        return null;
    const schools = [];
    for (const s of data.schools) {
        const id = cleanText(s?.id, 64);
        if (!id || schools.some(x => x.id === id))
            continue;
        const logo = typeof s.logo === 'string' && s.logo.startsWith('/') ? s.logo : null;
        schools.push({id, name: cleanText(s.name, 100), logo});
    }
    if (!schools.some(s => s.id === data.selected))
        return null;
    const people = {};
    for (const [name, id] of Object.entries(data.people && typeof data.people === 'object' ? data.people : {})) {
        if (typeof id === 'string' && schools.some(s => s.id === id))
            people[name] = id;
    }
    return {selected: data.selected, schools, people};
}

// What the screen makes of schools.json's text (null: no such file). Only a missing file is a free computer; a file that is
// there but is not a school list shows no school line and no "not joined" sentence: it says nothing it cannot know.
export function schoolsState(text) {
    if (text === null)
        return {schools: null, free: true};
    let data = null;
    try {
        data = JSON.parse(text);
    } catch (e) {
        data = null;
    }
    return {schools: readSchools(data), free: false};
}

export function selectedSchool(schools) {
    return schools?.schools.find(s => s.id === schools.selected) ?? null;
}

// The school a person of this computer signed in with last, or null. The agent writes the names in lower case.
function schoolOf(schools, userName) {
    const id = schools?.people[userName.toLowerCase()];
    return schools?.schools.find(s => s.id === id) ?? null;
}

// Under each person's own name, with more than one school only.
export function personSchoolName(schools, userName) {
    return schools?.schools.length > 1 ? (schoolOf(schools, userName)?.name ?? null) : null;
}

// What to do before the sign-in of `answer` (the name chosen or typed) starts:
//   select: a person of this computer whose school is not the selected one: select it first;
//   new:    an address that is not a person of this computer, or one whose school was removed from it (the account stays,
//           the school does not): the card opens without naming a school;
//   plain:  anything else (a person of the selected school, Guest, a locked app, a local account).
// `free`: schoolsState's; without schools and not free, schools.json is unreadable and a person of this computer is not
// taken for a new one.
export function planSignIn(answer, isLocalPerson, schools, free) {
    if (!answer.includes('@'))
        return {kind: 'plain'};
    if (!isLocalPerson)
        return {kind: 'new'};
    const school = schoolOf(schools, answer);
    if (school)
        return school.id !== schools.selected ? {kind: 'select', school} : {kind: 'plain'};
    return schools || free ? {kind: 'new'} : {kind: 'plain'};
}

// The shelf's school line and its menu: null on a free computer. With several schools the line is "<school> ▾" and the
// menu lists the schools; with one it is "Managed by <school> ▾" and the menu has only the removal.
export function schoolMenu(schools, managedTemplate) {
    const current = selectedSchool(schools);
    if (!current)
        return null;
    const several = schools.schools.length > 1;
    return {
        several,
        label: `${several ? current.name : fmt(managedTemplate, current.name)} ▾`,
        schools: schools.schools.map(s => ({...s, selected: s.id === schools.selected})),
    };
}

export const selectRequest = id => ({op: 'select', school: id});
export const removeRequest = id => ({op: 'remove', school: id, confirm: REMOVE_WORD});
export const newPersonRequest = open => ({op: 'new_person', open});

// Why a switch was refused: somebody is signed in. The agent's own text (login.rs DENY_SESSION_BUSY, domain os-system).
export const BUSY_TEXT = 'Someone is still signed in on this device. They need to sign out first, or restart the device.';

export function replyBusy(reply) {
    return reply?.ok === false && reply.error === 'busy';
}

export function replyOk(reply) {
    return reply?.ok === true;
}

// The agent's mark of a new person's card (/run/arbella-os/new-person). It outlives this screen: gnome-shell may crash with
// the card open, and while the mark stays the agent refuses to switch or remove a school. So a fresh screen does not know
// it (null) and says so to the agent once, before any card. The requests go one after another, each on a connection of its
// own, so that a late clear never takes the mark of a card opened after it. `ask` sends a request and never throws.
export class NewPersonMark {
    constructor(ask) {
        this._ask = ask;
        this._open = null;
        this._last = Promise.resolve();
    }

    // Resolves once the agent has answered. A request it did not confirm leaves the mark unknown: the next call asks again.
    set(open) {
        this._last = this._last.then(async () => {
            if (this._open !== open)
                this._open = replyOk(await this._ask(newPersonRequest(open))) ? open : null;
        });
        return this._last;
    }

    // Every request made so far has its answer.
    settled() {
        return this._last;
    }
}

// Exactly the word, case-sensitive, nothing around it.
export function removeConfirmed(text) {
    return text === REMOVE_WORD;
}
