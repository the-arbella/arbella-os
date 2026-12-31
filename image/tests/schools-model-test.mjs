// Unit tests for the sign-in screen's several-schools logic (os-login@arbellalabs.com/schools-model.js).
// Run with: bash image/tests/schools-model-test.sh

import test from 'node:test';
import assert from 'node:assert/strict';
import {readdir, readFile} from 'node:fs/promises';

const {COPY, NewPersonMark, REMOVE_WORD, schoolsState, newPersonRequest, planSignIn, personSchoolName, readSchools, removeConfirmed, removeRequest,
    BUSY_TEXT, replyBusy, replyOk, schoolMenu, selectRequest, selectedSchool} = await import(process.env.ARBELLA_OS_SCHOOLS_MODEL_MJS);

const A = '0193abcd-ef01-7000-8000-00000000a001';
const B = '0193abcd-ef01-7000-8000-00000000a002';
const two = () => ({
    selected: A,
    schools: [{id: A, name: 'North School', logo: '/var/lib/os-public/schools/a/logo'}, {id: B, name: 'South School', logo: null}],
    people: {'ann@north.example': A, 'bob@south.example': B},
});
const one = () => ({selected: A, schools: [{id: A, name: 'North School', logo: null}], people: {'ann@north.example': A}});

test('a good file is read as it is, in join order', () => {
    const s = readSchools(two());
    assert.equal(s.selected, A);
    assert.deepEqual(s.schools.map(x => x.id), [A, B]);
    assert.equal(s.schools[0].logo, '/var/lib/os-public/schools/a/logo');
    assert.equal(s.schools[1].logo, null);
    assert.deepEqual(s.people, {'ann@north.example': A, 'bob@south.example': B});
});

test('no file, no schools, or a selection that is not a joined school: a free computer', () => {
    for (const data of [null, undefined, [], 'x', {}, {selected: A, schools: []}, {selected: B, schools: one().schools},
        {schools: one().schools}])
        assert.equal(readSchools(data), null, JSON.stringify(data));
});

test('text is cleaned, bad schools and relative logos are dropped, people of unknown schools too', () => {
    const data = two();
    data.schools[0].name = '  North\u202e School\n ';
    data.schools[1].logo = 'relative/logo';
    data.schools.push({id: 42, name: 'No id'}, {name: 'No id either'}, null);
    data.people['eve@x.example'] = '0193abcd-ef01-7000-8000-00000000ffff';
    data.people['mia@x.example'] = 7;
    const s = readSchools(data);
    assert.equal(s.schools[0].name, 'North School');
    assert.equal(s.schools[1].logo, null);
    assert.equal(s.schools.length, 2);
    assert.deepEqual(Object.keys(s.people).sort(), ['ann@north.example', 'bob@south.example']);
});

test('a person of another school than the selected one selects that school first', () => {
    const s = readSchools(two());
    assert.deepEqual(planSignIn('bob@south.example', true, s), {kind: 'select', school: s.schools[1]});
    assert.deepEqual(planSignIn('ann@north.example', true, s), {kind: 'plain'});
});

test('guest, locked apps and local accounts just sign in', () => {
    for (const s of [readSchools(two()), null]) {
        for (const name of ['guest', 'kiosk-nwea', 'itadmin'])
            assert.deepEqual(planSignIn(name, true, s), {kind: 'plain'}, name);
    }
});

test('a person of this computer whose school was removed joins again like a new person', () => {
    assert.deepEqual(planSignIn('zed@north.example', true, readSchools(two())), {kind: 'new'});
    assert.deepEqual(planSignIn('bob@south.example', true, null, true), {kind: 'new'}, 'a free computer');
    assert.deepEqual(planSignIn('bob@south.example', true, null, false), {kind: 'plain'}, 'schools.json is unreadable: nobody is known to be new');
});

test('the agent writes the people in lower case', () => {
    const s = readSchools(two());
    assert.deepEqual(planSignIn('Bob@South.example', true, s), {kind: 'select', school: s.schools[1]});
    assert.deepEqual(planSignIn('Ann@north.example', true, s), {kind: 'plain'});
    assert.equal(personSchoolName(s, 'Bob@South.example'), 'South School');
});

test('an address that is not a person of this computer is a new person', () => {
    const s = readSchools(two());
    assert.deepEqual(planSignIn('cy@east.example', false, s), {kind: 'new'});
    assert.deepEqual(planSignIn('cy@east.example', false, null), {kind: 'new'}, 'also on a free computer');
    assert.deepEqual(planSignIn('someone', false, s), {kind: 'plain'}, 'no address: not a school sign-in');
});

test('a person never shows another school than their own, and only with several schools', () => {
    assert.equal(personSchoolName(readSchools(two()), 'bob@south.example'), 'South School');
    assert.equal(personSchoolName(readSchools(two()), 'nobody'), null);
    assert.equal(personSchoolName(readSchools(one()), 'ann@north.example'), null);
    assert.equal(personSchoolName(null, 'ann@north.example'), null);
});

test('the shelf line: nothing when free, "<school> ▾" with several, "Managed by <school> ▾" with one', () => {
    const managed = 'Managed by %s';
    assert.equal(schoolMenu(null, managed), null);
    const m = schoolMenu(readSchools(two()), managed);
    assert.equal(m.label, 'North School ▾');
    assert.equal(m.several, true);
    assert.deepEqual(m.schools.map(x => [x.id, x.selected]), [[A, true], [B, false]]);
    const o = schoolMenu(readSchools(one()), managed);
    assert.equal(o.label, 'Managed by North School ▾');
    assert.equal(o.several, false);
    assert.equal(selectedSchool(readSchools(two())).name, 'North School');
});

test('the requests are the interface of the plan, nothing more', () => {
    assert.deepEqual(selectRequest(B), {op: 'select', school: B});
    assert.deepEqual(removeRequest(B), {op: 'remove', school: B, confirm: 'REMOVE'});
    assert.deepEqual(newPersonRequest(true), {op: 'new_person', open: true});
    assert.deepEqual(newPersonRequest(false), {op: 'new_person', open: false});
});

test('only a clear ok from the agent counts', () => {
    assert.equal(replyOk({ok: true}), true);
    for (const reply of [null, undefined, {}, {ok: false, error: 'failed'}, {ok: 'true'}])
        assert.equal(replyOk(reply), false, JSON.stringify(reply));
});

test('a switch refused because somebody is signed in has the text of a refused sign-in', async () => {
    assert.equal(replyBusy({ok: false, error: 'busy'}), true);
    for (const reply of [null, {ok: true}, {ok: false, error: 'failed'}])
        assert.equal(replyBusy(reply), false, JSON.stringify(reply));
    const pot = await readFile(new URL('../system-i18n/os-system.pot', import.meta.url), 'utf8');
    assert.ok(pot.includes(`msgid ${JSON.stringify(BUSY_TEXT)}`), 'every language has it there');
});

test('only the exact, case-sensitive word confirms a removal', () => {
    assert.equal(REMOVE_WORD, 'REMOVE');
    assert.equal(removeConfirmed('REMOVE'), true);
    for (const t of ['remove', 'Remove', 'REMOVE ', ' REMOVE', 'REMOV', 'ERASE', '', null, undefined])
        assert.equal(removeConfirmed(t), false, JSON.stringify(t));
    assert.ok(COPY.removeBody.includes('REMOVE'));
});

test('the removal says the files stay, in every language', async () => {
    assert.equal(COPY.removeBody, 'This removes %s from this computer. The files of its accounts stay here for now, and each person gets their own files back after signing in to the school here again. Type REMOVE to confirm.');
    const dir = new URL('../login-i18n/', import.meta.url);
    const files = (await readdir(dir)).filter(f => /\.pot?$/.test(f));
    assert.ok(files.length > 80, `${files.length} catalogues`);
    for (const f of files) {
        const text = (await readFile(new URL(f, dir), 'utf8')).replace(/"\n"/g, '');
        assert.ok(!text.includes('This deletes the accounts of %s'), `${f} has the old text`);
        const said = text.split(`msgid ${JSON.stringify(COPY.removeBody)}\nmsgstr `)[1]?.split('\n')[0];
        assert.ok(said !== undefined, `${f} has no such text`);
        if (f.endsWith('.pot'))
            continue;
        for (const once of ['%s', 'REMOVE'])
            assert.equal(said.split(once).length, 2, `${f}: ${once} once`);
    }
});

test('no file is a free computer; a file that is not a school list shows nothing, never "free"', () => {
    assert.deepEqual(schoolsState(null), {schools: null, free: true});
    const good = schoolsState(JSON.stringify(two()));
    assert.equal(good.free, false);
    assert.equal(good.schools.selected, A);
    for (const text of ['', '{', 'null', '[]', '{}', JSON.stringify({selected: B, schools: one().schools}),
        JSON.stringify({selected: A, schools: []})])
        assert.deepEqual(schoolsState(text), {schools: null, free: false}, text);
});

// The agent as the mark sees it: each call is answered when the test says so, with what it says.
function agent() {
    const calls = [];
    const ask = req => new Promise(answer => calls.push({open: req.open, answer}));
    return {calls, ask, opens: () => calls.map(c => c.open)};
}
const turns = () => new Promise(done => setImmediate(done));

test('a fresh sign-in screen clears the mark: one that crashed with the card open may have left it', async () => {
    const a = agent();
    const mark = new NewPersonMark(a.ask);
    mark.set(false);
    await turns();
    assert.deepEqual(a.opens(), [false]);
    a.calls[0].answer({ok: true});
    await mark.settled();
    mark.set(false);
    await mark.settled();
    assert.deepEqual(a.opens(), [false], 'a mark known to be gone is not cleared again');
});

test('a card opened while the clear is under way is marked after it, never cleared by it', async () => {
    const a = agent();
    const mark = new NewPersonMark(a.ask);
    mark.set(false);
    const opened = mark.set(true);
    await turns();
    assert.deepEqual(a.opens(), [false], 'the open waits for the answer to the clear');
    a.calls[0].answer({ok: true});
    await turns();
    assert.deepEqual(a.opens(), [false, true]);
    a.calls[1].answer({ok: true});
    await opened;
});

test('a request the agent did not confirm is sent again at the next call', async () => {
    for (const reply of [null, {ok: false, error: 'invalid'}]) {
        const a = agent();
        const mark = new NewPersonMark(a.ask);
        mark.set(false);
        await turns();
        a.calls[0].answer(reply);
        await mark.settled();
        mark.set(false);
        await turns();
        assert.deepEqual(a.opens(), [false, false], JSON.stringify(reply));
        a.calls[1].answer({ok: true});
        await mark.settled();
    }
});
