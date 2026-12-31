// Arbella OS login-screen extension. Runs only in the GDM greeter session mode (os-gdm).
//   - one entry, no user list: typing finds the people of this computer below it, a new school email signs someone new in
//   - bottom shelf: Shut down, Browse as Guest, Apps (shelf.js), and the school line, a menu that selects a
//     school and removes one (schools.json, schools.js); above it a line while IT collects diagnostics (status.json
//     diag_collecting_until)
//   - several schools: a person of another school than the selected one selects it first, a person new to this computer
//     marks the card open for the agent (new_person), a free computer says it has not joined a school (design 6.10)
//   - a small round Feedback button at the bottom right (FeedbackFab in feedback.js), the one way to the Feedback dialog
//   - sign-in card: the school's page in a locked-down Chrome instead of the login code dialog (card.js)
//   - a school account has no password on this computer: its only way in is that card, online
//   - hides what a student should not see: kiosk accounts and guest in the user list, Not listed?, the broker and
//     auth mode choices, the key icon
//   - people, email, the card and the language screen share one rectangle, the login area (area.js); the shelf, the notice and
//     the accessibility button stay outside it
//   - first run without a language from the school: only the language and keyboard screen (setup.js), and a Language item in
//     the keyboard menu afterwards
// Never reads passwords or tokens: everything secret stays in PAM, authd and the school's page. Reads
// /var/lib/os-public/branding/branding.json and schools.json; missing, broken or empty values show nothing and never throw. New settings
// (branding.json, schools.json, the locked apps) are applied while the login screen is up (watch.js).
//
// The GDM internals patched here are pinned to one gnome-shell version by build.sh: retest when it moves.

import St from 'gi://St';
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import Pango from 'gi://Pango';
import GLib from 'gi://GLib';
import Gettext from 'gettext';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as AuthPrompt from 'resource:///org/gnome/shell/gdm/authPrompt.js';
import * as CtrlAltTab from 'resource:///org/gnome/shell/ui/ctrlAltTab.js';
import * as Authd from 'resource:///org/gnome/shell/gdm/authd.js';
import * as GdmUtil from 'resource:///org/gnome/shell/gdm/util.js';
import * as LoginDialog from 'resource:///org/gnome/shell/gdm/loginDialog.js';
import * as SystemActions from 'resource:///org/gnome/shell/misc/systemActions.js';

import {loginArea} from './area.js';
import {addBrandMark} from './brand.js';
import {LoginCard} from './card.js';
import {EraseDialog} from './erase.js';
import {isEraseShortcut} from './erase-model.js';
import {FeedbackDialog, FeedbackFab} from './feedback.js';
import {focusable} from './focus.js';
import {firstRunStep, shouldAskLanguage} from './first-run.js';
import {CORNER_RESERVE, collectingFor} from './feedback-model.js';
import {LanguageScreen, languageChosen, restartGreeter} from './setup.js';
import {agentMessage, matchPeople, preselect, refusalKind} from './people.js';
import {BUSY_TEXT, COPY as SCHOOL_COPY, NewPersonMark, personSchoolName, planSignIn, replyBusy, replyOk, schoolMenu, selectRequest} from './schools-model.js';
import {RemoveDialog, SELECT_OP_S, ask, loadSchools} from './schools.js';
import {KIOSK_DIR, Shelf} from './shelf.js';
import {agentRefusal, bannerText, brokerText, fmt, strings, tr} from './strings.js';
import {Watch} from './watch.js';

const PUBLIC_DIR = '/var/lib/os-public';
const BRANDING_DIR = `${PUBLIC_DIR}/branding`;
const BRANDING = `${BRANDING_DIR}/branding.json`;
const NM_CONNECTIVITY_NONE = 1;
const STATUS = `${PUBLIC_DIR}/status.json`;
const BROKER_CHOICE = 'authd-broker-selection';
const MODE_CHOICE = 'authd-auth-mode-selection';
const LOCAL_BROKER = 'local';
const GUEST = 'guest';
// How often the first-run state is read again, in ticks of 400 ms.
const FIRST_RUN_TICKS = 5;
const OFFLINE_PROBLEM = /connecting to provider/i;
// authd's answer when the broker refuses the sign-in for good (gnome-shell's authd.js AuthResult.Denied).
const AUTH_DENIED = 'denied';
// A refusal vanishes with the reset that follows it (authd.js _failVerification), so every one gets a line of its own under
// the email field: the ones people.js refusalKind knows in words of this screen, any other the broker's own text.

function readJson(path) {
    try {
        const f = Gio.File.new_for_path(path);
        const [ok, bytes] = f.load_contents(null);
        if (!ok)
            return null;
        const data = JSON.parse(new TextDecoder().decode(bytes));
        return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
    } catch (e) {
        if (!e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.NOT_FOUND))
            log(`os-login: ${path} unreadable: ${e.message ?? e}`);
        return null;
    }
}

function readBranding() {
    return readJson(BRANDING);
}

// NetworkManager says there is none. Anything else, including no answer, lets the app try.
function noNetwork() {
    try {
        const v = Gio.DBus.system.call_sync('org.freedesktop.NetworkManager', '/org/freedesktop/NetworkManager',
            'org.freedesktop.DBus.Properties', 'Get', new GLib.Variant('(ss)', ['org.freedesktop.NetworkManager', 'Connectivity']),
            null, Gio.DBusCallFlags.NONE, 1000, null);
        return v.deepUnpack()[0].unpack() === NM_CONNECTIVITY_NONE;
    } catch (e) {
        log(`os-login: connectivity: ${e.message ?? e}`);
        return false;
    }
}

// The school set the language: the agent keeps it, so nothing here may offer to change it.
function localeManaged(b) {
    return b?.locale_managed === true;
}

// Which choice to make for the person: an address goes to the school's broker, anything else (the IT account, a local
// user) to the local one; among auth modes the first is what the broker prefers (for a school account, the card).
export function pickChoice(id, choices, userName) {
    const keys = Object.keys(choices);
    if (id === MODE_CHOICE)
        return keys[0] ?? null;
    if (id !== BROKER_CHOICE)
        return null;
    if (!userName?.includes('@'))
        return keys.includes(LOCAL_BROKER) ? LOCAL_BROKER : null;
    const school = keys.filter(k => k !== LOCAL_BROKER);
    return school.length === 1 ? school[0] : null;
}

export default class OsLoginExtension extends Extension {
    enable() {
        this.initTranslations();
        this._text = strings();
        this._hookedText = null;
        this._textChangedId = 0;
        this._keyPressId = 0;
        this._matchBox = null;
        this._shown = [];
        this._more = false;
        this._sel = -1;
        this._picked = null;
        this._dismissed = false;
        this._pollId = 0;
        this._dialog = null;
        this._shelf = null;
        this._restore = [];
        this._dialogIds = [];
        this._progress = false;
        this._pending = null;
        this._language = null;
        this._firstRun = false;
        this._firstRunTicks = 0;
        this._feedbackDialog = null;
        this._fab = null;
        this._eraseDialog = null;
        this._removeDialog = null;
        this._collectingId = 0;
        ({schools: this._schools, free: this._free} = loadSchools());
        this._switching = false;
        // Now, not at the prompt's first reset: this screen may follow one that crashed with a new person's card open.
        this._newPersonMark = new NewPersonMark(ask);
        this._newPersonMark.set(false);
        this._freeNote = null;
        this._localeManaged = localeManaged(readBranding());
        this._card = new LoginCard(this._text);
        try {
            this._brand = addBrandMark(); // os-brand-corner
        } catch (e) {
            this._brand = null;
            log(`os-login: adding the Arbella OS mark failed: ${e.message ?? e}`);
        }
        try {
            this._patchGreeter();
        } catch (e) {
            log(`os-login: patching the greeter failed: ${e.message ?? e}`);
        }
        // Ctrl+Alt+Shift+R anywhere on this screen (design 6.6): captured before the focused entry sees it.
        this._eraseKeyId = global.stage.connect('captured-event', (stage, event) => {
            if (event.type() !== Clutter.EventType.KEY_PRESS ||
                !isEraseShortcut(event.get_key_symbol(), event.get_state()))
                return Clutter.EVENT_PROPAGATE;
            this._openErase();
            return Clutter.EVENT_STOP;
        });
        // The agent may apply new settings while this screen is up (a new settings version on a computer left at login).
        this._watch = new Watch([BRANDING_DIR, KIOSK_DIR], () => this._settingsChanged());
        // status.json (IT collecting) sits in the public directory itself.
        this._publicWatch = new Watch([PUBLIC_DIR], () => this._publicChanged());
        // The login dialog and the username entry appear later: poll until they do.
        this._pollId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 400, () => {
            try {
                this._tick();
            } catch (e) {
                log(`os-login: ${e.message ?? e}`);
            }
            return GLib.SOURCE_CONTINUE;
        });
    }

    // Take what the agent just wrote: whether the language is the school's, the Apps list. Nothing
    // here touches the sign-in in progress or an open card; an open Apps menu closes when its apps change.
    _settingsChanged() {
        this._localeManaged = localeManaged(readBranding());
        if (this._localeManaged && this._languageItem) {
            this._languageItem.destroy();
            this._languageItem = null;
        }
        this._shelf?.refreshApps();
    }

    // schools.json (the schools, the selected one, each person's school) sits in the public directory itself.
    _schoolsChanged() {
        ({schools: this._schools, free: this._free} = loadSchools());
        this._shelf?.setSchools(schoolMenu(this._schools, this._text.managed));
        this._syncFreeNote();
        if (this._matchBox?.visible)
            this._renderMatches();
    }

    // The collecting line shows until diag_collecting_until, then goes by itself.
    _publicChanged() {
        this._schoolsChanged();
        if (this._collectingId) {
            GLib.source_remove(this._collectingId);
            this._collectingId = 0;
        }
        if (!this._shelf)
            return;
        const ms = collectingFor(readJson(STATUS), Date.now());
        this._shelf.setCollecting(ms > 0);
        if (ms > 0) {
            this._collectingId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms + 1000, () => {
                this._collectingId = 0;
                this._publicChanged();
                return GLib.SOURCE_REMOVE;
            });
        }
    }

    // Every computer may be erased (design 6.6): the dialog opens at once.
    _openErase() {
        if (this._eraseDialog || !this._dialog)
            return;
        this._eraseDialog = new EraseDialog({gettext: tr});
        this._eraseDialog.connect('destroy', () => {
            this._eraseDialog = null;
        });
        this._eraseDialog.open();
    }

    _openRemove(school) {
        if (this._removeDialog)
            return;
        this._removeDialog = new RemoveDialog({gettext: tr, school});
        this._removeDialog.connect('destroy', () => {
            this._removeDialog = null;
        });
        // The dialog was opened from a menu item that is gone by now, so GNOME has no focus to give back: the school menu's
        // button it came from, else the entry.
        this._removeDialog.connect('closed', () =>
            focusable([this._shelf?.schoolButton, this._dialog?._authPrompt?._entry])?.grab_key_focus());
        this._removeDialog.open();
    }

    // Select a school and wait for the agent (its cached settings are applied first): "Switching to <school>..." meanwhile.
    // False when it did not work: a plain error beside the shelf, and the person stays where they are.
    async _switchTo(school) {
        if (this._switching)
            return false;
        this._switching = true;
        this._shelf?.showNotice(fmt(tr(SCHOOL_COPY.switching), school.name), null);
        await this._newPersonMark.settled(); // the agent refuses while the mark is there
        const reply = await ask(selectRequest(school.id), SELECT_OP_S);
        const ok = replyOk(reply);
        this._switching = false;
        if (ok)
            this._shelf?.hideNotice();
        else
            this._shelf?.showNotice(replyBusy(reply)
                ? Gettext.dgettext('os-system', BUSY_TEXT)
                : fmt(tr(SCHOOL_COPY.switchFailed), school.name), null);
        return ok;
    }

    // What has to be true before the sign-in of this name starts (design 6.10). False: do not start it.
    async _prepareSignIn(userName) {
        const plan = planSignIn(userName, this._isLocalPerson(userName), this._schools, this._free);
        if (plan.kind === 'select')
            return this._switchTo(plan.school);
        // The card of a person new to this computer opens without a school: the agent marks it from now on until the card ends.
        if (plan.kind === 'new')
            await this._newPersonMark.set(true);
        return true;
    }

    _isLocalPerson(userName) {
        return !!this._dialog?._userManager?.list_users().some(u => u.get_user_name() === userName);
    }

    // On a free computer the sign-in area says what signing in does.
    _syncFreeNote() {
        const prompt = this._dialog?._authPrompt;
        const show = this._free && !!prompt && !!this._atUsernameStep(prompt._entry);
        if (show && !this._freeNote) {
            this._freeNote = new St.Label({text: tr(SCHOOL_COPY.free), style_class: 'os-login-free'});
            this._freeNote.clutter_text.line_wrap = true;
            this._freeNote.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
            prompt._inputWell.add_child(this._freeNote);
        } else if (!show && this._freeNote) {
            this._freeNote.destroy();
            this._freeNote = null;
        }
    }

    _openFeedback() {
        if (this._feedbackDialog)
            return;
        this._feedbackDialog = new FeedbackDialog({session: 'login', gettext: tr});
        this._feedbackDialog.connect('destroy', () => {
            this._feedbackDialog = null;
        });
        this._feedbackDialog.open();
    }

    _tick() {
        const dlg = Main.screenShield?._dialog;
        if (dlg && dlg !== this._dialog)
            this._adoptDialog(dlg);
        if (dlg && this._shelf && dlg._userManager?.is_loaded)
            this._shelf.setGuestAvailable(dlg._userManager.list_users().some(u => u.get_user_name() === GUEST));
        this._tryHookEntry();
        this._syncFreeNote();
        this._syncLanguageItem();
        if (dlg && this._firstRun && ++this._firstRunTicks % FIRST_RUN_TICKS === 0)
            this._syncFirstRun();
    }

    _patch(object, name, replacement) {
        const own = Object.getOwnPropertyDescriptor(object, name);
        const original = object[name];
        object[name] = replacement(original);
        this._restore.push(() => {
            if (own)
                Object.defineProperty(object, name, own);
            else
                delete object[name];
        });
    }

    _patchGreeter() {
        const ext = this;

        // The agent writes the banner in English (dconf has no language): show its sentence in the screen's language. GNOME 50's
        // _updateBanner is async (it reads the text first) and its callers chain .catch on what it returns.
        if (typeof LoginDialog.LoginDialog.prototype._updateBanner === 'function') {
            this._patch(LoginDialog.LoginDialog.prototype, '_updateBanner', original =>
                async function (...args) {
                    const result = await original.apply(this, args);
                    const text = this._bannerLabel?.get_text?.();
                    if (text)
                        this._bannerLabel.set_text(bannerText(text));
                    return result;
                });
        } else {
            log('os-login: LoginDialog._updateBanner is missing; the banner stays in English');
        }

        // Ctrl+Alt+Tab to "Login Window": GNOME gives the focus to the dialog's first focusable child, which is the back button
        // (gdm/authPrompt.js puts cancelButton before the entry in _mainBox, and it can take the focus in the greeter). Typing
        // then goes nowhere until Tab. The entry is the one place a person starts at, whenever it is showing.
        this._patch(Main.ctrlAltTabManager, 'focusGroup', original =>
            function (item, timestamp) {
                const entry = item.root === ext._dialog ? focusable([ext._dialog._authPrompt?._entry]) : null;
                if (entry) {
                    entry.grab_key_focus();
                    return undefined;
                }
                return original.call(this, item, timestamp);
            });

        this._patch(AuthPrompt.AuthPrompt.prototype, '_openWebLoginDialog', original =>
            function (verifier, service, message, url, code, autoAck, customButton) {
                // A login code means the broker runs the device flow: that is what the stock dialog is for.
                if (code || !url?.startsWith('https://'))
                    return original.call(this, verifier, service, message, url, code, autoAck, customButton);
                if (this._queryingService)
                    this.clear();
                this._closeWebLoginDialog();
                this._queryingService = service;
                this._webLoginPromptWell.remove_all_children();
                ext._openCard(this, verifier, service, url);
                if (this._spinner)
                    this._spinner.stop();
                this.updateSensitivity(true);
                this.emit('prompted');
            });

        this._patch(AuthPrompt.AuthPrompt.prototype, '_closeWebLoginDialog', original =>
            function () {
                ext._card.close();
                return original.call(this);
            });

        // No broker or auth mode lists: the person only ever sees their sign-in.
        this._patch(Authd.AuthdSwitchableHandler.prototype, '_showChoiceList', original =>
            function (id, prompt, choices) {
                const key = pickChoice(id, choices, ext._userName());
                if (key === null)
                    return original.call(this, id, prompt, choices);
                else if (id === BROKER_CHOICE)
                    this._selectBroker(key);
                else
                    this._selectAuthMode(key);
            });

        // No way to reach the identity provider: say so beside the shelf, with a way to try again.
        this._patch(Authd.AuthdSwitchableHandler.prototype, 'handleProblem', original =>
            function (problem) {
                if (ext._noteRefusal(problem)) {
                    this.reset();
                    return true;
                }
                if (!OFFLINE_PROBLEM.test(problem) && !ext._card.isOpen)
                    return original.call(this, ext._say(problem));
                ext._noteUnreachable();
                this.reset();
                return true;
            });

        // A denial with a reason (for example a guardian's account whose email the provider has not verified) ends in
        // _failVerification and a reset that clears the reason before anyone can read it: show it under the email field.
        this._patch(Authd.AuthdSwitchableHandler.prototype, '_handleAuthResponse', original =>
            function (response) {
                if (response?.msg) {
                    const noted = ext._noteRefusal(response.msg) ||
                        (response.access === AUTH_DENIED && ext._noteDenied(response.msg));
                    response.msg = noted ? '' : ext._say(response.msg);
                }
                return original.call(this, response);
            });

        // pam-check and pam-session speak through pam_exec, which reaches the shell as an info message. Those are dropped for
        // gdm-authd (not a foreground service), and all that is left is a generic "Sorry, that didn't work".
        this._patch(GdmUtil.ShellUserVerifier.prototype, '_onInfo', original =>
            function (client, service, info) {
                if (!ext._noteProgress(info) && !ext._noteRefusal(info))
                    return original.call(this, client, service, info);
            });

        this._patch(AuthPrompt.AuthPrompt.prototype, '_onShowMessage', original =>
            function (verifier, service, message, type) {
                if (!message || !ext._noteRefusal(message))
                    return original.call(this, verifier, service, ext._say(message), type);
            });

        // Going back leaves the sign-in, it does not step back through lists that are never shown.
        this._patch(Authd.AuthdSwitchableHandler.prototype, 'cancelRequested', () =>
            function () {
                this.emit('verification-failed', /* should retry */ false);
                return false;
            });

        this._patch(Authd.AuthdSwitchableHandler.prototype, '_showChallenge', original =>
            function () {
                if (this._uiLayout?.label)
                    this._uiLayout.label = ext._say(this._uiLayout.label);
                return original.call(this);
            });

        this._patch(LoginDialog.LoginDialog.prototype, '_askForUsernameAndBeginVerification', original =>
            function () {
                const result = original.call(this);
                ext._clearProgress();
                this._authPrompt.setQuestion(ext._text.email);
                ext._takeUsernameStep(this);
                return result;
            });

        this._patch(LoginDialog.LoginDialog.prototype, '_beginVerification', original =>
            function (params) {
                ext._hideMatches();
                ext._clearNotice();
                return original.call(this, params);
            });

        // The stock layout stays (the accessibility button keeps its corner); only the centre goes into the login area.
        this._patch(LoginDialog.LoginDialog.prototype, '_getCenterActorAllocation', original =>
            function (dialogBox, actor) {
                const a = loginArea();
                const mon = Main.layoutManager.primaryMonitor;
                const x1 = a.x - mon.x, y1 = a.y - mon.y;
                return original.call(this, new Clutter.ActorBox({x1, y1, x2: x1 + a.width, y2: y1 + a.height}), actor);
            });
    }

    _say(message) {
        return brokerText(message);
    }

    // Remember why the broker refused this person; true when it was one of the refusals explained on the email screen.
    _noteRefusal(message) {
        let text;
        const kind = refusalKind(message);
        const agent = agentMessage(message);
        if (agent?.kind === 'refusal') {
            text = agent.text;
        } else if (kind === 'not-allowed') {
            text = this._text.notAllowed;
        } else if (kind === 'unverified') {
            text = this._text.notVerified;
        } else if (kind === 'wrong-account') {
            text = this._text.wrongAccount;
        } else if (agentRefusal(message)) {
            text = this._say(message);
        } else {
            return false;
        }
        this._afterReset({text, toEmail: true, retryAs: null});
        return true;
    }

    // The sign-in waits for the computer (the settings of a school it just joined): say so, and leave the sign-in alone. True
    // when it was such a message.
    _noteProgress(message) {
        const agent = agentMessage(message);
        if (agent?.kind !== 'progress')
            return false;
        this._progress = true;
        this._shelf?.showNotice(agent.text, null);
        return true;
    }

    // The sign-in that waited is over without a session: Escape, or a refusal (whose own notice comes after this).
    _clearProgress() {
        if (this._progress)
            this._clearNotice();
    }

    // Any other final refusal from the broker: its own text (translated when it is one of the known ones), after the reset.
    _noteDenied(message) {
        this._afterReset({text: this._say(message), toEmail: true, retryAs: null});
        return true;
    }

    _noteUnreachable() {
        this._afterReset({text: this._text.offline, toEmail: false, retryAs: this._userName()});
    }

    // The sign-in ends in a reset of its own: tell the person once that has run.
    _afterReset(notice) {
        this._pending = notice;
        if (this._pendingId)
            return;
        this._pendingId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 300, () => {
            this._pendingId = 0;
            this._showPending();
            return GLib.SOURCE_REMOVE;
        });
    }

    _showPending() {
        const notice = this._pending;
        this._pending = null;
        this._progress = false;
        if (!notice || !this._dialog)
            return;
        this._card.close();
        this._leaveCurrentSignIn();
        if (notice.toEmail)
            this._dialog._hideUserListAskForUsernameAndBeginVerification();
        const retryAs = notice.retryAs;
        this._shelf?.showNotice(notice.text, retryAs ? () => this._signInAs(retryAs) : null);
    }

    _clearNotice() {
        this._progress = false;
        this._shelf?.hideNotice();
    }

    _userName() {
        return this._dialog?._authPrompt?._userVerifier?._userName ?? null;
    }

    _adoptDialog(dlg) {
        this._dialog = dlg;

        // The screen shield calls dlg.activate() (show, keys to the user list) whenever the greeter wakes from idle blanking:
        // while the language screen is up the dialog stays hidden behind it and the keys stay on the language list.
        const visibleId = dlg.connect('notify::visible', () => {
            if (this._language && dlg.visible) {
                dlg.hide();
                this._language.focus();
            }
        });
        this._restore.push(() => dlg.disconnect(visibleId));

        // The list keeps people; guest and the locked apps have their own buttons.
        const hidden = user => {
            const n = user.get_user_name();
            return n === GUEST || n.startsWith('kiosk-');
        };
        const list = dlg._userList;
        this._patch(list, 'addUser', original =>
            function (user) {
                if (!hidden(user))
                    return original.call(this, user);
            });
        if (dlg._userManager?.is_loaded) {
            for (const u of dlg._userManager.list_users()) {
                if (hidden(u))
                    list.removeUser(u);
            }
        }

        dlg._notListedButton.hide();
        this._patch(dlg._notListedButton, 'show', () => () => {});

        // No session gear: the Ubuntu session is the only one people use, and a kiosk account's session comes from its
        // AccountsService record, not from this menu. GNOME 50 sets `visible` from _shouldShowSessionMenuButton() in
        // _onPrompted and calls updateSensitivity(true) (opacity 255) in _onReset, so all three are covered.
        const sessions = dlg._sessionMenuButton;
        if (sessions) {
            sessions.hide();
            this._patch(sessions, 'show', () => () => {});
            this._patch(sessions, 'updateSensitivity', original =>
                function (sensitive) {
                    const result = original.call(this, sensitive);
                    this.hide();
                    return result;
                });
            if (typeof dlg._shouldShowSessionMenuButton === 'function')
                this._patch(dlg, '_shouldShowSessionMenuButton', () => () => false);
            else
                log('os-login: LoginDialog._shouldShowSessionMenuButton is missing; the session gear may show');
        } else {
            log('os-login: LoginDialog._sessionMenuButton is missing; the session gear may show');
        }

        const options = dlg._loginOptionsButton;
        options.hide();
        this._patch(options, 'show', () => () => {});
        this._patch(options, 'updateSensitivity', original =>
            function (sensitive) {
                const result = original.call(this, sensitive);
                this.hide();
                return result;
            });

        const prompt = dlg._authPrompt;
        // The people found as the person types, right under the entry (a plain list: a popup
        // menu would take the keyboard).
        this._matchBox = new St.BoxLayout({
            style_class: 'os-people',
            orientation: Clutter.Orientation.VERTICAL,
            x_align: Clutter.ActorAlign.CENTER,
            visible: false,
        });
        prompt._inputWell.add_child(this._matchBox);

        this._dialogIds = [
            prompt.connect('reset', () => {
                // Coming back to this VT resets the prompt too. The card's sign-in ended with it, so its page could only fail.
                // GNOME's _onReset ran first (it connected earlier) and, with disable-user-list, is back on the username
                // step, where "Managed by" opens the IT sign-in: leave it on. Leaving that step turns it off (_beginVerification).
                this._card?.close();
                this._hideMatches();
                this._newPersonMark.set(false);
                this._shelf?.refreshApps();
            }),
        ];

        Main.screenShield._lockDialogGroup?.add_style_class_name('os-login-background');

        this._shelf = new Shelf(this._text, schoolMenu(this._schools, this._text.managed), {
            shutDown: () => SystemActions.getDefault().activatePowerOff(),
            guest: () => this._signInAs(GUEST),
            entry: () => this._dialog?._authPrompt?._entry,
            openApp: app => this._openApp(app),
            selectSchool: id => {
                const school = this._schools?.schools.find(x => x.id === id);
                if (school && id !== this._schools.selected)
                    this._switchTo(school);
            },
            removeSchool: school => this._openRemove(school),
        });
        this._fab = new FeedbackFab(this._text.feedback, () => this._openFeedback(), Main.layoutManager.screenShieldGroup, CORNER_RESERVE);
        // Out of the login dialog's focus group like the shelf: Ctrl+Alt+Tab reaches it.
        Main.ctrlAltTabManager.addGroup(this._fab, this._text.feedback, 'help-browser-symbolic',
            {sortGroup: CtrlAltTab.SortGroup.BOTTOM});
        this._publicChanged();

        // A long list scrolls inside the area; the box around it grows to the whole dialog.
        const fitList = () => {
            dlg._userList.style = `max-height: ${loginArea().height}px;`;
        };
        fitList();
        this._monitorsId = Main.layoutManager.connect('monitors-changed', fitList);

        // GDM builds the dialog and asks for the user name the stock way ("Username") before this extension is enabled, so
        // the patched _askForUsernameAndBeginVerification only runs from the next reset on: start the username step anew.
        if (prompt?._entry && prompt._entry.hint_text !== this._text.email &&
            prompt.verificationStatus === AuthPrompt.AuthPromptStatus.NOT_VERIFYING)
            prompt.reset({beginRequestType: AuthPrompt.BeginRequestType.PROVIDE_USERNAME});

        this._firstRun = !languageChosen();
        this._syncFirstRun();
    }

    // A web app with no network would sit on Chrome's error page, where the extension's Exit button cannot exist.
    _openApp(app) {
        if (app.needsNetwork && noNetwork()) {
            this._shelf?.showNotice(this._text.appOffline, () => this._openApp(app));
            return;
        }
        this._shelf?.hideNotice();
        this._signInAs(app.user);
    }

    // Until a language is chosen: the screen is up exactly when it should be. Once the agent lays the school's language down,
    // the greeter comes back in it.
    _syncFirstRun() {
        if (!this._firstRun)
            return;
        const b = readBranding();
        this._localeManaged = localeManaged(b);
        const step = firstRunStep({
            chosen: languageChosen(),
            ask: shouldAskLanguage(b, readJson(STATUS)),
            shown: !!this._language,
            signingIn: this._card.isOpen ||
                this._dialog._authPrompt.verificationStatus !== AuthPrompt.AuthPromptStatus.NOT_VERIFYING,
        });
        if (step === 'restart') {
            this._firstRun = false;
            restartGreeter();
        } else if (step === 'show') {
            this._showLanguageScreen(false);
        } else if (step === 'close') {
            this._closeLanguageScreen();
        }
    }

    _showLanguageScreen(mayCancel) {
        if (this._language)
            return;
        this._card.close();
        this._leaveCurrentSignIn();
        this._clearNotice();
        this._dialog.hide();
        this._shelf.actor.hide();
        this._language = new LanguageScreen(this._text, mayCancel ? () => this._closeLanguageScreen() : null);
    }

    _closeLanguageScreen() {
        this._language?.destroy();
        this._language = null;
        this._dialog.show();
        this._shelf.actor.show();
    }

    // The keyboard menu carries the Language item, so it has to be there with one layout too (the stock indicator hides then).
    _syncLanguageItem() {
        const indicator = Main.panel.statusArea.keyboard;
        // With one layout the shell shows no label, so the menu that holds Language would have nothing to click.
        const labels = Object.values(indicator?._indicatorLabels ?? {});
        if (this._languageItem && labels.length && !labels.some(l => l.visible))
            labels[0].show();
        if (this._languageItem || this._localeManaged || this._firstRun || !indicator || !this._dialog)
            return;
        this._patch(indicator, 'hide', () => () => {});
        indicator.show();
        this._languageItem = new PopupMenu.PopupMenuItem(this._text.language);
        this._languageItem.connect('activate', () => this._showLanguageScreen(true));
        indicator.menu.addMenuItem(this._languageItem, 0);
    }

    _leaveCurrentSignIn() {
        const prompt = this._dialog._authPrompt;
        if (prompt.verificationStatus === AuthPrompt.AuthPromptStatus.NOT_VERIFYING)
            return;
        prompt.verificationStatus = AuthPrompt.AuthPromptStatus.VERIFICATION_CANCELLED;
        prompt.reset({beginRequestType: AuthPrompt.BeginRequestType.PROVIDE_USERNAME});
    }

    // Guest and the locked apps sign in without a password, the same way the user list did.
    async _signInAs(userName) {
        const dlg = this._dialog;
        this._leaveCurrentSignIn();
        // Leaving the username step for a set account: its Enter handler must not take the password as a user name.
        if (dlg._nextSignalId) {
            dlg._authPrompt.disconnect(dlg._nextSignalId);
            dlg._nextSignalId = 0;
        }
        this._hideMatches();
        // What was typed must not become the start of the password (AuthPrompt copies the text entry into it).
        dlg._authPrompt.clear();
        if (!await this._prepareSignIn(userName)) {
            if (this._dialog === dlg)
                dlg._authPrompt.reset({beginRequestType: AuthPrompt.BeginRequestType.PROVIDE_USERNAME});
            return;
        }
        if (this._dialog !== dlg)
            return;
        const user = dlg._userManager.get_user(userName);
        dlg._user = user;
        dlg._hideUserList();
        dlg._authPrompt.setUser(user);
        dlg._beginVerification({userName});
    }

    _openCard(prompt, verifier, service, url) {
        const retryAs = this._userName();
        this._card.open(url, () => this._cardCancelled(prompt), () => {
            this._cardCancelled(prompt);
            this._shelf?.showNotice(this._text.openFailed, retryAs ? () => this._signInAs(retryAs) : null);
        });
        verifier.connectObject(
            `service-request::${service}`, () => this._card.close(),
            'verification-complete', () => this._card.close(),
            'verification-failed', () => {
                this._card.close();
                prompt.showLoginFailedNotification();
                prompt.reset();
            },
            this._card.owner);
        verifier.webLoginOpened(service);
    }

    _cardCancelled(prompt) {
        prompt.verificationStatus = AuthPrompt.AuthPromptStatus.VERIFICATION_CANCELLED;
        prompt.reset({beginRequestType: AuthPrompt.BeginRequestType.PROVIDE_USERNAME});
    }

    // Password and one-time-code entries must never be hooked or read.
    _isSecret(entry) {
        return entry instanceof St.PasswordEntry || !!entry.clutter_text?.password_char;
    }

    _findVisibleEntry() {
        const found = [];
        const walk = a => {
            if (!a || a.visible === false)
                return;
            if (a instanceof St.Entry && !this._isSecret(a) && a.clutter_text?.editable)
                found.push(a);
            for (const c of a.get_children?.() ?? [])
                walk(c);
        };
        walk(Main.uiGroup);
        return found.length ? found[0] : null;
    }

    _unhookEntry() {
        if (this._hookedText && this._textChangedId)
            this._hookedText.disconnect(this._textChangedId);
        if (this._hookedText && this._keyPressId)
            this._hookedText.disconnect(this._keyPressId);
        this._hookedText = null;
        this._textChangedId = 0;
        this._keyPressId = 0;
        this._hideMatches();
    }

    _tryHookEntry() {
        const entry = this._findVisibleEntry();
        if (!entry) {
            this._unhookEntry(); // back to the user list
            return;
        }
        const ct = entry.clutter_text;
        if (ct === this._hookedText)
            return;
        this._unhookEntry();
        this._hookedText = ct;
        const onText = () => {
            try {
                // Left the username stage (password / code prompt now uses this entry): do nothing and read nothing.
                if (this._isSecret(entry) || !entry.visible) {
                    this._hideMatches();
                    return;
                }
                this._dismissed = false;
                if (this._atUsernameStep(entry))
                    this._showMatches(ct.get_text());
                else
                    this._hideMatches();
            } catch (e) {
                log(`os-login: ${e.message ?? e}`);
            }
        };
        this._textChangedId = ct.connect('text-changed', onText);
        // Letters typed before this poll found the entry count too.
        if (ct.get_text())
            onText();
        this._keyPressId = ct.connect('key-press-event', (actor, event) => {
            if (!this._matchBox?.visible)
                return Clutter.EVENT_PROPAGATE;
            const key = event.get_key_symbol();
            if (key === Clutter.KEY_Down || key === Clutter.KEY_Up) {
                this._moveSelection(key === Clutter.KEY_Down ? 1 : -1);
                return Clutter.EVENT_STOP;
            }
            if (key === Clutter.KEY_Escape) {
                this._hideMatches();
                this._dismissed = true;
                return Clutter.EVENT_STOP;
            }
            return Clutter.EVENT_PROPAGATE;
        });
    }

    // The entry asks for who is signing in: no sign-in has started and it is the prompt's own (plain) entry.
    _atUsernameStep(entry) {
        const prompt = this._dialog?._authPrompt;
        return !!prompt && entry === prompt._entry && !this._isSecret(entry) &&
            prompt.verificationStatus === AuthPrompt.AuthPromptStatus.NOT_VERIFYING;
    }

    // Enter on the username step: the person picked below the entry, else what was typed (a new school email, a local
    // account name). The body is Ubuntu gnome-shell 50.1-0ubuntu1.4 loginDialog.js _askForUsernameAndBeginVerification's
    // 'next' handler, with the picked person in place of the typed text; anything else there stays GNOME's.
    _takeUsernameStep(dlg) {
        const prompt = dlg._authPrompt;
        if (!dlg._nextSignalId) {
            log('os-login: LoginDialog._nextSignalId is missing; Enter signs in what was typed');
            return;
        }
        prompt.disconnect(dlg._nextSignalId);
        dlg._nextSignalId = prompt.connect('next', () => {
            prompt.disconnect(dlg._nextSignalId);
            dlg._nextSignalId = 0;
            prompt.updateSensitivity(false);
            const typed = prompt.getAnswer();
            const answer = this._picked ?? this._defaultPick(typed) ?? typed;
            this._hideMatches();
            this._beginTyped(dlg, typed, answer);
        });
    }

    async _beginTyped(dlg, typed, answer) {
        const prompt = dlg._authPrompt;
        if (!await this._prepareSignIn(answer)) {
            // The person stays at the name step (the notice says why); the step is built anew.
            if (this._dialog === dlg)
                prompt.reset({beginRequestType: AuthPrompt.BeginRequestType.PROVIDE_USERNAME});
            return;
        }
        if (this._dialog !== dlg)
            return;
        dlg._user = dlg._userManager.get_user(answer);
        if (answer !== typed)
            prompt.setUser(dlg._user);
        prompt.clear();
        dlg._beginVerification({userName: answer});
    }

    // The person Enter takes when none was chosen with the arrow keys or the mouse, worked out from the text itself.
    // Never a different account than the text names: not after Escape put the list away, and not when the text is
    // exactly an account of this computer (hidden ones such as guest included).
    _defaultPick(typed) {
        if (this._dismissed || this._sel >= 0 || this._matchBox?.visible)
            return null; // the list was shown and nobody is chosen in it: Enter means what was typed
        const name = typed.trim();
        if (this._dialog?._userManager?.list_users().some(u => u.get_user_name() === name))
            return null;
        const found = matchPeople(this._people(), typed);
        const i = preselect(typed, found.shown);
        return i >= 0 ? found.shown[i].userName : null;
    }

    _people() {
        const users = this._dialog?._userManager;
        if (!users?.is_loaded)
            return [];
        return users.list_users()
            .filter(u => !u.is_system_account?.())
            .map(u => ({
                user: u,
                userName: u.get_user_name(),
                realName: u.get_real_name() || u.get_user_name(),
                loginTime: u.get_login_time?.() ?? 0,
            }));
    }

    _showMatches(text) {
        const found = matchPeople(this._people(), text);
        this._shown = found.shown;
        this._more = found.more;
        this._sel = preselect(text, found.shown);
        this._renderMatches();
    }

    _moveSelection(delta) {
        const n = this._shown.length;
        if (!n)
            return;
        this._sel = this._sel < 0 ? (delta > 0 ? 0 : n - 1) : (this._sel + delta + n) % n;
        this._renderMatches();
    }

    _hideMatches() {
        this._dismissed = false;
        this._shown = [];
        this._more = false;
        this._sel = -1;
        this._picked = null;
        if (this._matchBox) {
            this._matchBox.destroy_all_children();
            this._matchBox.hide();
        }
    }

    _renderMatches() {
        const box = this._matchBox;
        if (!box)
            return;
        box.destroy_all_children();
        this._picked = this._sel >= 0 && this._sel < this._shown.length ? this._shown[this._sel].userName : null;
        if (!this._shown.length) {
            box.hide();
            return;
        }
        this._shown.forEach((p, i) => {
            const row = new St.BoxLayout({style_class: 'os-person-content'});
            const file = p.user.get_icon_file?.();
            row.add_child(file && GLib.file_test(file, GLib.FileTest.IS_REGULAR)
                ? new St.Icon({gicon: new Gio.FileIcon({file: Gio.File.new_for_path(file)}), style_class: 'os-person-icon'})
                : new St.Icon({icon_name: 'avatar-default-symbolic', style_class: 'os-person-icon'}));
            const names = new St.BoxLayout({orientation: Clutter.Orientation.VERTICAL, y_align: Clutter.ActorAlign.CENTER});
            names.add_child(new St.Label({text: p.realName, style_class: 'os-person-name'}));
            if (p.realName !== p.userName)
                names.add_child(new St.Label({text: p.userName, style_class: 'os-person-user'}));
            const school = personSchoolName(this._schools, p.userName);
            if (school)
                names.add_child(new St.Label({text: school, style_class: 'os-person-user'}));
            row.add_child(names);
            // Not focusable: the keyboard stays in the entry, where typing goes on.
            const button = new St.Button({child: row, style_class: 'os-person', can_focus: false, x_expand: true});
            if (i === this._sel)
                button.add_style_pseudo_class('selected');
            button.connect('clicked', () => {
                this._sel = i;
                this._picked = p.userName;
                // The same way as Enter, so the same 'next' handler starts the sign-in.
                this._dialog?._authPrompt?._entry?.clutter_text?.activate();
            });
            box.add_child(button);
        });
        if (this._more)
            box.add_child(new St.Label({text: this._text.narrow, style_class: 'os-person-more'}));
        box.show();
    }

    disable() {
        this._watch?.destroy();
        this._watch = null;
        this._publicWatch?.destroy();
        this._publicWatch = null;
        if (this._collectingId) {
            GLib.source_remove(this._collectingId);
            this._collectingId = 0;
        }
        this._feedbackDialog?.destroy();
        this._feedbackDialog = null;
        this._eraseDialog?.destroy();
        this._eraseDialog = null;
        this._removeDialog?.destroy();
        this._removeDialog = null;
        this._newPersonMark.set(false);
        this._freeNote?.destroy();
        this._freeNote = null;
        if (this._eraseKeyId) {
            global.stage.disconnect(this._eraseKeyId);
            this._eraseKeyId = 0;
        }
        this._brand?.destroy();
        this._brand = null;
        if (this._pollId) {
            GLib.source_remove(this._pollId);
            this._pollId = 0;
        }
        if (this._pendingId) {
            GLib.source_remove(this._pendingId);
            this._pendingId = 0;
        }
        this._language?.destroy();
        this._language = null;
        this._languageItem?.destroy();
        this._languageItem = null;
        this._unhookEntry();
        this._card?.close();
        this._card = null;
        this._shelf?.destroy();
        this._shelf = null;
        this._fab?.destroy();
        this._fab = null;
        const prompt = this._dialog?._authPrompt;
        for (const id of this._dialogIds)
            prompt?.disconnect(id);
        this._dialogIds = [];
        if (this._monitorsId) {
            Main.layoutManager.disconnect(this._monitorsId);
            this._monitorsId = 0;
        }
        this._matchBox?.destroy();
        this._matchBox = null;
        for (const undo of this._restore.reverse())
            undo();
        this._restore = [];
        this._dialog = null;
    }
}
