// The sign-in screen's side of several schools (settings design 6.7, 6.10): reading schools.json, asking the agent over the
// support socket (feedback.js request), and the dialog that removes a school. The logic is schools-model.js.

import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GObject from 'gi://GObject';
import St from 'gi://St';
import Pango from 'gi://Pango';
import Gettext from 'gettext';

import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';

import {request} from './feedback.js';
import {BUSY_TEXT, COPY, removeConfirmed, removeRequest, replyBusy, replyOk, schoolsState} from './schools-model.js';
import {fmt} from './text.js';

export const SCHOOLS_FILE = '/var/lib/os-public/schools.json';

// {schools, free}: schools-model.js schoolsState of the file's text.
export function loadSchools() {
    try {
        const [ok, bytes] = Gio.File.new_for_path(SCHOOLS_FILE).load_contents(null);
        return schoolsState(ok ? new TextDecoder().decode(bytes) : '');
    } catch (e) {
        if (e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.NOT_FOUND))
            return schoolsState(null);
        log(`os-login: ${SCHOOLS_FILE} unreadable: ${e.message ?? e}`);
        return schoolsState('');
    }
}

// How long select and remove may take: longer than the agent's own waits (support/host.rs SELECT_TIMEOUT 120 s for
// applying a school's settings, REMOVE_TIMEOUT 600 s), so the agent answers.
export const SELECT_OP_S = 150;
export const REMOVE_OP_S = 660;

// The agent's answer, or null for no socket or a broken reply. timeoutS: as feedback.js request.
export async function ask(req, timeoutS = undefined) {
    try {
        return await request(req, null, timeoutS);
    } catch (e) {
        log(`os-login: ${req.op}: ${e.message ?? e}`);
        return null;
    }
}

// Removing a school (design 6.7): the confirmation names the school and the Remove button works only while the entry says
// REMOVE. The screen changes by itself when the agent has rewritten schools.json.
export const RemoveDialog = GObject.registerClass(
class RemoveDialog extends ModalDialog.ModalDialog {
    _init({gettext, school}) {
        super._init({styleClass: 'os-help os-erase', destroyOnClose: true});
        const _ = gettext;
        this._school = school;
        this._busy = false;
        const body = new St.BoxLayout({style_class: 'os-help-body', orientation: Clutter.Orientation.VERTICAL});
        this.contentLayout.add_child(body);
        const title = new St.Label({text: fmt(_(COPY.removeTitle), school.name), style_class: 'os-help-title'});
        body.add_child(title);
        this.accessible_name = title.text;
        this._message = new St.Label({text: fmt(_(COPY.removeBody), school.name), style_class: 'os-help-hint'});
        this._message.clutter_text.line_wrap = true;
        this._message.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        body.add_child(this._message);
        this._entry = new St.Entry({style_class: 'os-help-text', can_focus: true, x_expand: true});
        this._entry.clutter_text.connect('text-changed', () => this._sync());
        body.add_child(this._entry);
        this._error = fmt(_(COPY.removeFailed), school.name);
        this.addButton({label: _('Cancel'), action: () => this.close(), key: Clutter.KEY_Escape});
        this._remove = this.addButton({label: _(COPY.removeButton), action: () => this._go(), default: false});
        this._sync();
        this.setInitialKeyFocus(this._entry);
    }

    _sync() {
        this._remove.reactive = !this._busy && removeConfirmed(this._entry.get_text());
        this._remove.can_focus = this._remove.reactive;
    }

    async _go() {
        if (this._busy || !removeConfirmed(this._entry.get_text()))
            return;
        this._busy = true;
        this._entry.reactive = false;
        this._sync();
        const reply = await ask(removeRequest(this._school.id), REMOVE_OP_S);
        if (replyOk(reply)) {
            this.close();
            return;
        }
        this._busy = false;
        this._entry.reactive = true;
        this._message.text = replyBusy(reply) ? Gettext.dgettext('os-system', BUSY_TEXT) : this._error;
        this._sync();
        // The pressed button was switched off and took the keyboard focus with it: without this neither Escape nor Tab works
        this._entry.grab_key_focus();
    }
});
