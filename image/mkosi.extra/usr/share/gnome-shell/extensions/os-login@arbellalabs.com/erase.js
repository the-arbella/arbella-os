// The erase confirmation (settings design 6.6): Ctrl+Alt+Shift+R on the sign-in screen opens this dialog (every computer
// may be erased); the Erase button works only while the entry says ERASE. The request goes over the support socket (feedback.js request); the logic is erase-model.js.

import Clutter from 'gi://Clutter';
import GObject from 'gi://GObject';
import St from 'gi://St';
import Pango from 'gi://Pango';

import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';

import {request} from './feedback.js';
import {COPY, ERASE_REQUEST, eraseConfirmed, eraseStarted} from './erase-model.js';

export const EraseDialog = GObject.registerClass(
class EraseDialog extends ModalDialog.ModalDialog {
    _init({gettext}) {
        super._init({styleClass: 'os-feedback os-erase', destroyOnClose: true});
        const _ = gettext;
        this._busy = false;
        const body = new St.BoxLayout({style_class: 'os-feedback-body', orientation: Clutter.Orientation.VERTICAL});
        this.contentLayout.add_child(body);
        const title = new St.Label({text: _(COPY.title), style_class: 'os-feedback-title'});
        body.add_child(title);
        this.accessible_name = title.text;
        this._message = new St.Label({text: _(COPY.body), style_class: 'os-feedback-hint'});
        this._message.clutter_text.line_wrap = true;
        this._message.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        body.add_child(this._message);
        this._entry = new St.Entry({style_class: 'os-feedback-text', can_focus: true, x_expand: true});
        this._entry.clutter_text.connect('text-changed', () => this._sync());
        body.add_child(this._entry);
        this._error = _(COPY.error);
        this.addButton({label: _('Cancel'), action: () => this.close(), key: Clutter.KEY_Escape});
        this._erase = this.addButton({label: _(COPY.erase), action: () => this._go(), default: false});
        this._sync();
        this.setInitialKeyFocus(this._entry);
    }

    _sync() {
        this._erase.reactive = !this._busy && eraseConfirmed(this._entry.get_text());
        this._erase.can_focus = this._erase.reactive;
    }

    async _go() {
        if (this._busy || !eraseConfirmed(this._entry.get_text()))
            return;
        this._busy = true;
        this._entry.reactive = false;
        this._sync();
        let reply = null;
        try {
            reply = await request(ERASE_REQUEST, null);
        } catch (e) {
            log(`os-erase: ${e.message ?? e}`);
        }
        // Started: the computer restarts in a moment, the dialog stays as it is.
        if (eraseStarted(reply))
            return;
        this._busy = false;
        this._entry.reactive = true;
        this._message.text = this._error;
        this._sync();
        // As in schools.js: a button pressed with the pointer took the keyboard focus with it, and Escape and Tab need it
        this._entry.grab_key_focus();
    }
});
