// The Feedback dialog (plan 2026-11-05 Task 6, design 4–5; design 2026-12-18 §6.11): a description (required), on the
// sign-in screen an optional address for the answer and, if the student ticks it, a screenshot of the screen as it was before the dialog opened; sent to the agent over
// /run/os-support/support.sock and answered with a ticket number, "saved" (offline) or why not. The same file is in
// os-login@arbellalabs.com (session "login") and os-managed@arbellalabs.com (session "desktop"); the caller passes
// its gettext for the os-login catalogue. The logic is feedback-model.js; this file is only the widgets and the IO, all of
// it asynchronous: nothing here blocks the shell. Who is asking is the agent's business (peer credentials), not this dialog's.
//
// Every state is on screen as it happens (form, sending, the outcome), so each can be seen and screenshotted from the real flow.

import Clutter from 'gi://Clutter';
import Cogl from 'gi://Cogl';
import GdkPixbuf from 'gi://GdkPixbuf';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import Pango from 'gi://Pango';
import Shell from 'gi://Shell';
import St from 'gi://St';

import * as Animation from 'resource:///org/gnome/shell/ui/animation.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';
import {CheckBox} from 'resource:///org/gnome/shell/ui/checkBox.js';

import {
    COPY, MAX_SCREENSHOT_BYTES, MAX_TEXT, POLL_MS,
    afterStatus, afterSubmit, buildSubmit, canSend, counterText, encode, fabPosition, message, parseReply, statusRequest, validReplyEmail,
} from './feedback-model.js';

export const SOCKET = '/run/os-support/support.sock';
const PREVIEW_WIDTH = 160;
// A screenshot over the limit is scaled down to this width once; still too big, and there is nothing to attach.
const SHRINK_WIDTH = 1920;
// Connect, write and read, each; the default of request(). Callers whose work takes longer pass their own.
const IO_TIMEOUT_S = 10;

Gio._promisify(Gio.SocketClient.prototype, 'connect_async');
Gio._promisify(Gio.OutputStream.prototype, 'write_bytes_async');
Gio._promisify(Gio.DataInputStream.prototype, 'read_line_async');
Gio._promisify(Shell.Screenshot.prototype, 'screenshot');

const ICONS = {
    sent: 'check-symbolic',
    queued: 'network-offline-symbolic',
    rate_limited: 'alarm-symbolic',
    error: 'dialog-warning-symbolic',
};

// One request line, one reply line. Throws when the socket is missing or refuses; null for a reply that is not JSON.
// timeoutS bounds the connect, the write and the wait for the reply (the default is for a quick answer).
export async function request(req, cancellable, timeoutS = IO_TIMEOUT_S) {
    const client = new Gio.SocketClient({timeout: timeoutS});
    const conn = await client.connect_async(new Gio.UnixSocketAddress({path: SOCKET}), cancellable);
    try {
        const out = conn.get_output_stream();
        let data = new TextEncoder().encode(encode(req));
        while (data.length > 0) {
            const n = await out.write_bytes_async(new GLib.Bytes(data), GLib.PRIORITY_DEFAULT, cancellable);
            data = data.subarray(n);
        }
        const input = new Gio.DataInputStream({base_stream: conn.get_input_stream(), close_base_stream: false});
        const [line] = await input.read_line_async(GLib.PRIORITY_DEFAULT, cancellable);
        return parseReply(line ? new TextDecoder().decode(line) : '');
    } finally {
        conn.close(null);
    }
}

function pixbufAt(bytes, width) {
    return GdkPixbuf.Pixbuf.new_from_stream_at_scale(Gio.MemoryInputStream.new_from_bytes(bytes), width, -1, true, null);
}

// The whole screen as PNG bytes in memory, never on disk; null when it cannot be had within MAX_SCREENSHOT_BYTES.
async function captureScreen() {
    const stream = Gio.MemoryOutputStream.new_resizable();
    await new Shell.Screenshot().screenshot(false, stream);
    stream.close(null);
    const bytes = stream.steal_as_bytes();
    if (bytes.get_size() <= MAX_SCREENSHOT_BYTES)
        return bytes;
    const [ok, buffer] = pixbufAt(bytes, SHRINK_WIDTH).save_to_bufferv('png', [], []);
    const smaller = ok ? new GLib.Bytes(buffer) : null;
    return smaller && smaller.get_size() <= MAX_SCREENSHOT_BYTES ? smaller : null;
}

// A PREVIEW_WIDTH (logical px) thumbnail of the PNG, sharp on HiDPI.
function thumbnail(bytes) {
    const scale = St.ThemeContext.get_for_stage(global.stage).scale_factor;
    const pb = pixbufAt(bytes, PREVIEW_WIDTH * scale);
    const content = St.ImageContent.new_with_preferred_size(pb.width, pb.height);
    content.set_bytes(global.stage.context.get_backend().get_cogl_context(), pb.read_pixel_bytes(),
        pb.has_alpha ? Cogl.PixelFormat.RGBA_8888 : Cogl.PixelFormat.RGB_888, pb.width, pb.height, pb.rowstride);
    return new St.Widget({content, width: pb.width, height: pb.height});
}

export const FeedbackDialog = GObject.registerClass(
class FeedbackDialog extends ModalDialog.ModalDialog {
    _init({session, gettext}) {
        super._init({styleClass: 'os-feedback', destroyOnClose: true});
        this._session = session;
        this._ = gettext;
        this._png = null;
        this._capturing = false;
        this._sending = false;
        this._gone = false;
        this._timeoutId = 0;
        this._cancellable = new Gio.Cancellable();
        this.connect('destroy', () => this._onDestroy());
        const _ = this._;

        const body = new St.BoxLayout({style_class: 'os-feedback-body', orientation: Clutter.Orientation.VERTICAL});
        this.contentLayout.add_child(body);
        const title = new St.Label({text: _(COPY.title), style_class: 'os-feedback-title'});
        body.add_child(title);
        this.accessible_name = title.text;

        this._form = new St.BoxLayout({style_class: 'os-feedback-form', orientation: Clutter.Orientation.VERTICAL});
        body.add_child(this._form);

        // The prompt sits above the box, not in it: StEntry gives its hint actor one line, so a hint that wraps loses its end
        // (the 1.0 dialog cut "personal details" off), and a longer language would lose more.
        const prompt = new St.Label({text: _(COPY.placeholder), style_class: 'os-feedback-hint', x_expand: true});
        prompt.clutter_text.line_wrap = true;
        prompt.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        this._form.add_child(prompt);
        this._entry = new St.Entry({style_class: 'os-feedback-text', can_focus: true, x_expand: true});
        this._entry.accessible_name = prompt.text;
        const ct = this._entry.clutter_text;
        ct.set({single_line_mode: false, activatable: false, line_wrap: true, max_length: MAX_TEXT});
        ct.line_wrap_mode = Pango.WrapMode.WORD_CHAR;
        ct.connect('text-changed', () => this._syncForm());
        this._form.add_child(this._entry);

        // The answer address: the sign-in screen only, where nobody is signed in to be answered on the platform.
        this._email = null;
        if (this._session === 'login') {
            this._email = new St.Entry({style_class: 'os-feedback-text os-feedback-email', can_focus: true, x_expand: true});
            const emailHint = new St.Label({text: _(COPY.replyEmail), style_class: 'os-feedback-hint'});
            emailHint.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
            this._email.hint_actor = emailHint;
            this._email.accessible_name = emailHint.text;
            this._email.clutter_text.connect('text-changed', () => this._syncForm());
            this._form.add_child(this._email);
            this._emailInvalid = new St.Label({text: _(COPY.replyEmailInvalid), style_class: 'os-feedback-invalid',
                visible: false});
            this._form.add_child(this._emailInvalid);
        }

        this._counter = new St.Label({style_class: 'os-feedback-counter', x_align: Clutter.ActorAlign.END, visible: false});
        this._form.add_child(this._counter);

        this._attach = new CheckBox(_(COPY.attach));
        this._attach.add_style_class_name('os-feedback-attach');
        this._attach.visible = false;
        this._attach.connect('notify::checked', () => this._syncForm());
        this._form.add_child(this._attach);

        this._preview = new St.Bin({style_class: 'os-feedback-preview', x_align: Clutter.ActorAlign.START, visible: false});
        this._form.add_child(this._preview);

        // The outcome, in place of the form: an icon (a spinner while sending) and one sentence.
        this._result = new St.BoxLayout({style_class: 'os-feedback-result', visible: false});
        this._resultIcon = new St.Bin({style_class: 'os-feedback-result-icon', y_align: Clutter.ActorAlign.START});
        this._result.add_child(this._resultIcon);
        this._resultText = new St.Label({style_class: 'os-feedback-result-text', x_expand: true,
            y_align: Clutter.ActorAlign.CENTER});
        this._resultText.clutter_text.line_wrap = true;
        this._resultText.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        this._result.add_child(this._resultText);
        body.add_child(this._result);

        this._showForm();
        this.setInitialKeyFocus(this._entry);
    }

    // The screen is taken before the dialog shows, whether or not the student will attach it.
    open() {
        if (this._capturing || this.state !== ModalDialog.State.CLOSED)
            return true;
        this._capturing = true;
        captureScreen().catch(e => {
            log(`os-feedback: screenshot failed: ${e.message ?? e}`);
            return null;
        }).then(bytes => {
            this._capturing = false;
            if (this._gone)
                return;
            this._setScreenshot(bytes);
            super.open();
        });
        return true;
    }

    _setScreenshot(bytes) {
        this._png = null;
        if (!bytes)
            return;
        try {
            this._preview.set_child(thumbnail(bytes));
            this._png = bytes;
        } catch (e) {
            log(`os-feedback: screenshot preview failed: ${e.message ?? e}`);
        }
        // Without a screenshot there is nothing to tick.
        this._attach.visible = this._png !== null;
    }

    _syncForm() {
        const text = this._entry.get_text();
        const counter = counterText(text);
        this._counter.text = counter ?? '';
        this._counter.visible = counter !== null;
        this._preview.visible = this._png !== null && this._attach.checked;
        const replyEmail = this._email?.get_text() ?? '';
        const trimmed = replyEmail.trim();
        // The hint shows only for something typed that is not an address; an empty field is fine.
        if (this._emailInvalid)
            this._emailInvalid.visible = trimmed !== '' && !validReplyEmail(trimmed);
        const ready = canSend({text, replyEmail});
        if (this._sendButton) {
            this._sendButton.reactive = ready;
            this._sendButton.can_focus = ready;
        }
    }

    _showForm() {
        this._form.show();
        this._result.hide();
        this.setButtons([
            {label: this._(COPY.cancel), action: () => this.close(), key: Clutter.KEY_Escape},
            // The buttons are replaced once sending starts: not inside the click that started it.
            {label: this._(COPY.send), action: () => this._later(() => this._send())},
        ]);
        this._sendButton = this.buttonLayout.get_last_child();
        this._sendButton.add_style_class_name('os-feedback-send');
        this._syncForm();
    }

    // outcome: {state: 'sending'} or what feedback-model's afterSubmit / afterStatus decided.
    _showResult(outcome) {
        if (this._gone)
            return;
        this._form.hide();
        this._result.show();
        this._result.set_style_class_name(`os-feedback-result os-feedback-${outcome.state.replace('_', '-')}`);
        if (outcome.state === 'sending') {
            const spinner = new Animation.Spinner(24);
            this._resultIcon.set_child(spinner);
            spinner.play();
        } else {
            this._resultIcon.set_child(new St.Icon({
                icon_name: ICONS[outcome.state] ?? ICONS.error,
                fallback_icon_name: 'dialog-information-symbolic',
                style_class: 'os-feedback-icon',
            }));
        }
        this._resultText.text = message(outcome, this._);
        this._sendButton = null;
        this.setButtons([{label: this._(COPY.close), action: () => this.close(), key: Clutter.KEY_Escape}]);
        this.buttonLayout.get_first_child()?.grab_key_focus();
    }

    async _send() {
        if (this._sending || !canSend({text: this._entry.get_text(), replyEmail: this._email?.get_text() ?? ''}))
            return;
        this._sending = true;
        let req;
        try {
            const attach = this._png !== null && this._attach.checked;
            req = buildSubmit({
                text: this._entry.get_text(),
                session: this._session,
                replyEmail: this._email?.get_text() ?? '',
                screenshot: attach ? GLib.base64_encode(this._png.toArray()) : null,
                attach,
            });
        } catch (e) {
            log(`os-feedback: ${e.message ?? e}`);
            this._showResult({state: 'error'});
            return;
        }
        this._showResult({state: 'sending'});
        // Not cancelled by closing: a request the student sent goes, even if the dialog is closed at once.
        const submitted = afterSubmit(await this._ask(req, null));
        if (submitted.state !== 'queued') {
            this._showResult(submitted);
            return;
        }
        const start = GLib.get_monotonic_time();
        for (;;) {
            if (!await this._wait(POLL_MS))
                return;
            const reply = await this._ask(statusRequest(submitted.clientId), this._cancellable);
            const next = afterStatus(reply, (GLib.get_monotonic_time() - start) / 1000);
            if (next.state !== 'poll') {
                this._showResult(next);
                return;
            }
        }
    }

    // null when the socket is missing, refuses or breaks: feedback-model decides what that means.
    async _ask(req, cancellable) {
        try {
            return await request(req, cancellable);
        } catch (e) {
            if (!e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                log(`os-feedback: ${SOCKET}: ${e.message ?? e}`);
            return null;
        }
    }

    _later(fn) {
        GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
            if (!this._gone)
                fn();
            return GLib.SOURCE_REMOVE;
        });
    }

    // false once the dialog is gone.
    _wait(ms) {
        return new Promise(resolve => {
            if (this._gone) {
                resolve(false);
                return;
            }
            this._timeoutId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => {
                this._timeoutId = 0;
                resolve(!this._gone);
                return GLib.SOURCE_REMOVE;
            });
        });
    }

    _onDestroy() {
        this._gone = true;
        this._cancellable.cancel();
        if (this._timeoutId) {
            GLib.source_remove(this._timeoutId);
            this._timeoutId = 0;
        }
    }
});

// The one way in to the dialog (design 2026-12-18 §6.11): a small round button that is always on screen at the bottom right
// of the primary monitor (bottom left in a right-to-left language, where the shelf is on the right), `bottom` px above the
// bottom edge (the login screen lifts it over the stock accessibility button, see fabPosition). `parent` is the actor it
// lives in (the login screen's shield group, so it goes with the login dialog); without one it is top chrome of the shell.
// Its text is the accessible name; the caller passes the translated word and what to do on a click.
export const FeedbackFab = GObject.registerClass(
class FeedbackFab extends St.Button {
    _init(label, onClick, parent = null, bottom = undefined) {
        super._init({
            style_class: 'os-feedback-fab',
            child: new St.Icon({
                icon_name: 'help-browser-symbolic',
                fallback_icon_name: 'dialog-question-symbolic',
                icon_size: 20,
            }),
            can_focus: true,
            reactive: true,
            track_hover: true,
            accessible_name: label,
        });
        this._bottom = bottom;
        this.connect('clicked', onClick);
        this._monitorsId = Main.layoutManager.connect('monitors-changed', () => this._place());
        this.connect('destroy', () => {
            Main.layoutManager.disconnect(this._monitorsId);
            this._monitorsId = 0;
        });
        if (parent)
            parent.add_child(this);
        else
            Main.layoutManager.addTopChrome(this);
        this._place();
    }

    _place() {
        const mon = Main.layoutManager.primaryMonitor;
        if (!mon)
            return;
        const [, w] = this.get_preferred_width(-1);
        const [, h] = this.get_preferred_height(-1);
        const rtl = Clutter.get_default_text_direction() === Clutter.TextDirection.RTL;
        const at = fabPosition(mon, {w, h}, rtl, this._bottom);
        this.set_position(at.x, at.y);
        // A bin layout parent pushes a child to the far edge in right-to-left whatever its x: put it back.
        this.translation_x = 0;
    }
});
