// The row of pill buttons at the bottom left of the login screen: Shut down, Browse as Guest, Apps, under the
// school line (a button whose menu selects a school and removes one, design 6.10). The notice
// (why a sign-in did not go through, with Retry when trying again can help) sits beside it, outside the login area.
// Apps lists the locked apps the school shows on the login screen, read from /var/lib/os-public/kiosk/<id>/.
// Feedback (feedback.js) is always there. Above everything, while IT collects diagnostics, one line says so.

import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import Pango from 'gi://Pango';
import GLib from 'gi://GLib';
import St from 'gi://St';

import * as CtrlAltTab from 'resource:///org/gnome/shell/ui/ctrlAltTab.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {setShelfHeight} from './area.js';
import {CORNER_RESERVE} from './feedback-model.js';
import {leavingRetry} from './focus.js';
import {cleanText, fmt} from './strings.js';

export const KIOSK_DIR = '/var/lib/os-public/kiosk';
const APP_ID = /^[a-z0-9][a-z0-9-]{0,30}$/;
const SHELF_MARGIN = 24;
const NOTICE_GAP = 16;

// One entry per app the login screen should show. An app the school keeps off the login screen has
// SystemAccount=true in its AccountsService record (kiosk.rs render_accounts); a signed_in app has no record at all
// (kiosk.rs ensure_window) and is left out the same way, with a log line.
export function readApps(dir = KIOSK_DIR) {
    const apps = [];
    try {
        const e = Gio.File.new_for_path(dir).enumerate_children('standard::name', Gio.FileQueryInfoFlags.NONE, null);
        for (let info = e.next_file(null); info; info = e.next_file(null)) {
            const id = info.get_name();
            if (APP_ID.test(id)) {
                const app = readApp(dir, id);
                if (app)
                    apps.push(app);
            }
        }
        e.close(null);
    } catch (err) {
        if (!err.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.NOT_FOUND))
            log(`os-login: kiosk list unreadable: ${err.message ?? err}`);
    }
    return apps.sort((a, b) => a.name.localeCompare(b.name));
}

function readApp(dir, id) {
    try {
        const base = `${dir}/${id}`;
        const [, bytes] = Gio.File.new_for_path(`${base}/launch.json`).load_contents(null);
        const name = cleanText(JSON.parse(new TextDecoder().decode(bytes))?.name, 80);
        const kf = new GLib.KeyFile();
        kf.load_from_file(`${base}/accountsservice`, GLib.KeyFileFlags.NONE);
        if (!name || kf.get_boolean('User', 'SystemAccount'))
            return null;
        const icon = GLib.file_test(`${base}/icon`, GLib.FileTest.IS_REGULAR) ? `${base}/icon` : null;
        const kind = JSON.parse(new TextDecoder().decode(bytes))?.kind?.type;
        return {id, name, user: `kiosk-${id}`, icon, needsNetwork: kind === 'web' || kind === 'pwa'};
    } catch (err) {
        log(`os-login: kiosk app ${id} unreadable: ${err.message ?? err}`);
        return null;
    }
}

function pill(iconName, label, onClick) {
    const box = new St.BoxLayout({style_class: 'os-pill-content'});
    box.add_child(new St.Icon({icon_name: iconName, style_class: 'os-pill-icon'}));
    box.add_child(new St.Label({text: label, y_align: Clutter.ActorAlign.CENTER}));
    const button = new St.Button({
        style_class: 'os-pill',
        child: box,
        can_focus: true,
        reactive: true,
        accessible_name: label,
    });
    button.connect('clicked', onClick);
    return button;
}

export class Shelf {
    // actions: {shutDown(), guest(), entry(), openApp(app), selectSchool(id), removeSchool(school)}
    // schoolMenu: schools-model.js schoolMenu(), null on a free computer.
    constructor(text, schoolMenu, actions) {
        this._actions = actions;
        this._text = text;
        this._apps = [];

        this.actor = new St.BoxLayout({style_class: 'os-shelf', orientation: Clutter.Orientation.VERTICAL});
        const collecting = new St.BoxLayout({style_class: 'os-login-collecting', x_align: Clutter.ActorAlign.START,
            visible: false});
        collecting.add_child(new St.Icon({icon_name: 'dialog-information-symbolic', style_class: 'os-pill-icon',
            y_align: Clutter.ActorAlign.CENTER}));
        collecting.add_child(new St.Label({text: text.collecting, y_align: Clutter.ActorAlign.CENTER}));
        this._collecting = collecting;
        this.actor.add_child(collecting);
        this._managed = new St.Button({
            style_class: 'os-login-managed',
            x_align: Clutter.ActorAlign.START,
            y_align: Clutter.ActorAlign.CENTER,
            can_focus: true,
            reactive: true,
            visible: false,
        });
        this._managed.connect('clicked', () => this._toggleSchools());
        this.actor.add_child(this._managed);
        this._row = new St.BoxLayout({style_class: 'os-shelf-row'});
        this.actor.add_child(this._row);

        this._row.add_child(pill('system-shutdown-symbolic', text.shutDown, () => actions.shutDown()));
        this._guest = pill('avatar-default-symbolic', text.guest, () => actions.guest());
        this._guest.hide();
        this._row.add_child(this._guest);
        this._appsButton = pill('view-app-grid-symbolic', text.apps, () => this._toggleApps());
        this._appsButton.hide();
        this._row.add_child(this._appsButton);

        this._noticeBox = new St.BoxLayout({style_class: 'os-notice', visible: false});
        this._notice = new St.Label({
            style_class: 'os-login-refusal',
            x_expand: true,
            y_align: Clutter.ActorAlign.CENTER,
        });
        this._notice.clutter_text.line_wrap = true;
        this._notice.clutter_text.ellipsize = Pango.EllipsizeMode.NONE;
        this._noticeBox.add_child(this._notice);
        this._retry = new St.Button({
            label: text.retry,
            style_class: 'os-notice-retry',
            can_focus: true,
            reactive: true,
            y_align: Clutter.ActorAlign.CENTER,
        });
        this._retry.connect('clicked', () => this._onRetry?.());
        this._noticeBox.add_child(this._retry);

        // Lives in the shield group, so it goes away together with the login dialog when the card is up.
        Main.layoutManager.screenShieldGroup.add_child(this.actor);
        Main.layoutManager.screenShieldGroup.add_child(this._noticeBox);
        // Tab moves the focus only inside a focus group, and the login dialog is one of its own: the shelf is another, reached
        // with Ctrl+Alt+Tab like GNOME's top bar. addGroup makes it a focus group and drops it when the actor is destroyed.
        Main.ctrlAltTabManager.addGroup(this.actor, text.bottomBar, 'system-shutdown-symbolic',
            {sortGroup: CtrlAltTab.SortGroup.BOTTOM});
        // The notice is in no focus group, and showNotice puts the focus on Retry: without this neither Tab nor the arrows
        // leave it (seen on 20261221.91). Captured on the stage, where the shell takes Tab first (setup.js).
        this._tabHandler = global.stage.connect('captured-event', (stage, event) => {
            if (event.type() !== Clutter.EventType.KEY_PRESS || stage.get_key_focus() !== this._retry)
                return Clutter.EVENT_PROPAGATE;
            const key = event.get_key_symbol();
            if (key !== Clutter.KEY_Tab && key !== Clutter.KEY_ISO_Left_Tab)
                return Clutter.EVENT_PROPAGATE;
            // Ctrl+Alt+Tab stays GNOME's.
            if (event.get_state() & (Clutter.ModifierType.CONTROL_MASK | Clutter.ModifierType.MOD1_MASK))
                return Clutter.EVENT_PROPAGATE;
            const backward = key === Clutter.KEY_ISO_Left_Tab || (event.get_state() & Clutter.ModifierType.SHIFT_MASK) !== 0;
            leavingRetry(backward, this._guest, this._actions.entry())?.grab_key_focus();
            return Clutter.EVENT_STOP;
        });
        this._monitorsId = Main.layoutManager.connect('monitors-changed', () => this._reposition());
        this._allocId = this.actor.connect('notify::height', () => this._reposition());
        this.actor.connect('notify::width', () => this._reposition());
        this.setSchools(schoolMenu);
        this.refreshApps();
    }

    // The button of the school line: where the focus goes back to after a dialog opened from its menu.
    get schoolButton() {
        return this._managed;
    }

    // The school line and what its menu lists, or nothing on a free computer. An open menu closes: it is out of date.
    setSchools(menu) {
        if (this._menu && JSON.stringify(menu) !== JSON.stringify(this._schoolMenu))
            this._scheduleClose();
        this._schoolMenu = menu;
        this._managed.label = menu?.label ?? '';
        this._managed.accessible_name = menu?.label ?? '';
        this._managed.visible = !!menu;
        this._reposition();
    }

    // onRetry null: no Retry button.
    showNotice(text, onRetry) {
        this._notice.text = text;
        this._onRetry = onRetry;
        this._retry.visible = onRetry !== null;
        this._noticeBox.show();
        this._reposition();
        if (onRetry)
            this._retry.grab_key_focus();
    }

    hideNotice() {
        this._onRetry = null;
        this._noticeBox.hide();
    }

    // "IT is collecting diagnostic info from this computer." while status.json says so.
    setCollecting(on) {
        this._collecting.visible = on;
        this._reposition();
    }

    setGuestAvailable(available) {
        this._guest.visible = available;
        this._reposition();
    }

    // An open Apps menu closes when the apps changed under it (new settings while the login screen is up).
    refreshApps() {
        const apps = readApps();
        if (this._menu && JSON.stringify(apps) !== JSON.stringify(this._apps))
            this._scheduleClose();
        this._apps = apps;
        this._appsButton.visible = this._apps.length > 0;
        this._reposition();
    }

    _reposition() {
        const mon = Main.layoutManager.primaryMonitor;
        if (!mon)
            return;
        const [, natH] = this.actor.get_preferred_height(-1);
        const [, natW] = this.actor.get_preferred_width(-1);
        setShelfHeight(natH + 2 * SHELF_MARGIN);
        const rtl = Clutter.get_default_text_direction() === Clutter.TextDirection.RTL;
        const bottom = mon.y + mon.height - SHELF_MARGIN;
        const x = rtl ? mon.x + mon.width - SHELF_MARGIN - natW : mon.x + SHELF_MARGIN;
        this.actor.set_position(x, bottom - natH);
        // The parent is a bin layout, which in RTL pushes a child to the far edge whatever its x: put it back.
        this.actor.translation_x = rtl ? -SHELF_MARGIN : 0;

        const width = Math.max(mon.width - natW - 2 * SHELF_MARGIN - NOTICE_GAP - CORNER_RESERVE, 0);
        this._noticeBox.width = width;
        // A horizontal box asks its children for their height without a width, which is one line however long the text is.
        const [, retryW] = this._retry.visible ? this._retry.get_preferred_width(-1) : [0, 0];
        const noticeH = Math.max(this._noticeBox.get_preferred_height(width)[1],
            this._notice.get_preferred_height(width - retryW - NOTICE_GAP)[1]);
        this._noticeBox.height = noticeH;
        this._noticeBox.set_position(
            rtl ? mon.x + CORNER_RESERVE : mon.x + SHELF_MARGIN + natW + NOTICE_GAP, bottom - noticeH);
        this._noticeBox.translation_x = rtl ? CORNER_RESERVE - (mon.width - width) : 0;
    }

    _toggleApps() {
        this._toggleMenu(this._appsButton, menu => {
            for (const app of this._apps) {
                const icon = new St.Icon({style_class: 'os-app-icon'});
                if (app.icon)
                    icon.gicon = new Gio.FileIcon({file: Gio.File.new_for_path(app.icon)});
                else
                    icon.icon_name = 'application-x-executable-symbolic';
                this._addItem(menu, icon, app.name, () => this._actions.openApp(app));
            }
        });
    }

    // With several schools: the schools (a tick on the selected one), then a removal for each. With one: its removal.
    _toggleSchools() {
        const menu = this._schoolMenu;
        if (!menu)
            return;
        this._toggleMenu(this._managed, popup => {
            if (menu.several) {
                for (const school of menu.schools) {
                    const icon = new St.Icon({style_class: 'os-app-icon'});
                    if (school.logo)
                        icon.gicon = new Gio.FileIcon({file: Gio.File.new_for_path(school.logo)});
                    else
                        icon.icon_name = 'system-users-symbolic';
                    this._addItem(popup, icon, school.selected ? `${school.name} ✓` : school.name,
                        () => this._actions.selectSchool(school.id));
                }
                popup.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
            }
            for (const school of menu.schools) {
                this._addItem(popup, new St.Icon({icon_name: 'user-trash-symbolic', style_class: 'os-app-icon'}),
                    fmt(this._text.removeSchool, school.name), () => this._actions.removeSchool(school));
            }
        });
    }

    _addItem(menu, icon, text, onActivate) {
        const item = new PopupMenu.PopupBaseMenuItem();
        item.add_child(icon);
        const label = new St.Label({text, y_align: Clutter.ActorAlign.CENTER});
        item.add_child(label);
        item.label_actor = label;
        item.connect('activate', () => {
            this._scheduleClose();
            onActivate();
        });
        menu.addMenuItem(item);
    }

    // One menu at a time, under `source`: fill(menu) adds the items.
    _toggleMenu(source, fill) {
        if (this._menu) {
            this._closeMenu();
            return;
        }
        const menu = new PopupMenu.PopupMenu(source, 0.0, St.Side.BOTTOM);
        // The box pointer aims at the middle of its source by default: line the menu up with the button instead.
        menu.setSourceAlignment(0.0);
        fill(menu);
        Main.uiGroup.add_child(menu.actor);
        menu.actor.hide();
        this._menu = menu;
        this._menuManager = new PopupMenu.PopupMenuManager(source);
        this._menuManager.addMenu(menu);
        menu.connect('open-state-changed', (m, open) => {
            if (!open)
                this._scheduleClose();
        });
        menu.open();
    }

    // Never destroy the menu inside its own signal emission.
    _scheduleClose() {
        if (this._closeId)
            return;
        this._closeId = GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
            this._closeId = 0;
            this._closeMenu();
            return GLib.SOURCE_REMOVE;
        });
    }

    _closeMenu() {
        if (this._menu) {
            const m = this._menu;
            this._menu = null;
            m.destroy();
        }
        this._menuManager = null;
    }

    destroy() {
        if (this._closeId)
            GLib.source_remove(this._closeId);
        this._closeId = 0;
        this._closeMenu();
        Main.layoutManager.disconnect(this._monitorsId);
        global.stage.disconnect(this._tabHandler);
        this.actor.destroy();
        this._noticeBox.destroy();
    }
}
