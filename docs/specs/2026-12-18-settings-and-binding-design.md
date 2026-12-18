# Settings, joining and distribution

Status: approved by the owner 2026-12-18. Supersedes: the seed (`docs/protocol.md` §3.8,
§4.9), school keys (`docs/specs/2026-11-04-school-key-cli-design.md`), the signed heartbeat, the CLI publish flow
(`docs/protocol.md` §4), settings formats 1-3 (`core/bundle/docs/manifest-spec.md`) and
`docs/specs/2026-11-25-reset-keeps-settings-design.md`.

File and module names below are those before the rename to `os` (`docs/specs` keeps history): `core/mastersos-agent`
is now `core/agent`, `core/mastersos-bundle` `core/bundle`, `core/mastersos-cli` `core/cli`,
`core/mastersos-installer` `core/installer`, and patch 0007 is `0007-issuer-profile.patch`.

## 1. Intent

Arbella OS grew its settings over many rounds: three formats at once, a seed on the install stick that repeats part
of the settings, a school key that IT must keep, sign with and renew every month, and many keys that are dead,
duplicated or written in two ways. The owner asked for a review with one question in mind: if a school had to run
everything itself, what would be needed, what could go, and what must be hardened. The answer is not full self-hosting.
It is a smaller, simpler system with one owner of identity and settings: the platform.

After this change:

- **One install stick for everybody.** No seed. A computer starts free.
- **Joining works like Chromebook enrolment.** A free computer joins a school when a member of that school signs in
  on it for the first time. Joining is a relationship that makes the school's
  settings apply; it is not an anti-theft lock.
- **Sign-in is only through the platform.** Its address and public keys are part of the OS release image.
- **The platform signs the settings and encrypts them with the school's content key.** No school signing key, no IT
  ceremony, no monthly heartbeat. A package file is unreadable wherever it is stored or copied.
- **One settings format**, with a short list of keys (§5). A group's setting replaces the default's whole setting.
- **Ctrl+Alt+Shift+R on the sign-in screen erases the computer**, its school included. It is the only factory reset.

## 2. Goals, non-goals, anti-goals

Goals:

- Delete every key, file and mechanism that is dead, duplicated or no longer needed (§5.4, §9).
- One way to do each thing: one format, one reset, one sign-in, one signer, one place for each setting.
- Write down what the platform must provide, as a contract in this repository, so that any server that meets it works
  (§7). The OS depends on the contract, never on the platform's code.
- Harden what the review found weak (§8).

Non-goals:

- Running without a platform (self-hosting). Rejected by the owner 2026-12-18: the review uses it only as a lens.
- Any standard OIDC issuer other than the platform. Schools' own identity providers sit behind the platform.
- Enterprise Wi-Fi (802.1X). Removed; added back when a school needs it.
- Anti-theft beyond the firmware password (§8.6).
- Compatibility with installed computers. None need it: test computers are reinstalled, and the first school's ten
  computers go live on the current release and are reinstalled once when this ships (§10).

Anti-goals (a failure even if it works):

- A second way to do something "just in case": a fallback signer, a local account path, a legacy format reader.
- A student who can stay on a school computer without the school's settings while signed in with a school account.
- Secrets or private keys on the computer's unencrypted disk.

## 3. Constraints

- The repository is public: no school, host, account or person data. The platform's address and public keys enter
  the image at release build time from the release environment, never from the tree (§6.1).
- `image/patches/authd-oidc/*.patch` are checked byte for byte; changing what the broker does means a new revision of
  a patch, made on purpose, with its checksum updated (§9.3).
- Protocol v1 (`docs/protocol.md`) is unfrozen by this design; it is replaced by protocol v2 (§7).
- Joining, reset, settings acceptance and recovery-key escrow are a state machine with an outside party (the platform)
  and are covered by a formal model before they are built (§11).

## 4. Approaches

Each choice below was made by the owner on 2026-12-18 in conversation.

| Question | Considered | Chosen and why |
|---|---|---|
| How a computer learns its school | (a) a seed file on the install stick (today); (b) the first person who signs in; (c) only people with an enrolment permission, as ChromeOS | (b), any member (owner: simpler than a permission). One stick for everybody. |
| Where sign-in goes before joining | (a) the platform's address in the image; (b) type an email, look the school up on its own domain | (a). Sign-in is only through the platform (owner); (b) only serves self-hosting, which is out of scope. |
| Does joining survive a reinstall | (a) kept on the computer only; (b) also kept on the platform by serial number, like Chromebook forced re-enrolment | (a) (owner). The erase shortcut removes it anyway, and the next member who signs in joins again. |
| Forced versus optional joining | a school setting "force joining" | Dropped (owner): joining is just a relationship. Anyone can erase a computer with the shortcut; the next member who signs in joins it again. |
| Who signs settings | (a) the school's own key (today); (b) the platform | (b). The platform already decides who is an administrator on every computer, so a school key cannot stop a compromised platform, while it costs IT a key ceremony and a monthly re-signing. |
| Is the package encrypted | (a) no: TLS and the platform's storage encryption only; (b) yes, with one content key per school | (b) (owner). Settings also hold free-form content (scripts, files, exam vendors' managed configurations, printer addresses) and personal data (sign-in names in `match`); only whole-file encryption covers them, and it lets packages be served from plain storage or a CDN. |
| IT emergency account | (a) `itadmin` from the settings (today); (b) `root` with a password from the settings; (c) none | (c) (owner). Root stays locked as in Ubuntu. IT signs in with a platform administrator account. |
| How defaults and groups combine | (a) merge plus `drop` lists (today); (b) a group's setting replaces the default's; (c) no defaults | (b). One rule, no removal lists; the cost is repeating a list when a group adds one item. |
| Guest | (a) a real switch; (b) always on, as today | (b) (owner). The setting is removed. |
| Wi-Fi | (a) personal (PSK) and enterprise; (b) personal only | (b) (owner). |
| Chrome version control | update window, pause | Pause only (owner): it protects exam weeks; the window adds little. |

## 5. The settings

### 5.1 Shape

One signed package per school: `settings.toml` plus the files it names under `files/` (icons, logo, inject scripts,
managed configurations, files to place). The package archive layout and its content digest stay as they are
(`archive.rs`, `content_digest`); what changes is the signer (§6.4).

Four tables and two lists:

- `[school]`: about the school.
- `[device_defaults]` and `[[device_group]]`: what the school sets on its computers. Applied at boot.
- `[[device]]`: single computers: which group, lock, asset id and location.
- `[user_defaults]` and `[[user_group]]`: what a person sees and may do in their session. Chosen at sign-in.

**The one combination rule:** a group that writes a setting replaces the default's whole value of that setting; a
setting the group does not write is the default's. Lists are replaced whole (a group that wants the default Wi-Fi
plus one more writes both). The exception is `chrome_policy`: each policy name is its own setting, so a group
overrides single policies. Nothing removes a default; a group that needs "none" writes an empty list or the opposite
policy value.

### 5.2 Complete example

```toml
format = 1
version = 12                          # written by the platform at publish
issued_at = "2027-01-05T08:00:00Z"    # written by the platform at publish

[school]
id = "0193a0c2-0000-7000-8000-000000000001"   # written by the platform at publish
name = "Example School"
timezone = "Asia/Bangkok"
locale = "en_US.UTF-8"
logo = "files/logo.png"
update_mirror = "https://mirror.example.org/arbella/"   # optional

# ---------- computers ----------
[device_defaults]
update_channel = "stable"
wifi = [{ ssid = "Example-Staff", password = "correct horse battery staple" }]
printers = [{ name = "Library", uri = "ipp://printer.example.org/ipp/print" }]
chrome_pause_until = 2027-01-12

[device_defaults.apps.kiosk.exam]
name = "Exam"
url = "https://exam.example.com/"
allow = ["example.com", "cdn.example.net"]
platform = "chromeos"
inject = "files/exam.js"
show_on = ["login_screen"]
extensions = [{ id = "abcdefghijklmnopabcdefghijklmnop", update_url = "https://exam.example.com/update.xml" }]

[device_defaults.apps.kiosk.geometry]
name = "Geometry"
flatpak = "org.example.Geometry"
show_on = ["login_screen", "desktop"]

[[device_group]]
id = "grade-3"
name = "Grade 3 cart"
wifi = [
  { ssid = "Example-Staff", password = "correct horse battery staple" },
  { ssid = "Example-Lab", hidden = true, password = "lab password here" },
]
files = [{ dest = "/etc/skel/Desktop/rules.pdf", src = "files/rules.pdf" }]
scripts = [{ path = "files/setup-lab.sh", timeout_secs = 300 }]

[[device]]
serial = "PF2ABC12"
group = "grade-3"
asset_id = "A-1043"
location = "Room 12"

[[device]]
serial = "PF2ABC99"
locked = { message = "This computer is reported lost. Please return it to the school office." }

# ---------- people ----------
[user_defaults]
preset = "learning"
home = "tidy"
chrome_policy = { URLBlocklist = ["tiktok.com"] }

[user_defaults.apps]
web = [{ name = "Classroom", url = "https://classroom.example.com/", icon = "files/classroom.png" }]
flatpak = ["org.example.Paint"]

[[user_group]]
id = "teachers"
name = "Teachers"
match = { class_role = ["teacher", "assistant"] }
preset = "full"
home = "keep"
chrome_policy = { URLBlocklist = [] }

[[user_group]]
id = "it"
name = "IT"
match = { admin = true }
preset = "full"
home = "keep"
```

### 5.3 Every key

**`[school]`**

| Key | Meaning |
|---|---|
| `id` | The school's id, written by the platform at publish. A computer accepts only its joined school's packages. |
| `admins` | Sign-in names of the school's administrators, written by the platform at publish from its roles (republished when a role changes). Written into sudoers and polkit as today (`system/admins.rs`), so an administrator stays one offline. |
| `name` | Shown on the sign-in screen and in the quick menu. Required. |
| `timezone`, `locale` | The computer's time zone and default language. |
| `logo` | A PNG under `files/`, shown on the sign-in screen. Replaces `logo_sha256`/`logo_icon_sha256`; the icon is scaled from it. |
| `update_mirror` | Where OS updates are fetched instead of the default. |

**Computer settings** (`[device_defaults]`, `[[device_group]]`; a group also has `id` and `name`)

| Key | Meaning |
|---|---|
| `wifi` | List of `{ ssid, password?, hidden? }`. No password = open network. |
| `apps.kiosk.<id>` | Locked exam apps, below. At most 32. |
| `printers`, `scanners` | As today. |
| `ubuntu_mirror` | Where `.deb` dependencies come from (moved up from `apps`). |
| `update_channel` | OS update channel. One place only (not in `[school]`, not per Group elsewhere). |
| `chrome_pause_until` | No Chrome version change until this date, at most 14 days after publish. |
| `files` | List of `{ dest, src }` (`src` a file under `files/`) or `{ dest, url, sha256 }`. Replaces `files` and `downloads`. |
| `scripts` | List of `{ path, timeout_secs? }`, run when settings are applied. |

**Locked exam app** (`apps.kiosk.<id>`)

| Key | Meaning |
|---|---|
| `name`, `icon` | As today. |
| `url` / `flatpak` / `deb` | Exactly one: a web address; a Flatpak id (installed automatically); or `{ url, sha256, exec, packages? }` for a `.deb` (installed automatically, `exec` the program it starts). Replaces `exec`, the separate `apps.flatpak` entry and `apps.deb` with `kiosk = true`. |
| `show_on` | Non-empty subset of `login_screen`, `desktop`, `apps`: on the sign-in screen; on the desktop (only together with `login_screen`, since entering it returns to the sign-in screen); in a signed-in person's app grid, opened in their own session. Replaces `login_screen`, `in_session`, `signed_in`. Default `["login_screen"]`. |
| `pwa`, `allow`, `user_agent`, `platform`, `inject`, `device_attributes`, `managed_config`, `extensions`, `chrome_policy` | As today (ChromeOS emulation and managed-device APIs, rulings of 2026-11-06 and 2026-11-10). |

**`[[device]]`**: `serial` or `device_id` (one required), `group`, `locked = { message }`, `asset_id`, `location`.
A computer not listed, or listed without `group`, gets `[device_defaults]` only.

**People settings** (`[user_defaults]`, `[[user_group]]`; a group also has `id`, `name`, `match`)

| Key | Meaning |
|---|---|
| `preset` | `learning` (locked) or `full`. |
| `allow` | What `learning` lifts: `file_manager`, `settings`, `extensions`, `all_apps`, `user_apps`. (`terminal` is gone: it defeats every other lock, so it is `full`.) |
| `apps.web`, `apps.flatpak`, `apps.deb` | As today; `apps.deb` has no `kiosk`. |
| `chrome_policy` | Per policy name (§5.1). |
| `scripts` | List of `{ path, timeout_secs? }`, run at sign-in. |
| `home` | `tidy` or `keep`. |

**`match`** of a `[[user_group]]`: all present conditions hold (AND); a list matches any element (OR). Groups are
tried in file order; the first match wins; no match means `[user_defaults]` alone. A group without `match` is an error
(it would hide every group after it). Conditions:

- `guest = true|false`.
- `admin = true|false`: the person is in `[school] admins`.
- `user`: sign-in names.
- `device_group`: group ids of this computer.
- `org_role`, `class_role`, `class`, `org_node`, `age_band`, `sub`: facts the platform gives at every sign-in, as
  today (`docs/specs/2026-11-19-user-layer-design.md` §5). They never match a guest, nor when facts are missing.

### 5.4 What is removed and why

| Removed | Why |
|---|---|
| Formats 1-3 and their names (`[defaults]`, `[[config]]`, `[[group]] config`, `interface`, `legacy_browser`, `[[school.wifi]]`, feature gates of past keys) | No computer needs them. One format. |
| `[[trust]]`, `escrow_recipients`, `webauthn-es256`, `rp_id` | The platform signs (§6.4); escrow goes to the platform's key in the image. |
| `school.oidc.*` (`issuer`, `client_id`, `client_secret`, `card_hosts`, `card_navigation`, `idp_hint`, `mastersos_claims`) | Sign-in is only through the platform; its details are in the image; facts are always on. |
| `allowed_domains` | Replaced by school membership (§6.3). |
| `admin_users` written by IT | Replaced by `[school] admins`, written by the platform from its roles. |
| `login_methods`, `local_users_admin`, `it_account` | Only platform sign-in and guest exist; guest is always on (owner); no IT account (owner). |
| Wi-Fi `open`, `wpa3_only`, `eap`, `identity`, `password` (EAP), `phase2`, `anonymous_identity`, `server_domain`, `ca_cert`, `check_server`, `client_cert`, `client_key`, `client_key_password`, `psk` (renamed `password`) | Personal Wi-Fi only (owner). |
| `support.enabled` | The help button is off in the code (`HELP_AVAILABLE = false`) whatever it says; help belongs to the platform's services. |
| `[[device]].reset` | Ignored by computers today; remote reset is a platform service (inbox). |
| `apps.kiosk.android` | A reserved key that only produces an error. |
| `apps.kiosk.login_screen`, `in_session`, `signed_in`, `exec` | Replaced by `show_on` and `flatpak`/`deb`. |
| `apps.deb.<id>.kiosk` | Exam `.deb`s are written in the exam app. |
| `downloads` | Merged into `files`. |
| `scripts.when` | Implied by the layer. |
| `chrome.update_window` | Owner, §4. |
| `deny`, `allow = ["terminal"]` | `allow` alone; terminal means `full`. |
| `drop` (15 forms) | The replacement rule (§5.1). |
| `[user] fallback`, `[[assign]]` | `[user_defaults]` is the fallback; conditions move into each group's `match`. |
| `kind = "local"` and `"sso"` | Only `guest = true/false` remains. |
| `secret:` references and `secrets.toml` | Settings are edited on the platform, which keeps secrets out of view; no local publish. |
| `format`/`version`/`issued_at`/`school.id` written by IT | The platform writes them at publish. |

## 6. Joining and distribution

### 6.1 What the image carries

A platform descriptor, generated at release build from the release environment into `/usr/lib/arbella/platform.toml`:
the platform's origin, its settings-signing public keys (one or two, to allow rotation by OS release) and its
recovery-key escrow public key (age X25519). Lab images get a lab descriptor the same way. The tree holds only the
generator and its test.

### 6.2 States of a computer

- **Free**: no school. The sign-in screen says that the computer has not joined a school and that signing in with a
  school account joins it to that school.
- **Joined to a school**: the school's settings apply; members of that school and guests sign in.

There is no personal or owner state (owner, 2026-12-18): a person without a school cannot sign in on a free
computer. Erasing (§6.6) returns any computer to free. The joined school is
stored on the encrypted root, so the erase removes it with everything else. The seed partition is no longer needed
and is removed from the layout (my call: with the shortcut as the only reset, nothing must outlive a reset).

### 6.3 Sign-in and joining

0. A free computer knows no Wi-Fi. The person joins a network on the sign-in screen (a Wi-Fi network with its
   password, or a cable), as a computer does today after a reset (`2026-11-25-reset-keeps-settings-design.md` §4).
1. On a free computer, the person signs in through the platform as today (the broker's card login). The ID token
   names the person's school (`org`); the platform lets a person in several schools pick one on its own page, and the
   token carries exactly one. 2. The agent joins the computer before the session opens: it sends the person's access token, the
   computer's serial number and its device credential (today's `device_id` and secret, created at first boot) to the
   platform's join endpoint. The platform registers the credential for that school and
   answers with the school's id and the current signed settings. The agent verifies and applies the settings, then
   the session opens with the person's people settings, and a notice says the computer joined the school. If joining
   fails (network, refusal), the sign-in is refused with a plain message and the computer stays free.
3. Without a school, the sign-in is refused: "Sign in with a school account to use this computer, or use Guest."
4. On a joined computer only members of that school (the `org` claim equals the joined school) and guests may sign
   in. This replaces `allowed_domains` (patch 0006) with the check patch 0007 already has (the expected organisation;
   it already takes `org` from the verified ID token and requires userinfo's `org` to match). Administrators are the
   names in `[school] admins`, which the platform fills from its owner role; facts alone would not do, since an
   offline sign-in has none.

User-visible names (my call, through i18n, English first): the act is "join a school"; the states are "not joined to
a school" and "joined to <school name>" (shown in the quick menu).

Facts are always requested (no `mastersos_claims` switch); the claim and scope names are renamed from `mastersos` to
`arbella` in the same patch revision.

### 6.4 Settings

- The platform signs each version with its key: an Ed25519 signature over `arbella-settings-v1\n` followed by the
  content digest. The computer accepts a package only if a key in the image's descriptor verifies it, its school id
  is the joined school's, and its version is not lower than the one it has (no rollback).
- The signed package is then encrypted with the school's content key (32 random bytes, an AEAD of a standard library;
  the builder picks it, e.g. XChaCha20-Poly1305). The file starts with the key's number. The computer decrypts, then
  verifies; a file it cannot decrypt or verify is dropped and reported.
- **Content key delivery.** The join answer (§6.3.2, over TLS) carries the current key with its number. The computer
  stores keys on the encrypted root, root-only. When a package names a key number the computer lacks, it asks
  `GET key` with its device credential; the platform answers only while the computer belongs to the school. The
  platform rotates the key when a computer is removed from the school and re-encrypts the latest version; a removed
  computer can no longer read new versions but keeps what it had, so IT changes the Wi-Fi password when a removed
  computer is a concern (said in IT's documentation). The erase (§6.6) wipes the keys with the root.
- The computer fetches the latest version with its device credential (`GET settings?after=N`, §7) at boot, on a push
  doorbell, on a wake and at each sign-in, as today. No rotation steps: platform key rotation ships in an OS release
  that carries both keys for a while.
- The accepted package is kept on the encrypted root and applied at every boot before the sign-in screen, so a joined
  computer has its Wi-Fi and exam apps before anyone signs in.
- "Settings may be out of date" is shown after 7 days without a successful fetch; no signed heartbeat.

### 6.5 Recovery key

After joining, the agent enrols a recovery key, encrypts it to the escrow key in the image (age, as `escrow.rs` does
today with school recipients) and sends it to the platform with the device credential. Only after the platform
answers is pcrlock bound, as today. Escrow is the agent's background task after joining and is retried until it
succeeds; until then the computer is joined without pcrlock, and sessions are not held back. The root is
TPM-encrypted from install on every computer (signed PCR 11), joined or not. The platform decrypts on an administrator's request, with an audit record.
A free computer has no recovery key, as an unmanaged one has today; it holds no school data.

### 6.6 Erase (Ctrl+Alt+Shift+R)

On the sign-in screen, anyone can press Ctrl+Alt+Shift+R, except on a computer the school's settings lock
(`[[device]] locked`): there the shortcut does nothing, so a lost computer stays locked (my call). Otherwise anyone
can press it (the Chromebook shortcut). A confirmation asks to type
`ERASE`; then the agent runs `systemd-factory-reset request` (the `FactoryResetRequest` EFI variable, as the
remote reset does today, `image/docs/keys.md`) and restarts, the encrypted root is rebuilt, and the computer is
free. The boot-menu factory reset entry and its recovery-key prompt are removed. A computer whose system no longer
reaches the sign-in screen is reinstalled from the USB stick. The platform keeps the old device record; the next
joining registers a new credential, and the platform shows the serial number so IT sees it is the same machine.
Setting the EFI variable some other way gains nothing the shortcut does not already give anyone.

## 7. What the platform must provide (protocol v2)

Written as `docs/protocol.md` v2 in this repository during implementation; the platform repository implements it.

1. **Sign-in**: the ID token carries `org` (one school or absent); the facts at userinfo as today, under `arbella`
   names; a page to pick a school for people in several.
2. **Join**: an endpoint taking the person's access token, the serial number and the device credential; registers the
   credential under the school; returns the school id, the current content key with its number, and the latest
   package. A serial number that has joined a school may join only that school again until the school removes the
   computer (owner, 2026-12-18: otherwise a student erases a school computer and joins it to a space they own). Registration happens only
   here (today's first-use registration on any request goes away).
3. **Settings editor and store**: edit, check (with the same Rust checker this repository publishes), keep every
   version, sign with the platform key and encrypt with the school's content key at publish, write `format`,
   `version`, `issued_at` and `[school] id`. Packages may be served from plain storage or a CDN.
4. **Device API** with the device credential: `GET settings?after=N`, `GET key`, `POST status`, `POST escrow`, plus the existing
   add-ons (push, inbox and remote actions, diagnostics, help).
5. **Remove a computer**: an administrator removes a computer from the school; its credential stops working and the
   content key is rotated (§6.4).
6. **Keys**: keep the signing and escrow private keys; publish their public halves to the release build; rotate by
   overlapping two keys across an OS release. One content key per school, stored encrypted (e.g. in a KMS), rotated
   when a computer is removed; old keys kept so old versions stay readable to the platform.
7. **Removed from the platform**: fetch tokens, seeds, the CLI publish API (pending, commit, frame, feature gate as
   CLI step), heartbeats, school key and recipient registration.

### 7.1 Keeping the two sides one contract

Nothing of the contract is retold elsewhere: the platform's board and plans link to `docs/protocol.md` v2 and this
document, never copy them. Agreement is checked by running code, not by reading:

1. **Shared vector files**, as protocol v1 does today (`vectors.rs`, `testdata/*-vectors.json`): a signed and encrypted
   package, a join answer, a key answer, each refusal. The platform copies them byte for byte into its tests; the
   computer's tests load the same files.
2. **One checker**: the platform checks settings with this repository's Rust checker, so a package it publishes is one
   the computer accepts.
3. **A conformance run**: a command in this repository that drives a platform through the protocol (join, serial
   lock, fetch, key rotation after removal, escrow) and reports each step. The stand-in platform (§12) passes it
   first; the real platform must pass it before any computer uses it.
4. **The final gate** is §11's lab run against the real platform, with the owner shown the result.

## 8. Hardening found by the review

1. **School membership instead of email domains** (§6.3.4): domains can be shared or reused; the platform's `org`
   claim is exact.
2. **One source for administrators** (§6.3.4): the platform's role, not a second list in the settings.
3. **No secrets at rest outside the encrypted root**: no seed partition, no IT password hash, settings cached on the
   encrypted root.
4. **No rollback**: a lower version than the current one is refused, also after a reboot.
5. **A school member never gets a session without the school's settings** (§6.3.2): joining fails closed.
6. **Firmware password stays the defence against reinstall** (`image/docs/install.md` §8): joining is not anti-theft;
   documentation for IT says so plainly.
7. **Strict keys stay**: an unknown key is an error; the checker is the same code on the platform and the computer.
8. **Settings are encrypted end to end** (§6.4): Wi-Fi passwords, scripts, files, managed configurations and
   personal data in `match` are unreadable outside the platform and the school's computers. On a computer the cache
   and NetworkManager's files are root-only on the encrypted root, and the polkit rule
   (`49-os-network.rules`) keeps sessions from changing or reading the school's networks. The platform masks
   passwords in its editor. Today, by contrast, the package is plain text on the unencrypted seed partition and the
   seed on the install stick.
9. **A school computer cannot be moved to another space** (§7.2): the platform refuses a join by a serial number
   another school still holds, so a student cannot erase a school computer and join it to a family space they own.
10. **Known and accepted (owner)**: guest is always on; anyone can erase a computer at the sign-in screen;
   the next member who signs in joins it again, to their own school.

## 9. What changes in this repository

### 9.1 Removed

Seed (installer reading, `seed.rs`, `seedpart.rs`, the seed partition), school keys (`kit.rs`, `keyid.rs`,
`webauthn.rs`, trust rotation in `sign.rs`), heartbeat (`heartbeat.rs`), fetch tokens (`token.rs`), secret references
(`secret_ref.rs`), migration between formats (`migrate.rs`), the first-boot local user (`firstrun.rs`), the IT account
(`system/it_account.rs` and its sudoers and polkit entries), login methods, CLI commands `init`, `pull`, `diff`,
`publish`, `heartbeat`, `key`, `seed`, `migrate` and the server client, the boot-menu factory reset profile, and the
spec sections and docs of all of these.

### 9.2 Kept, reshaped

The settings types and checker (one format), device and people layers, kiosk, ChromeOS emulation, managed APIs,
push, status reports, recovery-key escrow (recipient from the image), the CLI's `check` (used by the AI skill and the
platform).

### 9.3 Added

The platform descriptor and its build step; joining in the sign-in path; the erase shortcut on the sign-in screen; a
revision of patch 0007 (org always taken from the token, expected organisation from the joined school, `arbella` claim
names) and the removal of patch 0006; protocol v2.

## 10. Existing settings

Format 3 settings convert mechanically: `[school] name` and the logo carry over; Wi-Fi with `psk` becomes
`{ ssid, password, hidden }`; kiosk apps keep their keys with `show_on` from the three switches and `flatpak`/`deb`
from `exec`; one Group with one device config becomes `[device_defaults]`; user configs become `[user_defaults]` (the
fallback) and `[[user_group]]`s with each `[[assign]]` folded into `match` (an assign that names the fallback is
dropped); `kind = "sso"` becomes `guest = false`; trust, OIDC, domains, IT account and login methods are dropped. The
platform's importer does this once per school. Computers on the current release are reinstalled once with the new
stick; a member signs in on each.

## 11. Verification

- TLA+ model of joining, erase, settings acceptance and escrow-before-pcrlock, with the platform as an outside party
  whose behaviour is measured against the real platform before the model is trusted; mutations include joining
  without verifying, decrypting with a key the platform no longer hands out to a removed computer, accepting a lower version, binding pcrlock before escrow, a session opening before joining
  completes.
- Unit tests for the checker (every key in §5.3, every removed key refused), the combination rule and `match`.
- On a lab VM (with the stand-in platform): a computer erased and signed in with a member of another space is refused
  while its school holds it, and joins after the school removes it.
- On a lab VM: install from the stick, sign in as a school member (joins, Wi-Fi and exam app appear, recovery key in
  the platform), as a person without a school on a free computer (refused), as a member of another school (refused), erase with the
  shortcut and sign in again.

## 12. Left to the builder

- Exact wire format of the join endpoint and of protocol v2, within §7.
- Where the descriptor's keys are read and cached.
- The sign-in screen texts (through i18n) and the erase confirmation's look.
- The order of removal and the split into plans; the model (§11) comes before the joining code.
- A stand-in platform in this repository that implements protocol v2 for unit and lab tests (my call). The real
  platform's conformance is a later gate; the model's assumptions about the platform are measured against it then.
- Whether the platform enforces one live credential per serial number (the platform's call).
