# Settings, joining and distribution

Status: approved by the owner 2026-12-18; revised the same day by the owner's rulings that joining is an aid, not a
constraint: a computer may join several schools, the platform keeps no serial lock, school Wi-Fi never overrides a
person's own, there is no lost-computer lock, nobody administers a computer from it and only the platform holds
recovery keys, and anyone reports a problem with one button (§4, §6); and that the system and Chrome download in the
background and change version only at the next restart, with no school setting for it (§6.9). Supersedes: the seed (`docs/protocol.md` §3.8,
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
- **Joining works like Chromebook enrolment, as an aid.** A computer joins a school when a member of that school signs
  in on it for the first time, and may join several schools; each school is its own space. Joining makes the school's
  settings apply; it is neither an anti-theft lock nor asset management.
- **Sign-in is only through the platform.** Its address and public keys are part of the OS release image.
- **The platform signs the settings and encrypts them with the school's content key.** No school signing key, no IT
  ceremony, no monthly heartbeat. A package file is unreadable wherever it is stored or copied.
- **One settings format**, with a short list of keys (§5). A group's setting replaces the default's whole setting.
- **Ctrl+Alt+Shift+R on the sign-in screen erases the computer**, all its schools included. It is the only factory
  reset.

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
- Anti-theft and asset management. Hardware is managed offline (owner, 2026-12-18); the system cares only about being
  used well. The firmware password stays the defence against reinstall (§8.6).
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
| How many schools a computer joins | (a) one, which holds its serial number until it removes the computer; (b) several at once, each its own space | (b) (owner, 2026-12-18): joining is an aid, not a constraint. A member of another school signs in and adds that school; nothing is erased and no school is pushed out. The platform keeps no serial lock. |
| A lost computer | (a) a `[[device]] locked` message that also disables the erase shortcut; (b) nothing | (b) (owner, 2026-12-18): hardware is managed offline; asset id and location go with it. |
| Who signs settings | (a) the school's own key (today); (b) the platform | (b). The platform already decides everything a computer does, so a school key cannot stop a compromised platform, while it costs IT a key ceremony and a monthly re-signing. |
| Is the package encrypted | (a) no: TLS and the platform's storage encryption only; (b) yes, with one content key per school | (b) (owner). Settings also hold free-form content (scripts, files, exam vendors' managed configurations, printer addresses) and personal data (sign-in names in `match`); only whole-file encryption covers them, and it lets packages be served from plain storage or a CDN. |
| IT emergency account | (a) `itadmin` from the settings (today); (b) `root` with a password from the settings; (c) none | (c) (owner). Root stays locked as in Ubuntu. |
| Who maintains a computer | (a) the school's administrators, with sudo on the computer and the recovery key; (b) the platform | (b) (owner, 2026-12-18): the platform maintains the system, its updates and its recovery; nobody has administrator rights on a computer; a person with a problem presses the feedback button (§6.11) and the platform's support helps. |
| How defaults and groups combine | (a) merge plus `drop` lists (today); (b) a group's setting replaces the default's; (c) no defaults | (b). One rule, no removal lists; the cost is repeating a list when a group adds one item. |
| Guest | (a) a real switch; (b) always on, as today | (b) (owner). The setting is removed. |
| Wi-Fi | (a) personal (PSK) and enterprise; (b) personal only | (b) (owner). |
| School Wi-Fi versus a person's own | (a) the school's settings own the computer's networks; (b) the school's networks are an aid | (b) (owner, 2026-12-18): a person's own networks always come first; the school never deletes or changes them (§6.8). The same rule on every computer. |
| When the system and Chrome change version | (a) a school update channel, a Chrome pause and an update window; (b) always in the background, the new version taking effect at the next restart | (b) (owner, 2026-12-18): people never notice an update, so nothing needs a school setting; no pause, no window; `update_channel` and `chrome_pause_until` are removed. The details of §6.9 confirmed by the owner the same day. |

## 5. The settings

### 5.1 Shape

One signed package per school: `settings.toml` plus the files it names under `files/` (icons, logo, inject scripts,
managed configurations, files to place). The package archive layout and its content digest stay as they are
(`archive.rs`, `content_digest`); what changes is the signer (§6.4).

Four tables and two lists:

- `[school]`: about the school.
- `[device_defaults]` and `[[device_group]]`: what the school sets on its computers. Applied at boot.
- `[[device]]`: single computers: which group.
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
wifi = [{ ssid = "Example-Staff", password = "correct horse battery staple" }]
printers = [{ name = "Library", uri = "ipp://printer.example.org/ipp/print" }]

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
# An assistant who does not have the teacher role goes in a group of their own, by sign-in name
# (`match = { user = [...] }`): all conditions of one `match` must hold.
match = { org_role = ["teacher"] }
preset = "full"
home = "keep"
chrome_policy = { URLBlocklist = [] }

[[user_group]]
id = "staff"
name = "Staff"
match = { org_role = ["owner"] }
preset = "full"
home = "keep"
```

### 5.3 Every key

**`[school]`**

| Key | Meaning |
|---|---|
| `id` | The school's id, written by the platform at publish. A computer accepts a package only for the school whose credential fetched it. |
| `name` | Shown on the sign-in screen and in the quick menu. Required. |
| `timezone`, `locale` | The computer's time zone and default language. |
| `logo` | A PNG under `files/`, shown on the sign-in screen. Replaces `logo_sha256`/`logo_icon_sha256`; the icon is scaled from it. |
| `update_mirror` | Where OS updates are fetched instead of the default. Machine-wide (§6.2). |

**Computer settings** (`[device_defaults]`, `[[device_group]]`; a group also has `id` and `name`)

| Key | Meaning |
|---|---|
| `wifi` | List of `{ ssid, password?, hidden? }`. No password = open network. An aid: a person's own networks come first (§6.8). |
| `apps.kiosk.<id>` | Locked exam apps, below. At most 32. |
| `printers`, `scanners` | As today. |
| `ubuntu_mirror` | Where `.deb` dependencies come from (moved up from `apps`). |
| `files` | List of `{ dest, src }` (`src` a file under `files/`) or `{ dest, url, sha256 }`. Replaces `files` and `downloads`. Files with a `url` are downloaded after the settings are in force: people may already be signed in, and one that has not arrived is reported as not downloaded. A restriction belongs in a settings key or in a file with a `src`, not in a download. A file in a folder that people can write to can be changed, or kept, by them: put nothing confidential and no restriction there. When another school is selected its predecessor's files are removed first; see `core/agent/src/placed.rs`. A file under `/etc/skel` is copied into every home made from then on. The system renews its own files there at every boot: a school's file with the name of one of them (`.bashrc`) is the system's from the boot until the settings are applied, and is missing from a change of schools until the next boot; one that a newer image no longer has stays. |
| `scripts` | List of `{ path, timeout_secs? }`, run when settings are applied. |

**Locked exam app** (`apps.kiosk.<id>`)

| Key | Meaning |
|---|---|
| `name`, `icon` | As today. |
| `url` / `flatpak` / `deb` | Exactly one: a web address; a Flatpak id (installed automatically); or `{ url, sha256, exec, packages? }` for a `.deb` (installed automatically, `exec` the program it starts). Replaces `exec`, the separate `apps.flatpak` entry and `apps.deb` with `kiosk = true`. |
| `show_on` | Non-empty subset of `login_screen`, `desktop`, `apps`: on the sign-in screen; on the desktop (only together with `login_screen`, since entering it returns to the sign-in screen); in a signed-in person's app grid, opened in their own session. Replaces `login_screen`, `in_session`, `signed_in`. Default `["login_screen"]`. |
| `pwa`, `allow`, `user_agent`, `platform`, `inject`, `device_attributes`, `managed_config`, `extensions`, `chrome_policy` | As today (ChromeOS emulation and managed-device APIs, rulings of 2026-11-06 and 2026-11-10), except that `device_attributes` gives the serial number only: there is no asset id or location any more. |

**`[[device]]`**: `serial` or `device_id` (one required), `group`. A computer not listed, or listed without `group`,
gets `[device_defaults]` only. (`device_id` is the computer's credential for this school, §6.3.)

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
- `user`: sign-in names.
- `device_group`: group ids of this computer.
- `org_role`, `class_role`, `class`, `org_node`, `age_band`, `sub`: facts from the sign-in service
  (`docs/specs/2026-11-19-user-layer-design.md` §5). They never match a guest, nor when facts are missing. Which of
  them the Arbella platform provides is listed in [the settings reference](../../core/bundle/docs/settings.md#match).

### 5.4 What is removed and why

| Removed | Why |
|---|---|
| Formats 1-3 and their names (`[defaults]`, `[[config]]`, `[[group]] config`, `interface`, `legacy_browser`, `[[school.wifi]]`, feature gates of past keys) | No computer needs them. One format. |
| `[[trust]]`, `escrow_recipients`, `webauthn-es256`, `rp_id` | The platform signs (§6.4); escrow goes to the platform's key in the image. |
| `school.oidc.*` (`issuer`, `client_id`, `client_secret`, `card_hosts`, `card_navigation`, `idp_hint`, `mastersos_claims`) | Sign-in is only through the platform; its details are in the image; facts are always on. |
| `allowed_domains` | Replaced by school membership (§6.3). |
| `admin_users` written by IT, `[school] admins`, `match.admin` | Owner, 2026-12-18: nobody administers a computer from it; the platform maintains it (§6.11). |
| `login_methods`, `local_users_admin`, `it_account` | Only platform sign-in and guest exist; guest is always on (owner); no IT account (owner). |
| Wi-Fi `open`, `wpa3_only`, `eap`, `identity`, `password` (EAP), `phase2`, `anonymous_identity`, `server_domain`, `ca_cert`, `check_server`, `client_cert`, `client_key`, `client_key_password`, `psk` (renamed `password`) | Personal Wi-Fi only (owner). |
| `support.enabled` | The Feedback button is always shown; whether tickets are accepted is the platform's (`404 not_available` on `POST support`). |
| `[[device]].reset` | Ignored by computers today; remote reset is a platform service (inbox). |
| `apps.kiosk.android` | A reserved key that only produces an error. |
| `[[device]] locked`, `asset_id`, `location` | Owner, 2026-12-18: hardware is managed offline; no lost-computer lock, no asset records. |
| `apps.kiosk.login_screen`, `in_session`, `signed_in`, `exec` | Replaced by `show_on` and `flatpak`/`deb`. |
| `apps.deb.<id>.kiosk` | Exam `.deb`s are written in the exam app. |
| `downloads` | Merged into `files`. |
| `scripts.when` | Implied by the layer. |
| `chrome.update_window`, `chrome_pause_until`, `update_channel` | Owner, §4 and §6.9: updates take effect at the next restart; every school computer is on stable. |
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
- **Joined to one or more schools** (owner, 2026-12-18): each joined school is its own space, with its own device
  credential, content keys and accepted package on the encrypted root. Joining or removing one school never changes
  another.

There is no personal or owner state (owner, 2026-12-18): Arbella OS is a learning system, and a person without a
school cannot sign in on a free computer. Erasing (§6.6) returns any computer to free. The joined schools are stored
on the encrypted root, so the erase removes them with everything else. The seed partition is no longer needed and is
removed from the layout (my call: with the shortcut as the only reset, nothing must outlive a reset).

**The selected school.** On a joined computer the sign-in screen lists its schools (name and logo) and one of them is
selected; at boot it is the one last used. The computer settings that apply (§5.3: Wi-Fi, locked exam apps, printers,
files, scripts, the sign-in screen's name and logo, the device group) are the selected school's alone;
selecting another school applies that school's accepted package, with no network needed. The one machine-wide
setting, which can have only one value per computer, `[school] update_mirror`, comes from the earliest joined school
still on the computer (proposed with the owner's rulings, not yet confirmed by the owner; reversible).

### 6.3 Sign-in and joining

0. A free computer knows no Wi-Fi. The person joins a network on the sign-in screen (a Wi-Fi network with its
   password, or a cable), as a computer does today after a reset (`2026-11-25-reset-keeps-settings-design.md` §4).
1. **Joining.** On a free computer, or when a person new to this computer signs in (§6.10), the person signs in
   through the platform as today (the broker's card login) without naming a school. The ID token names the person's
   school (`org`); the platform lets a person in several schools pick one on its own page, and the token carries
   exactly one. When that school is already joined, it becomes the selected school and the sign-in goes on as in 4.
2. Otherwise the agent joins that school before the session opens: it makes a new device credential for that school
   (a `device_id` and a secret, §7), and sends the person's access token, the computer's serial number and the
   credential to the platform's join endpoint. The platform registers the credential for that school and answers with
   the school's id and the current signed settings. The agent verifies and stores the settings, adds the school to the
   computer's list and selects it; then the session opens with the person's people settings, and a notice says the
   computer joined the school. If joining fails (network, refusal), the sign-in is refused with a plain message and the
   computer's schools are as before. The serial number is sent so the platform can show it; it does not limit which
   schools a computer joins (owner, 2026-12-18).
3. Without a school, the sign-in is refused: "Sign in with a school account to use this computer, or use Guest."
4. **Signing in to the selected school.** The sign-in asks the platform for the selected school, and only its members
   (the `org` claim equals the selected school) and guests sign in. This replaces `allowed_domains` (patch 0006) with
   the check patch 0007 already has (the expected organisation; it already takes `org` from the verified ID token and
   requires userinfo's `org` to match). Nobody gets administrator rights on the computer (§6.11). A guest session
   gets the selected school's people settings.

User-visible names (my call, through i18n, English first): the act is "join a school"; the states are "not joined to
a school" and "joined to <school name>" (shown in the quick menu); the sign-in screen's school menu has "Remove" for
each school (§6.10).

Facts are always requested (no `mastersos_claims` switch); the claim and scope names are renamed from `mastersos` to
`arbella` in the same patch revision.

### 6.4 Settings

Each joined school's settings are fetched, kept and checked on their own, with that school's credential and keys.

- The platform signs each version with its key: an Ed25519 signature over `arbella-settings-v1\n` followed by the
  content digest. The computer accepts a package only if a key in the image's descriptor verifies it, its school id
  is the school whose credential fetched it, and its version is not lower than the one it has of that school (no
  rollback).
- The signed package is then encrypted with the school's content key (32 random bytes, an AEAD of a standard library;
  the builder picks it, e.g. XChaCha20-Poly1305). The file starts with the key's number. The computer decrypts, then
  verifies; a file it cannot decrypt or verify is dropped and reported.
- **Content key delivery.** The join answer (§6.3.2, over TLS) carries the current key with its number. The computer
  stores keys on the encrypted root, root-only, per school. When a package names a key number the computer lacks, it
  asks `GET key` with that school's credential; the platform answers only while the computer belongs to the school.
  The platform rotates the key when a computer is removed from the school and re-encrypts the latest version; a
  removed computer can no longer read new versions but keeps what it had, so IT changes the Wi-Fi password when a
  removed computer is a concern (said in IT's documentation). The erase (§6.6) wipes the keys with the root.
- The computer fetches the latest version of each joined school with that school's credential
  (`GET settings?after=N`, §7) at boot, on a push doorbell, on a wake and at each sign-in, as today. No rotation
  steps: platform key rotation ships in an OS release that carries both keys for a while.
- The accepted packages are kept on the encrypted root; the selected school's is applied at every boot before the
  sign-in screen, so a joined computer has its Wi-Fi and exam apps before anyone signs in.
- "Settings may be out of date" is shown after 7 days without a successful fetch; no signed heartbeat.
- A school whose platform record was removed (its credential answers `401`) stays on the computer with what it had
  until someone removes it on the sign-in screen (§6.7) or erases the computer.

### 6.5 Recovery key

Only the platform holds and uses recovery keys (owner, 2026-12-18): the platform maintains the computers, so no
school's IT keeps or types one.

After the first joining, the agent enrols a recovery key, encrypts it to the escrow key in the image (age, as
`escrow.rs` does today) and sends it to the platform once, with the credential of that first school. The platform
keeps it for the computer, not for the school: no school sees it, and removing the computer from that school, on the
computer or on the platform, does not delete it. A school joined later changes nothing. Only after the platform
answers is pcrlock bound, as today. If that school's credential is refused (`401`, the platform removed the computer
from it before the escrow succeeded), the agent sends the same escrow with the credential of the next joined school
still on the computer (the join model found that otherwise pcrlock is never bound). Escrow is the agent's background
task and is retried until it succeeds; until
then the computer is joined without pcrlock, and sessions are not held back. The root is TPM-encrypted from install on
every computer (signed PCR 11), joined or not.

When a computer asks for its recovery key at start, the person at it reaches the platform's support from another device
(the platform's feedback page, §6.11); the support staff decrypt the key for that computer, with an
audit record, and read it to that person. After a start that used the recovery key, the agent enrols a new one,
escrows it and only then wipes the old one (my call: the old key was shown to a person). A free computer has no
recovery key, as an unmanaged one has today; it holds no school data. The erase makes a new root and so a new key.

### 6.6 Erase (Ctrl+Alt+Shift+R)

On the sign-in screen anyone can press Ctrl+Alt+Shift+R (the Chromebook shortcut); there is no lock that disables it
(owner, 2026-12-18). A confirmation asks to type `ERASE`; then the agent runs `systemd-factory-reset request` (the
`FactoryResetRequest` EFI variable, as the remote reset does today, `image/docs/keys.md`) and restarts, the encrypted
root is rebuilt, and the computer is free, every school gone. The boot-menu factory reset entry and its recovery-key
prompt are removed. A computer whose system no longer reaches the sign-in screen is reinstalled from the USB stick.
The platform keeps the old device records; the next joining registers a new credential, and the platform shows the
serial number so IT sees it is the same machine. Setting the EFI variable some other way gains nothing the shortcut
does not already give anyone. A school's remote reset (the inbox's `factory-reset`) erases the computer only when that
school is the only one on it; with other schools it removes that school alone (§6.7), and a `collect-diagnostics`
from a school that is not the selected one is refused, because the logs are the whole computer's (orchestrator's
call, 2026-12-19).

### 6.7 Removing one school

In the sign-in screen's school menu (§6.10) each school has "Remove". After a confirmation that names the school and
asks to type `REMOVE`, the agent deletes
that school's credential, content keys and accepted package; the other schools are untouched. The home folders of its
people stay (owner, 2026-12-31): the same person finds their files again after signing in to the school here again,
nobody else can read them, and the cleanup of homes treats them like any other (it removes none while the computer has
no school). If it was the selected school, the earliest joined school left is selected; if none is left, the computer is free. The
platform is not told, as with the erase: it keeps the device record until an administrator removes it. Anyone can do
this at the sign-in screen (§8.10). The erase (§6.6) stays the reset of the whole computer. A school's remote reset on
a computer that holds other schools runs the same removal once nobody is signed in and no new person's card is
open, and also deletes the home folders of the people who signed in to that school on this computer (an account's
school is the school of its last sign-in, recorded by the agent; orchestrator's call, 2026-12-19).

authd's own record of those people (login name, display name, uid) stays until the erase (2026-12-22): deleting it
would free the uid for the next person, who would then own any file the first one left outside the home folder. The
record grants nothing; every sign-in still goes through the platform.

### 6.8 Wi-Fi as an aid

The networks a person adds are theirs: the school's settings never delete or change them (owner, 2026-12-18). The
agent adds the selected school's networks as system connections it marks as its own, with a lower autoconnect priority
than any network a person added, and changes or removes only the connections it marked. When a school network has the
same SSID as a person's own, the school's is not added. Sessions still cannot change or read the school's networks
(`49-os-network.rules`). The rule is the same on every computer. A person's own networks are those in the connection
directory that are not the agent's and those NetworkManager stored through netplan (`/run/NetworkManager/system-connections`).
A network private to one person (`permissions=user:<name>`) applies only to that person: it keeps the autoconnect
priority floor but never keeps the school's network from the computer.

### 6.9 Updates take effect at the next restart

The owner's rule (2026-12-18): the system and Chrome are downloaded in the background and the new version takes
effect only when the computer restarts, so a person never notices an update. There is no pause and no update window,
and the settings have no `update_channel` or `chrome_pause_until`.

Confirmed by the owner with that rule (2026-12-18): the switch is made while the computer starts,
not while it shuts down; there is no "restart to update" button; Chrome's new versions come from Google's stable
channel without passing through our beta, as on ChromeOS; `.deb` apps follow the same rule (below).

- **System**: sysupdate's A/B as today: the new version is written to the other slot and boots next time; three
  failed starts go back to the previous one. Every school computer is on stable (owner); beta runs only on test
  computers, set on the computer itself, never by settings. `[school] update_mirror` stays (§5.3).
- **Chrome**: downloaded, checked and unpacked into `<ext>.new` in the background as today; the swap of `<ext>` and
  `<ext>.new` happens only at the next start, before `systemd-sysext` merges. No swap and refresh while running. A
  computer without Chrome installs it at once (first install).
- **`.deb` apps**: built into `<ext>.new` in the background; a new
  version, and the removal of an app, take effect at the next start before the merge. An app added to the settings is installed at once (first
  install), since nothing of it runs yet. This removes the in-use detection and the exam-quiet check at swap time:
  nothing that runs is ever replaced under it.
- The platform shows each computer's system and Chrome versions (from `status`).

### 6.10 The sign-in screen with several schools

The school follows the person; nobody has to pick a school to sign in (my call, the owner left it to the builder).

- **One school**: selected, nothing to choose. The shelf's "Managed by <school>" line names it as today.
- **The people list** stays as today (one entry; typing finds the people of this computer). With more than one school,
  each person shows their school's name under their own.
- **A person of this computer**: choosing them selects their school (its cached settings are applied first,
  "Switching to <school>..." for the few seconds it takes), then their sign-in card opens for that school
  (`org:<school id>`, §6.3.4).
- **A person new to this computer** types their school email: the card opens without naming a school; the token's
  `org` selects that school when it is joined, and joins it otherwise (§6.3.1-2). There is no separate "Add a school"
  button. While that card is open the broker admits any school: the open card is marked in `/run` (gone at any start,
  removed at the end of the sign-in), and the broker's expected-organisation file keeps naming the selected school, so
  a crash with the card open never leaves a joined computer that admits every school (the join model's finding).
  The computer refuses to select or remove a school while the mark is there, so a sign-in screen that starts clears it:
  the screen before it may have crashed with a card open.
- **Before anyone signs in**, the settings in force are the selected school's (§6.2): at start the last one used. With
  more than one school the shelf's school line is a button ("<school> ▾"); its menu lists the schools (logo and name)
  to select one, for a school's apps on the sign-in screen or a guest session under it, and "Remove..." for each
  (§6.7). With one school the line opens the same menu with only "Remove...".
- **A free computer** shows in the sign-in area: "This computer has not joined a school. Sign in with your school
  account to join it, or use Guest." After a join, a notice says "This computer joined <school>".

### 6.11 Feedback and support

Nobody administers a computer from it (owner, 2026-12-18): `[school] admins`, sudoers and polkit entries for school
administrators and `match.admin` are removed. The platform maintains the computers; a person with a problem tells it.

- **One button, everywhere** (owner): a small floating "Feedback" button on the sign-in screen, the desktop and the
  locked exam apps. It opens a form: what happened (free text), an optional screenshot, and on the sign-in screen an
  optional email address to answer. Sending also uploads the computer's logs. It replaces "Get help" of the
  2026-11-05 design and its school-IT recipient.
- **The logs** are those of `docs/specs/2026-11-05-remote-diagnostics-and-help-design.md` (system journal, agent
  state, the sender's own session), never home folders, browsing history, credentials, tokens or Wi-Fi passwords, and
  never another person's session.
- **Who owns a ticket** (my call; the owner left it to the builder):
  - **Handled by the platform's support, always.** Schools do not handle tickets: the platform maintains the
    computers.
  - **The reporter** is the signed-in person, as the computer knows them (never typed into the form). They see the
    ticket and its answers on the platform under their own account. On the sign-in screen there is no person: the
    ticket belongs to the computer and is answered at the email address given, if any.
  - **The school** is the school of the session, or the selected school on the sign-in screen; the ticket is sent
    with that school's credential. The school's staff see their school's tickets (text, person, computer, status) on
    the platform, because they often know the local cause, but never the logs: a computer's logs can name people of
    other schools on it. Only the platform's support reads logs.
  - **A free computer** has no credential: its ticket goes to the platform's support with no school, without a
    credential and under the platform's abuse limits. These are mostly "cannot join" or "cannot sign in" problems.
  - **A guest** session's ticket is the selected school's, with no person.
- **Offline**: tickets wait on the computer and are sent when it is online, as in the 2026-11-05 design.

## 7. What the platform must provide (protocol v2)

Written as `docs/protocol.md` v2 in this repository during implementation; the platform repository implements it.

1. **Sign-in**: the ID token carries `org` (one school or absent); the facts at userinfo as today, under `arbella`
   names; a page to pick a school for people in several.
2. **Join**: an endpoint taking the person's access token, the serial number and the device credential; registers the
   credential under the school; returns the school id, the current content key with its number, and the latest
   package. A computer joins each school with its own credential, and the same serial number may be registered under
   several schools at once: the platform keeps no serial lock (owner, 2026-12-18). Registration happens only here
   (today's first-use registration on any request goes away).
3. **Settings editor and store**: edit, check (with the same Rust checker this repository publishes), keep every
   version, sign with the platform key and encrypt with the school's content key at publish, write `format`,
   `version`, `issued_at` and `[school] id`. Packages may be served from plain storage or a CDN.
4. **Device API** with the device credential: `GET settings?after=N`, `GET key`, `POST status`, `POST escrow`, plus the existing
   add-ons (push, inbox and remote actions, diagnostics, help).
5. **Remove a computer**: an administrator removes a computer from the school; its credential for that school stops
   working and the content key is rotated (§6.4). Its records in other schools are untouched.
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
3. **A conformance run**: a command in this repository that drives a platform through the protocol (join, a second
   school with the same serial, fetch, key rotation after removal, escrow) and reports each step. The stand-in platform (§12) passes it
   first; the real platform must pass it before any computer uses it.
4. **The final gate** is §11's lab run against the real platform, with the owner shown the result.

## 8. Hardening found by the review

1. **School membership instead of email domains** (§6.3.4): domains can be shared or reused; the platform's `org`
   claim is exact.
2. **No administrators on the computer** (§6.11): nobody has sudo or polkit administrator rights on a school
   computer; only the platform's support holds recovery keys (§6.5).
3. **No secrets at rest outside the encrypted root**: no seed partition, no IT password hash, settings cached on the
   encrypted root.
4. **No rollback**: a lower version than the current one is refused, also after a reboot.
5. **A school member never gets a session without the school's settings** (§6.3.2): joining fails closed.
6. **Firmware password stays the defence against reinstall** (`image/docs/install.md` §8): joining is not anti-theft
   and the platform keeps no serial lock (owner, 2026-12-18); documentation for IT says so plainly.
7. **Strict keys stay**: an unknown key is an error; the checker is the same code on the platform and the computer.
8. **Settings are encrypted end to end** (§6.4): Wi-Fi passwords, scripts, files, managed configurations and
   personal data in `match` are unreadable outside the platform and the school's computers. On a computer the cache
   and NetworkManager's files are root-only on the encrypted root, and the polkit rule
   (`49-os-network.rules`) keeps sessions from changing or reading the school's networks (a person's own networks
   are theirs, §6.8). The platform masks
   passwords in its editor. Today, by contrast, the package is plain text on the unencrypted seed partition and the
   seed on the install stick.
9. **Schools on one computer stay apart** (§6.2): each has its own credential, keys and package; a package is
   accepted only for the school whose credential fetched it; removing one school, on the computer or on the platform,
   leaves the others as they were.
10. **Known and accepted (owner)**: guest is always on; anyone can erase a computer, or remove one of its schools, at
   the sign-in screen; the next member who signs in joins it again, to their own school; any member of any school can
   add their school to a computer (joining is an aid, 2026-12-18).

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

The platform descriptor and its build step; joining in the sign-in path; the school menu (select,
"Remove") and the erase shortcut on the sign-in screen; the feedback button (§6.11); a
revision of patch 0007 (org always taken from the token, expected organisation from the selected school, `arbella` claim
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
  without verifying, decrypting with a key the platform no longer hands out to a removed computer, accepting a lower
  version, binding pcrlock before escrow, a session opening before joining completes, a package accepted under
  another joined school, and removing one school (on the computer or on the platform) touching another's credential,
  keys or package.
- Unit tests for the checker (every key in §5.3, every removed key refused), the combination rule and `match`.
- On a lab VM (with the stand-in platform): a computer joined to school A signs in a member of school B through "Add a
  school" and joins B without erasing; members of A and of B each sign in after selecting their school and get their
  own school's settings; removing A on the sign-in screen leaves B; the platform removing the computer from B leaves
  A working.
- On a lab VM: install from the stick, sign in as a school member (joins, Wi-Fi and exam app appear, recovery key in
  the platform), as a person without a school on a free computer (refused), as a member of another school (refused), erase with the
  shortcut and sign in again; a Wi-Fi network a person added stays and comes first after the school's settings
  change; feedback sent from the sign-in screen, a desktop and an exam app reaches the platform with logs, under the
  right person and school, and from a free computer with no school.

## 12. Left to the builder

- Exact wire format of the join endpoint and of protocol v2, within §7.
- Where the descriptor's keys are read and cached.
- The sign-in screen texts (through i18n) and the erase confirmation's look.
- The order of removal and the split into plans; the model (§11) comes before the joining code.
- A stand-in platform in this repository that implements protocol v2 for unit and lab tests (my call). The real
  platform's conformance is a later gate; the model's assumptions about the platform are measured against it then.
