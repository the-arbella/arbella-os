# Settings reference

The one format a school's settings are written in: `settings.toml` plus the files it names under `files/`. It is read
by `bundle::settings` (`parse` checks every rule below) and checked from the command line with `arbella-os check`.
Why the format is shaped this way, and what was removed, is in
[the design](../../../docs/specs/2026-12-18-settings-and-binding-design.md) §5; this page lists the keys only.

Every table refuses a key that is not listed here.

## Shape

```toml
format = 1                            # written by the platform at publish
version = 12                          # written by the platform at publish
issued_at = "2027-01-05T08:00:00Z"    # written by the platform at publish

[school]
[device_defaults]
[[device_group]]
[[device]]
[user_defaults]
[[user_group]]
```

The header (`format`, `version`, `issued_at`, `[school] id`) may be left out of a draft; the platform writes it.

The combination rule: a group that writes a setting replaces the default's whole value of that setting; a setting
the group does not write is the default's. Lists are replaced whole. The exception is `chrome_policy`: each policy
name is its own setting.

## `[school]`

| Key | Meaning |
|---|---|
| `id` | The school's id, written by the platform. |
| `name` | Shown on the sign-in screen and in the quick menu. Required. |
| `timezone`, `locale` | The computer's time zone and default language. |
| `logo` | A PNG under `files/`, shown on the sign-in screen. |
| `update_mirror` | Where OS updates are fetched instead of the default. |

## Computer settings

`[device_defaults]` and `[[device_group]]` (a group also has `id` and `name`).

| Key | Meaning |
|---|---|
| `wifi` | List of `{ ssid, password?, hidden? }`. No password means an open network. |
| `apps.kiosk.<id>` | Locked exam apps, below. At most 32. |
| `printers`, `scanners` | Network printers and scanners. |
| `ubuntu_mirror` | Where `.deb` dependencies come from. |
| `files` | List of `{ dest, src }` (`src` a file under `files/`) or `{ dest, url, sha256 }`. |
| `scripts` | List of `{ path, timeout_secs? }`, run when settings are applied. |

### Locked exam app (`apps.kiosk.<id>`)

| Key | Meaning |
|---|---|
| `name`, `icon` | The title and an icon under `files/`. |
| `url` / `flatpak` / `deb` | Exactly one: a web address; a Flatpak id; or `{ url, sha256, exec, packages? }` for a `.deb`. |
| `show_on` | Non-empty subset of `login_screen`, `desktop`, `apps`. `desktop` only together with `login_screen`. Default `["login_screen"]`. |
| `pwa`, `allow`, `user_agent`, `platform`, `inject`, `device_attributes`, `managed_config`, `extensions`, `chrome_policy` | Web app options, ChromeOS emulation and the managed-device APIs. |

## `[[device]]`

`serial` or `device_id` (one required), and `group`. A computer that is not listed, or listed without `group`, gets
`[device_defaults]` only.

## People settings

`[user_defaults]` and `[[user_group]]` (a group also has `id`, `name` and `match`).

| Key | Meaning |
|---|---|
| `preset` | `learning` (locked) or `full`. |
| `allow` | What `learning` lifts: `file_manager`, `settings`, `extensions`, `all_apps`, `user_apps`. |
| `apps.web`, `apps.flatpak`, `apps.deb` | Apps in the person's session. |
| `chrome_policy` | Chrome policies, per policy name. |
| `scripts` | List of `{ path, timeout_secs? }`, run at sign-in. |
| `home` | `tidy` or `keep`. |

### `match`

All present conditions hold; a list matches any of its elements. Groups are tried in file order and the first match
wins; no match means `[user_defaults]` alone. A group without `match` is an error.

- `guest = true|false`.
- `user`: sign-in names.
- `device_group`: group ids of this computer.
- `org_role`, `class_role`, `class`, `org_node`, `age_band`, `sub`: facts from the sign-in service. A condition on a
  fact works only if the service provides it; otherwise it never matches. They never match a guest, nor when facts are
  missing.

What the Arbella platform provides today:

| Condition | Provided |
|---|---|
| `org_role` | Yes: `owner`, `teacher` or `student`. Use this to tell teachers from students. |
| `sub` | Yes. |
| `class_role`, `class`, `org_node` | No. A group that requires one of them matches nobody. |
| `age_band` | Not usable yet: it does not tell members apart. Do not build a group on it. |
