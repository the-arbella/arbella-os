# Arbella OS

[English](README.en.md)

教育笔记本系统：不可变的 Ubuntu 镜像，加上设备端的设置 agent、安装器和签名工具。设备上只应用学校钥匙批准过的设置包。
管理这些设备的云服务不开源，这里没有它的代码。

`core/` 是 Rust workspace：

- `bundle`：设置包的清单、打包、签名与验签（Ed25519；旧的 WebAuthn 签名只验不产）、每月确认（心跳）、发布前 lint。
- `agent`：机器上拉取、验签、应用设置的服务；另有恢复密钥托管与 TPM 槽（`luks`）、Chrome sysext（`agent chrome`）、开机快速应用（`apply-local`）。
- `cli`: the `arbella-os` command line. It has one command, `check`, which validates a settings package against the settings format. Settings are edited and published on the platform.
- `installer`: the USB installer (a plain text flow on the tty).

系统镜像在 `image/`（mkosi），见 `image/README.md`；给 IT 的装机说明在 `image/docs/install.md`。

## Getting started for school IT (macOS, Linux, Windows)

You need the address of your school's Arbella OS server, an administrator account on it, and a USB stick. The words used below
are explained in [docs/glossary.md](docs/glossary.md).

### 1. Install the command line

The installers put `arbella-os` in your own user folder: no administrator rights, no `sudo`.
They check the download against the release's `SHA256SUMS` before installing anything, and print where they
installed.

**macOS and Linux** (Terminal):

```bash
curl -fsSL https://raw.githubusercontent.com/the-arbella/arbella-os/master/tools/install/install.sh | sh
```

This installs into `~/.local/bin`. If that folder is not on your `PATH` yet, the installer prints the line to add;
then open a new terminal. A given release: `… | sh -s -- --version cli-0123456789ab`.

**Windows** (PowerShell, not as administrator):

```powershell
irm https://raw.githubusercontent.com/the-arbella/arbella-os/master/tools/install/install.ps1 | iex
```

This installs into `%LOCALAPPDATA%\Programs\arbella-os` and adds that folder to your user `PATH`; open a new
PowerShell window afterwards. A given release:
`& ([scriptblock]::Create((irm https://raw.githubusercontent.com/the-arbella/arbella-os/master/tools/install/install.ps1))) -Version cli-0123456789ab`.

Check it with `arbella-os --version`. Releases are tagged `cli-<commit>`; without a version the installers take the
newest one. macOS builds are not notarized yet; installed this way they run without a warning.

### 2. Check settings

Settings are edited and published on the platform; the command line only checks them. `arbella-os check <path>` reads a
settings package (a folder with `manifest.toml` and optionally `files/` and `scripts/`) or one settings file, and judges
it with the same code the platform uses. It needs no network and no sign-in. The header the platform writes at publish
(`format`, `version`, `issued_at`, `[school] id`) may be left out of a draft.

```bash
arbella-os check ./school
```

Problems are printed one per line on stderr, naming the key path, and the exit code is 1. When there are none it prints
`OK: settings are valid` and exits 0. An AI assistant may write and check a draft (see `skills/os-admin/`); a person
publishes it on the platform.

### 3. Firewall

If your network filters outbound traffic, allow the address of the school's Arbella OS server. Diagnostics uploads are a later phase.

## 测试

```bash
cd core && cargo fmt --check
cd core && cargo clippy --workspace --all-targets -- -D warnings
cd core && cargo test --workspace
```

工具链是 Rust 1.98（`core/rust-toolchain.toml`）。CI 见 `.github/workflows/ci.yml`。`image-lint` 对 `image/` 跑 shellcheck、`tests/check-tree.sh` 与几个不碰 VM 的脚本测试。

## The command line

`arbella-os check <path>` is the only command (see **Getting started for school IT**). It lives in `core/cli`: it collects the
package's `files/` and `scripts/` names, adds the header values a draft lacks as whole lines (so error line numbers stay
those of the text as written), and calls `bundle::settings::parse`. Exit codes: 0 valid; 1 problems or unreadable path; 2
wrong command line.

### 装命令行与 skill

`tools/install/install.sh`（macOS、Linux，装到 `~/.local/bin`）与 `tools/install/install.ps1`（Windows，装到
`%LOCALAPPDATA%\Programs\arbella-os` 并加进用户 `PATH`）从本仓库的 GitHub release 下载本机的包，先对照 `SHA256SUMS` 核对
SHA-256 再安装，不要管理员权限。release 由 `.github/workflows/cli-release.yml` 手动构建（输入 `ref`；勾上 `publish` 才建
`cli-<12 位提交>` 的 tag 与 release），五个目标：`aarch64-apple-darwin`、`x86_64-apple-darwin`、`x86_64-unknown-linux-musl`、
`aarch64-unknown-linux-musl`、`x86_64-pc-windows-msvc`。每次运行都在三个系统上用刚构建的包、经本机假 release
（`ARBELLA_OS_RELEASE_BASE`）跑 `tools/install/test-install.sh` / `test-install.ps1`：装上的 `arbella-os --version` 能跑，
篡改过的 `SHA256SUMS` 什么都不装。安装脚本的测试在本地也能跑：`bash tools/install/test-install.sh`（桩程序）。

skill 在 `skills/os-admin/`（复制到 `~/.claude/skills/os-admin/`）：帮人写设置草稿并用 `arbella-os check` 检查；设置在平台上编辑和发布，skill 不发布。格式见 `docs/specs/2026-12-18-settings-and-binding-design.md` §5。

## 锁定应用

镜像这一侧见 `image/README.md`「锁定应用」，考试扩展见 `kiosk-extension/README.md`，VM 验收清单是 `image/lab/kiosk-acceptance.md`。
**The acceptance list has not been completed on a VM**: only the rows with a result in it were checked (2026-10-27, with the
older settings format).

一个锁定应用是一个独立、临时、锁住的会话：没有 GNOME Shell，只有全屏的这一个应用（网页、PWA 或本地程序）；学生自己的东西
（Cookie、输入、下载）在会话结束时全部清掉。考试平台自己管登录、试卷与监考；Arbella OS 只保证环境是锁住的，进出只写本机日志
（`journalctl ARBELLA_OS_KIOSK=<id>`），不上报、不截屏。

### 写法

Locked apps are computer settings: `[device_defaults.apps.kiosk.<id>]`, or the same table under a `[[device_group]]`. The
keys and their meaning are in `docs/specs/2026-12-18-settings-and-binding-design.md` §5.3; `arbella-os check` checks a draft.

```toml
[device_defaults.apps.kiosk.nwea]
name = "NWEA MAP"
url = "https://test.mapnwea.org/"
allow = ["nwea.org", "mapnwea.org"]
icon = "files/nwea.png"

[device_defaults.apps.kiosk.calc]
name = "Calculator"
flatpak = "org.gnome.Calculator"
show_on = ["login_screen", "desktop"]
```

- **默认锁里关掉、应用可以在 `chrome_policy` 里打开的**：打印（`PrintingEnabled`）、页面翻译（`TranslateEnabled`）、拼写检查
  （`SpellcheckEnabled`）、Google Lens（`LensOverlaySettings = 1`）、生成式 AI 功能（`GenAiDefaultSettings = 2`）与「发送反馈」
  （`UserFeedbackAllowed`）。英文阅读考试里右键一下就能把整篇翻成泰文，所以默认关；确实要用的应用自己写
  `chrome_policy = { TranslateEnabled = true }`。
- **本地程序也有一份 Chrome 策略**：程序里的链接（帮助、「关于」、`xdg-open`）会在锁定会话里起 Chrome；它拿到的是同一套默认锁，
  什么网站都不放行、不装任何扩展——打开了也只是一页「被管理员阻止」。

**NWEA 的前提**：学区没有为本校打开「所有学生必须用安全测试」。NWEA 的安全测试只支持 Windows 11、macOS、ChromeOS 与 iPadOS，
打开了它的学区，任何 Linux 方案都进不去；没打开时 NWEA 允许普通浏览器测试，由锁定会话锁住。开考要监考在 NWEA 的控制台里确认，
中途离开、回来也要监考确认——这是 NWEA 自己的规矩，Arbella OS 不另设老师的退出码。

### 入口

- **Sign-in screen** (`show_on` has `login_screen`, the default): the app is listed with its name and icon; a click opens it
  without a password.
- **Desktop** (`desktop`, only together with `login_screen`): a launcher that, after a confirmation, ends the current session
  and returns to the sign-in screen, where the app is opened with another click.
- **App grid** (`apps`): the app opens as a window in the person's own session, not in a locked session
  (`docs/specs/2026-12-14-signed-in-kiosk-window-design.md`).
- **另一个会话还开着时不能进**：在桌面会话里用「切换用户」回到登录界面、再点锁定应用，会被拒绝并提示「请先回到那个会话注销」——
  否则锁定会话会开在还活着的桌面旁边，两边能来回切。座位上只要还有别的用户会话（活动或在后台），锁定应用就打不开；从桌面「进入」
  先结束了当前会话，不受影响。
- 上一位的清理还没做完时点同一个应用：拒绝，提示「上一位还没有完全退出」，等几秒再点。
- 应用从设置里删掉：先结束它的会话，再删账号与入口。

### 退出

- **网页 / PWA**：页面右边缘正中有 Arbella OS 考试扩展的「Options」把手（三点图标，可拖到左右边缘的别处），菜单里选「Exit」并确认后会话结束、回到登录界面。
- **按钮不在的地方**：Chrome 自己的错误页与拦截页（「无法访问此网站」「被管理员阻止」）不跑扩展，**没有按钮**；没联网时扩展装不上，
  也没有按钮（锁定会话每次都从更新源重新装扩展）。这时：60 秒内按 5 次 Alt+F4 出本机错误页「这个应用无法启动，请举手找老师」，
  再按一次 Alt+F4 结束会话；或长按电源键。Alt+F4 关掉 Chrome 本身只会原地重开。
- **本地程序**：用程序自己的关闭（或 Alt+F4），程序一退出会话就结束；它没有考试扩展。
- 电源键照常；中途离开的后果由考试平台决定。

### `user_agent` 的立场

`user_agent` 只用于**兼容**：有的网站看到 Linux 就拒绝，改一下 UA 就能用。它改不到 UA Client Hints。考试厂商要求的安全客户端不靠它：Arbella OS 是 ChromeOS 的替代，有需要时由考试扩展模拟 ChromeOS 或其他厂商支持的设备（NWEA 按 ChromeOS
kiosk PWA），同时联系厂商取得长期支持。

### 考试扩展的版本

考试扩展（`kiosk-extension/`）每改一次都要调高 `manifest.json` 的 `version`：Chrome 只在版本变高时更新，`publish.sh <版本> chrome`
拒绝版本更旧、或同一版本字节不同的扩展。它用自己的钥匙签（正式的 `kiosk-ext.pem` 随钥匙仪式在两根 U 盘上，lab 的在构建机上），
扩展 id 由钥匙算出；换钥匙会换 id，见 `image/docs/keys.md` 钥匙表。`publish.sh <版本> chrome` 只收已经进了 beta 的构建，所以
`publish.sh <版本> beta` 之后要在同一次操作里接着发 `chrome` 并同步到 S3——否则 beta 机器重启进新镜像时更新源上还没有扩展，锁定会话没有
「退出」按钮（第一次正式发布尤其如此，见 `image/docs/update-channels.md`「第一次正式发布的顺序」）。
