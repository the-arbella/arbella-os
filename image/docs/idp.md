# 身份系统（笔记本的 SSO 登录）

笔记本登录走 authd + 它的 OIDC broker（`/usr/libexec/authd-oidc`，镜像构建时从源码编，见 `mkosi.build`；不装 snapd，Ruling 1）。
镜像固定 `MASTERSOS_AUTH_CODE=1`（`authd-oidc.service.d/50-os-auth-code.conf`），所以**学校账号只有一条路**：
登录页的绘制区域打开学校的登录页（卡片），授权码 + PKCE，回调到本机的 broker。

- 学校账号在本机**没有密码**，没有离线登录，也不用手机扫码或设备码。每次登录、每次解锁都走完整验证；学校开了两步验证就每次都要做。
- 卡片里的 Chrome 每次都是一次性配置，不留登录状态。没有地址栏和标签页，登录界面关掉它开出的任何别的窗口；3 分钟没有操作或打开满 10 分钟就自动关闭。
- 卡片能打开登录页链接或跳转到的任何 `https` 页面（上游身份系统、人机验证、CDN 都不用配置），设备的 `chrome_policy` `URLBlocklist` 在卡片里同样生效。
- Camera, microphone and sound (2026-11-27): the issuer's own pages, and only they, get the camera and the microphone without a question and may play sound without a click, so the sign-in page can read a QR code or speak. Chrome's policy names the issuer's origin (`VideoCaptureAllowedUrls`, `AudioCaptureAllowedUrls`, `AutoplayAllowlist`: this host and port, no subdomain); every other page the card reaches is refused, an open card's included, and an issuer on plain http gets none. The sign-in page learns what the machine has from the browser itself (`navigator.mediaDevices.enumerateDevices()`); there is no Arbella OS-specific interface. Bluetooth is not opened.
- The card closes after 9 minutes 30 seconds (2026-11-25), half a minute before the sign-in service's own limit.
- 设计：`docs/superpowers/specs/2026-11-01-mastersos-login-screen-design.md`。

Arbella OS 只认标准 OIDC，判断账号一律看 `email`，不写任何一家身份系统的专用逻辑。差异全部收在下面的配置项里。

早期以本机密码、离线、设备码、refresh token 为前提的说明与实测，已从这份文档删掉：要查旧行为看 git 历史、`spikes/s1/FINDINGS.md` 与 `lab/results/` 下的验收记录。

## 身份系统必须满足

| 要求 | 为什么 |
|---|---|
| **授权码 + PKCE，允许回环回调** `http://127.0.0.1:48123/callback` | 回调地址写死在补丁 0003，身份系统要逐字登记。broker 只在本机回环上监听 |
| **ID token 里有 `email` 与 `email_verified = true`** | broker 用 `email` 当本机用户名，`email_verified` 不是 `true` 就拒绝（authd-oidc 的 genericprovider） |
| **A `login_name` and an `org` claim in the ID token** | The user name comes from `login_name`; the email is not read and `email_verified` is not needed. See "Issuer profile (patch 0007)" |
| **返回的邮箱就是学校主邮箱** | 学校返回的邮箱必须等于请求的账号，否则拒绝。这条防止在学校页面换账号回到别人的桌面 |
| **公网信任的证书**（见下） | 镜像不带、agent 也不下发任何额外的 CA（Ruling 3） |

不需要的：

- **设备码端点**：卡片模式下 broker 不再检查 `device_authorization_endpoint`（补丁 0004）。
- **refresh token**：broker 配置不再申请 `offline_access`，没有刷新令牌时登录不受影响。升级前存在盘上的 refresh token 在下一次卡片登录时被新令牌覆盖。

## broker 的补丁

Arbella OS carries the patches in `patches/authd-oidc/`, applied in file name order.

| 补丁 | 内容 | 现状 |
|---|---|---|
| `0001-reauth-on-refresh-error.patch` | 刷新被拒时重新认证，而不是报错拒绝 | 只在本机密码路径上有用，镜像开着卡片模式时走不到。保留，内容按字节核对 |
| `0002-keep-local-password-after-reauth.patch` | 重新认证后保留本机密码 | 同上 |
| `0003-authorization-code-on-greeter.patch` | `MASTERSOS_AUTH_CODE=1` 时设备码的两个登录方式改走授权码 + PKCE，回调到 `127.0.0.1:48123`（只监听回环；校验 `state`；同时只有一个流程，新的顶掉旧的），带 `login_hint=<邮箱>`。方式的 id 不变；UI 层仍是 `qrcode`，`content` 是授权地址、`code` 为空 | 卡片的基础 |
| `0004-card-only-login.patch` | 见下 | 卡片的基础 |
| `0005-follow-reselected-sign-in.patch` | A session that selects the card mode again while its page still waits for the person gets the same page (same URL, state and PKCE verifier), with its ten minutes started anew. A page that was used, refused or expired, or that belongs to another session, is never given out again: a new one opens. A cancelled `IsAuthenticated` leaves the page and any answer on it to the next call; the page is closed when its answer is used, its time is over, its session ends or another session needs the port | authd 0.6.1's PAM module selects the mode twice when GDM echoes its own selection back (canonical/authd#1121, fixed in authd 0.7.0), and the two answers reach the login screen in either order. When each selection opened a page of its own, the card could stay on the one already closed: "unexpected state", and no way in with the right password. Model: `image/spec/CardPage.tla`. Own tests: `TestArbellaReselect*` and `TestArbellaSelectionsAtOnceGetOnePage` (through the broker), `TestArbellaSamePage*` (the page's life) |
| `0007-issuer-profile.patch` | Always on (see "Issuer profile (patch 0007)" below): the broker names the local user from the `login_name` claim instead of `email`, needs no `email_verified`, always asks for the scope `arbella.facts` (and `org:<school id>` when the computer has joined a school), checks the ID token's `org` against the joined school (or, on a free computer, accepts any `org`), and after a card login hands the person's facts, and on a free computer the access token for joining, to `pam-session` through `/run/arbella-os/facts` and `/run/arbella-os/join` | Sign-in no longer depends on email. Own tests: `TestArbellaProfileIsAlwaysOn`, `TestArbellaFreeComputerAcceptsOrgAndWritesJoinFile`, `TestArbellaFreeComputerDeniesATokenWithoutOrg`, `TestArbellaNewSessionLeavesHandOffsAlone` and others (the list is in the patch) |
| `0008-callback-page-and-refused-port.patch` | Closing a sign-in flow (0003) frees the loopback port at once but shuts its server down gracefully (`Shutdown`, at most 2 s, then `Close`) instead of `server.Close`, which drops active connections: the waiting flow closes it as soon as it has the code (0005 does so before the token exchange), while the "Signed in" page may still be unwritten, and the browser got a closed connection. The refusal tests of 0001 point the token endpoint at port 1 instead of a port freed after `Listen(":0")`, which a parallel subtest's server could take | Fixes an EOF the browser could get on the callback, and the flaky `TestArbellaRefreshRefusalOffersDeviceCode/Connection_refused_falls_back_to_offline`; the patches before it stay byte-identical. Own test: `TestArbellaAuthCodeCloseFinishesResponseUnderWay` |
| `0009-new-person-marker.patch` | At the start of every authentication, while `/run/arbella-os/new-person` exists (the agent leaves it while a new person's card is open on the sign-in screen) the broker has no expected school: it asks for no `org:` scope and admits any school's member, as on a free computer; otherwise `os-expected-org` decides as before. A marker that cannot be looked at is no marker | A person new to a computer joined to other schools can sign in with their own school; the agent then selects or joins that school. 0007 stays byte-identical. Own tests: `TestArbellaNewPersonMarkerGivesNoExpectedOrg`, `TestArbellaNewPersonMarkerAndOtherFileStates`, `TestArbellaNewPersonFilesVanishBetweenReads`, `TestArbellaNewPersonUnreadableMarkerIsNoMarker`, `TestArbellaNewPersonProfileOffStaysOff`, `TestArbellaNewPersonMarkerAdmitsAnotherSchoolsMember` |
| `0010-closed-page-is-no-retry.patch` | A card sign-in that fails (the page answered with an error or without a code, the token exchange failed, the page's time is over) is denied instead of offered for a retry. After an error or a redirect without a code the page the browser is sent back to says "Could not sign in" instead of "Signed in"; it is written before the token exchange, so when only the exchange fails it still says "Signed in" until the card closes | The page's listener is closed by then. A retry kept the login screen on that page: the message stood there without the email field, and the keyboard could not leave it. Now the sign-in ends, and the person starts again from their email. Own tests: `arbella_refused_test.go` |
| `0011-one-grant-at-a-time.patch` | Every login that is granted is recorded in one step under one lock: a login that was cancelled stops there and records nothing; the join and facts files the person's earlier login left are removed (when one cannot be, the login is denied); then the token, the removal of the old local password and the new files are written. The facts are fetched before that step and the request ends with the login | The agent only reads what the sign-in it opens the session for left, and what still runs of a cancelled one cannot write over the next. Model: `core/agent/src/join/spec/SignInHandOff.tla`. Own tests: `arbella_grant_test.go` |
| `0012-device-id-at-sign-in.patch` | A new sign-in on a joined computer carries `device:<id>` scopes: the selected school's id from `os-device-ids`, or every school's while the new person's card is open. Sign-ins of a person who has a session at logind carry none (an unlock); the greeter, the user's service manager, background jobs and ttys are no such session, a closing one is. When the file or logind (2 s in all) does not say, none | The platform decides whether this computer may be signed in to; an unlock is never refused for it, and no doubt keeps anybody out. Model: `image/spec/DeviceId.tla`. Own tests: `arbella_deviceid_test.go` |
| `0013-same-person.patch` | The ID token's `sub` is compared with the one this computer recorded for the login name (the name of the directory below `/var/lib/authd-oidc/<issuer>/` the login name links to; a directory that is no link is known by its token). When it differs, or there is no readable record, and `/home/<login name>` is there or cannot be looked up, the login is denied before the grant and nothing is changed. When the home is gone the record becomes the new person's, under the lock of 0011, where the comparison runs once more | authd 0.6.1 knows a person by the login name alone and gives a known name its old user id and home. Needs `ProtectHome=read-only` in `authd-oidc.service`: with `yes` every home looks gone. The record's directory carries the issuer's address, so before the issuer's address changes the records must be moved to the new one, or everybody with a home is denied. Not told apart: when an older version already gave the name and a new home to another person, the record still names the earlier one, so the person whose home it is is denied until that home is removed (removing the school on the sign-in screen leaves it; the erase of the computer removes it). Model: `core/agent/src/join/spec/SamePerson.tla`. Own tests: `arbella_same_person_test.go` |

`0004` 在 `MASTERSOS_AUTH_CODE=1` 时生效：

- 不提供本机密码方式（按名字选也被拒），卡片之后不问 `newpassword`。
- 连不上身份系统时 `NewSession` 直接报 `Error connecting to provider`，没有离线登录。登录页按这句话显示断网提示。
- 登录方式不再依赖 `device_authorization_endpoint`。
- 不依赖 refresh token：第二次登录看到缓存里没有刷新令牌，照常走卡片；缓存里过期或带着旧令牌也一样，不会停在「令牌过期」。
- 授权地址带 `ui_locales`：优先用系统语言：先 `/etc/locale.conf`，再 `/etc/default/locale`，最后是进程的 `LANG`；都没有时才用会话的语言（authd 传来的 `lang`）。读文件是因为登录页改语言时不重启，broker 的环境变量是开机时定的，GDM 的会话进程也还留着旧的 `LANG`（VM 121 从泰文切阿拉伯文时实测）。转成 `th-TH` 这样的标签，转不出来就不传。
- 旧的本机密码哈希在下一次卡片登录成功后删除。

它不能先于锁屏改动发布，否则学校账号解不了锁。

自带测试 `TestArbellaCardOnly*`、`TestArbellaBCP47Tags`、`TestArbellaSystemLangFallsBackToEnvironment`。

怎么带：`mkosi.build` 核对固定的 commit 之后按文件名顺序对每个补丁先 `git apply --check` 再 `git apply`，不再适用就构建失败；`go build` 之前跑补丁自带的 `TestArbella*`（在 chroot 里以 root 跑，上游有几个只读目录的用例以 root 跑不过，所以只跑这些）；版本号记成 `0.5.2+arbella-os`，`authd-oidc.build-info` 记 `authd_oidc_patches=<文件名>:<sha256> …`。`build.sh` 要求镜像里有这一行、而且与构建树里的 `patches/authd-oidc/` 逐个一致；`tests/check-tree.sh` 第 32 条管目录里只有 `NNNN-<名字>.patch`、每个只改 `authd-oidc-brokers/` 并自带 `TestArbella` 测试。换 tag 时补丁要重新做。

## Issuer profile (patch 0007)

The profile is always on: the broker only talks to an Arbella OS issuer, which names every person itself and sends the claims below.

**Claims and scopes**

- The authorization request always carries the scope `arbella.facts`. When the computer has joined a school it also carries `org:<school id>`; a free computer asks for no organisation.
- The ID token must carry `login_name`: lowercase, exactly one `@`, local part `[a-z0-9._-]{1,64}`, domain `[a-z0-9.-]{1,253}`. It is the local user name. The broker reads no `email` and does not need `email_verified`. The "returned account = requested account" check compares `login_name`, and the login hint is the `login_name`. Everything keyed on the name (such as `signin-import`, which hands the card's cookies to the new session) works as before.
- The ID token's `org` (a lowercase UUID) is checked against the computer's state, see below.
- Denied before grant, so authd registers nobody (the refusal texts are shown on the login screen): no `sub`, no ID token, a missing or wrongly shaped `login_name` (`this account has no valid login name`), and, by state: on a joined computer an `org` that is not the school's (`this account is not a member of this school`); on a free computer no `org` (`Sign in with a school account to use this computer, or use Guest.`) or one that is not a lowercase UUID. Also a `sub` that is not the person recorded for the login name while a home of that name is there (0013: `This computer still has files of another account with this address. Ask your school for help.`).

**The expected-org file: the state of the computer**

- `/etc/authd/oidc/os-expected-org`, beside `broker.conf` (0644, outside `broker.conf.d/`): exactly one lowercase UUID line, the id of the school the computer joined, plus blank lines and `#` comments; at most 4096 bytes. The agent writes it when the computer joins a school. The broker reads it at the start of every authentication, so a join takes effect at once.
- `/etc/authd/oidc/os-device-ids`, beside it (root 0600): one line `<school id> <device id>` per joined school, both lowercase UUIDs, plus blank lines and `#` comments; at most 64 KiB. The agent writes it at every change of the joined schools and at every start, and removes it on a free computer. The broker (patch 0012) reads it at a new sign-in; missing or damaged, the computer is not named and sign-in goes on.
- No file: the computer is free.
- A file that is there but unusable (unreadable, over 4096 bytes, not exactly one lowercase UUID): every sign-in is denied before grant (`school sign-in is not set up on this device`). A damaged file never turns a joined computer into a free one.

**The hand-offs (facts and join)**

- Only after a card login was granted, in a directory that must be root's own (0700, not a symlink; created by tmpfiles; the unit gets `ReadWritePaths=-` for both from `50-os-facts.conf`). Files are named from the authenticated `login_name` only, mode 0600, written by rename, replacing an earlier file of that name. Starting an authentication deletes nothing: a name typed on the sign-in screen must not remove another person's file.
- Facts: the broker asks the issuer's userinfo endpoint with this login's access token and writes `/run/arbella-os/facts/<login_name>.json`: `{"version":1,"user":"<login_name>","granted_at":<unix seconds>,"facts":{...}}` or the same with `"error":"<text>"` instead of `facts`. `facts` keeps only `sub`, `org`, `org_role`, `org_nodes`, `classes`, `age_band`. The error form is written when the login has no access token, the issuer is not reachable, the userinfo request fails, takes longer than 5 s or answers with more than 64 KiB or no JSON object, when the answer has no `sub` or `org`, or when its `sub` or `org` differs from the ID token's. The text is the broker's own, never the answer's body or a token. The facts never decide the login; an earlier facts or join file that cannot be removed denies it (0011).
- Join (free computer only): `/run/arbella-os/join/<login_name>.json` is `{"org":"<uuid>","access_token":"<token>","expires_at":"<RFC 3339>"}`. A token without a value or an expiry leaves no file. The broker never calls the platform's join itself: `pam-session` reads the file, checks `expires_at`, deletes it, and joins the computer.
- The reader of both is `pam-session`. A missing, error or stale facts file means no facts: rules without fact conditions still apply, and the fallback applies when none matches (user-layer design §5).

## 用户看到的流程

1. 登录页的用户列表点头像，或输入完整邮箱（打名字时框下就给出 “名字@学校域名”，选中即填好地址）。broker 由登录页扩展代选：名字带 `@` 走学校；本机账号不能登录。
2. 绘制区域打开学校的登录页，邮箱已带上（`login_hint`），语言跟系统。验证方式由学校决定。
3. 验证通过进桌面，第一次登录时自动建账号。

取消或 3 分钟无操作回到用户列表。断网时提示连不上学校，带「重试」；Wi-Fi 在顶部可以连。

## 卡片的登录交给桌面浏览器

设计：`docs/specs/2026-11-05-browser-signin-handoff-design.md`。卡片里登录学校之后，身份系统设在卡片里的 cookie 交给这个人自己的
桌面 Chrome：桌面上用同一个身份系统单点登录的网站一打开就是登录好的。对哪一家身份系统都一样，学校不用配任何东西。

- 只交给刚用卡片登录的那个学校账号（`gdm-authd` 上名字带 `@`，邮箱等于卡片 URL 的 `login_hint`），并且只在两分钟内。
  每开一次卡片先作废上一次留下的一切；取消、登录被拒、换人、解锁、访客、锁定应用都拿不到。
- 只交卡片策略放行的主机（issuer 以及往上到可注册域名为止的域 cookie，按公共后缀表，绝不收 `.ac.th`、`.co.th` 这类公共后缀）的 cookie。会话 cookie 改成**交接后 12 小时过期**，
  所以桌面上的学校登录最多维持一个上学日；持久 cookie 保留身份系统自己定的期限。学校想让桌面上的登录更短，在身份系统里缩短会话。
- 桌面 Chrome 已经开着时这次不交（Chrome 占着 cookie 库）：学生在桌面上照常登录一次即可。第一次登录（还没有 Chrome 配置）也交。
- 怎么查：卡片单元的日志 `journalctl -u 'os-login-browser@*'`（`signin-handoff: handed to uid …`）、用户的
  `journalctl --user -u os-signin-import`（`… cookies merged` / `in a new profile` / `nothing was handed over`）。
- 身份系统一侧要注意：卡片里的会话就是桌面上的会话。在身份系统里登出或停用账号，桌面上的单点登录也随之失效。

## 代价与边界

- **没有网就进不去**：学校账号没有离线登录。已经在用的桌面不受断网影响；屏幕回到登录页之后要联网才能回到桌面。
- **每次登录和解锁**都要走学校的验证，这正是公用电脑要的行为。
- **需要网页认证的网络**（酒店、机场）：登录页的 Chrome 打不开认证页，只能进 Guest 完成认证后再回来登录。
- **被停用的账号**下一次登录时被身份系统拒绝。已经开着的会话不会被踢出。
- **没有本机密码**：`passwd`、GNOME 设置都改不了学校账号的密码，改密码在学校的系统里做。
- 别校的账号由 broker 在授权之前拒绝（补丁 0007），不留记录。
- **authd keeps a record** (login name, display name, uid) of everyone who was granted a sign-in, also after their school is
  removed from the computer (design `docs/specs/2026-12-18-settings-and-binding-design.md` §6.7). Only the erase clears it.

## 镜像里的东西

| 路径 | 内容 |
|---|---|
| `/usr/libexec/authd-oidc` | broker（authd 仓库 `authd-oidc-brokers/`，tag 与 commit 写死在 `mkosi.build`，带 `patches/authd-oidc/` 的补丁、`authd-oidc version` 报 `0.5.2+arbella-os`；构建来源（含 `authd_oidc_patches=` 每个补丁的 sha256）在 `/usr/lib/arbella-os/authd-oidc.build-info` 与 `build-info.txt`） |
| `/etc/authd/brokers.d/oidc.conf`（镜像里是 `/usr/lib/arbella-os/authd/oidc-broker.conf`） | 向 authd 注册 broker（总线名 `com.ubuntu.authd.Oidc`、对象 `/com/ubuntu/authd/Oidc`，照上游 snap） |
| `/etc/authd/oidc/broker.conf` | 骨架（0600，跟着镜像走）：没有 issuer，`allowed_users = ALL` |
| `/etc/authd/oidc/broker.conf.d/` | 0700，agent 写 `10-arbella-os.conf`（0600）。目录空时 broker 不启动（`ConditionDirectoryNotEmpty=`） |
| `/etc/authd/oidc/os-expected-org` | 0644, written by the agent when the computer joins a school (the school's id, one lowercase UUID line); absent on a free computer. The broker (patch 0007) reads it at the start of every authentication |
| `/etc/authd/oidc/os-device-ids` | 0600, written by the agent: the id by which each joined school knows this computer; absent on a free computer. The broker (patch 0012) reads it at a new sign-in |
| `/run/arbella-os/new-person` | Volatile marker, root 0644, empty, written by the agent (`new_person` op) while a new person's card is open on the sign-in screen. The broker (patch 0009) only looks at it (`Lstat`), with the unit's default access to `/run` (`ProtectSystem=strict` keeps it readable; root owns `/run/arbella-os`): no `ReadWritePaths=` is needed |
| `/run/arbella-os/facts/` | tmpfiles, root 0700. The broker writes `<login_name>.json` (0600) here after a card login (patch 0007); `pam-session` will read and delete it (user layer Plan B, not built yet). The unit's `ReadWritePaths=` comes from `authd-oidc.service.d/50-os-facts.conf` |
| `/run/arbella-os/join/` | tmpfiles, root 0700. On a free computer the broker writes `<login_name>.json` (0600) here after a card login (patch 0007): the access token, its expiry and the school, for `pam-session` to join with; the reader deletes it |
| `/var/lib/authd-oidc/` | broker 的数据（token 缓存），0700 |
| `authd-oidc.service` | D-Bus 激活，`ProtectSystem=strict`、只能写自己的状态目录、没有任何 capability |
| `/usr/share/dbus-1/system.d/com.ubuntu.authd.Oidc.conf` | 系统总线策略：只有 root 能拥有这个名字、只有 root（authd）能调它 |
