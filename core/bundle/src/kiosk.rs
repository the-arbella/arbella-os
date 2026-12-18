//! Rules and constants for locked (kiosk) apps that the agent shares: the managed Chrome policy keys, the exam
//! and platform extensions, the checks of ids, hosts and paths. The app type itself is
//! [`crate::settings::KioskApp`].

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::checks;

/// id 最多这么多个字符：`kiosk-<id>` 在账号名的 32 字节以内。
pub const MAX_ID_LEN: usize = 24;
/// `url` 与扩展 `update_url` 最多这么多字节。
pub const MAX_URL_LEN: usize = 2048;
/// An `inject` script is at most this many bytes (64 KiB).
pub const MAX_INJECT_BYTES: usize = 64 * 1024;

/// 应用自己的 `chrome_policy` 不能写的键（`kiosk_policy_locked`）：设计 §4.5 表里的每一条（`PrintingEnabled`
/// 除外：表里写明应用可以打开打印），加上扩展与 PWA 的四个，再加 `3rdparty`——扩展的托管配置只从
/// `extensions[].config` 来，否则应用能借它改写考试扩展的配置——以及另外三条放开扩展安装的策略。
pub const LOCKED_KEYS: &[&str] = &[
    "URLBlocklist",
    "URLAllowlist",
    "DeveloperToolsAvailability",
    "IncognitoModeAvailability",
    "BrowserGuestModeEnabled",
    "BrowserAddPersonEnabled",
    "BrowserSignin",
    "SyncDisabled",
    "DownloadRestrictions",
    "AllowFileSelectionDialogs",
    "PasswordManagerEnabled",
    "AutofillAddressEnabled",
    "AutofillCreditCardEnabled",
    "TaskManagerEndProcessEnabled",
    "ScreenCaptureAllowed",
    "ExtensionInstallBlocklist",
    "DefaultBrowserSettingEnabled",
    "PromotionalTabsEnabled",
    // 关窗口就要真的退出：`kiosk run` 等 Chrome 退出才重开（计划 9 Task 6 复审 M3）
    "BackgroundModeEnabled",
    "ExtensionSettings",
    "ExtensionInstallForcelist",
    "WebAppInstallForceList",
    "3rdparty",
    // 锁定应用带扩展只有 `extensions` 一条路：不许另开允许名单、安装来源或扩展类型。
    "ExtensionInstallAllowlist",
    "ExtensionInstallSources",
    "ExtensionAllowedTypes",
    // 已弃用的旧名：新名没设时 Chrome 退回读旧名（我们不设 ExtensionInstallAllowlist，按 id 写的
    // ExtensionInstallWhitelist 会盖过 "*" 的阻止），一并锁上。
    "ExtensionInstallWhitelist",
    "ExtensionInstallBlacklist",
    "URLWhitelist",
    "URLBlacklist",
    // 考试扩展的「退出」按钮靠原生消息宿主：只许本机的那一个，不许用户级宿主。
    "NativeMessagingBlocklist",
    "NativeMessagingAllowlist",
    "NativeMessagingUserLevelHosts",
];

/// 默认锁里应用可以在自己的 `chrome_policy` 里改的几条（不是 [`LOCKED_KEYS`]）：打印（设计 §4.5 原有），以及
/// 终审 I3 加的翻译、拼写检查、Lens、生成式 AI 与用户反馈——考试里默认都不该有，但某个应用确实要用时可以打开。
pub static OPTIONAL_DEFAULTS: std::sync::LazyLock<Vec<(&'static str, Value)>> =
    std::sync::LazyLock::new(|| {
        vec![
            ("PrintingEnabled", json!(false)),
            ("TranslateEnabled", json!(false)),
            ("SpellcheckEnabled", json!(false)),
            // 1 = 不显示 Lens 的「用 Google 搜索屏幕」
            ("LensOverlaySettings", json!(1)),
            // 2 = 关掉全部生成式 AI 功能
            ("GenAiDefaultSettings", json!(2)),
            ("UserFeedbackAllowed", json!(false)),
        ]
    });

/// 本机的错误页（镜像里）：Chrome 60 秒内退出 5 次，`kiosk run` 改开它（设计 §4.4）。`URLBlocklist` 是
/// `["*"]`，`file://` 也在里面，所以放行名单的最后一项是它——只是这一个文件，不是整个 `file://`。Chrome 按路径
/// 前缀匹配（`…/kiosk-error.html` 后面再接什么也算），`/usr` 是只读的镜像、那里没有同前缀的文件，实际上就是这一页。
pub const ERROR_PAGE: &str = "file:///usr/share/arbella-os/kiosk-error.html";

/// 考试扩展「退出」按钮用的原生消息宿主（镜像里的宿主清单同名）。
pub const EXIT_HOST: &str = "com.arbellalabs.os.kiosk_exit";

/// 考试扩展「Get help」用的原生消息宿主（镜像里的宿主清单同名，→ `agent support native-host`）。
pub const SUPPORT_HOST: &str = "com.arbellalabs.os.support";

/// Where the image carries the exam extension's update manifest. A fresh Chrome profile installs from disk, so the Exit
/// button needs no network. Only the exam extension may use it, and only as this exact string; school `extensions` stay https.
pub const EXAM_LOCAL_UPDATE_URL: &str = "file:///usr/lib/arbella-os/kiosk-ext/updates.xml";

/// Arbella OS 考试扩展：每个网页 / PWA 锁定会话都强制安装它。id 由签名钥匙的公钥算出，lab 与正式不同，
/// 所以不写死在这里：镜像里的 `/usr/lib/arbella-os/kiosk-ext.json` 给出（裁定 R1），agent 读了传进 [`chrome_policy`]。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExamExtension {
    /// 32 个 a–p。
    pub id: String,
    /// 更新清单（`updates.xml`）的 https 地址，或镜像里的 [`EXAM_LOCAL_UPDATE_URL`]。
    pub update_url: String,
}

impl ExamExtension {
    /// 镜像里的 `kiosk-ext.json` 读出来之后先过这一关（裁定 R1）：id 与 `extensions` 同一条规则（32 个 a–p），
    /// `update_url` 与扩展的 `update_url` 同一条 https 与主机规则。不过就是原因。
    pub fn check(&self) -> Result<(), String> {
        if !extension_id_ok(&self.id) {
            return Err(format!(
                "Exam extension id {:?} must be 32 lowercase letters a-p",
                self.id
            ));
        }
        if self.update_url == EXAM_LOCAL_UPDATE_URL {
            return Ok(());
        }
        https_host(&self.update_url)
            .map(|_| ())
            .map_err(|why| format!("Exam extension update_url {:?} {why}", self.update_url))
    }
}

/// The platform extension the agent builds on the Device for an app with `platform` or `inject`
/// (design §3.4): its id (from the Device's key for this app) and its local update manifest. It
/// has the start page, the ChromeOS disguise and the inject script, and the permissions they need;
/// the exam extension has none of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformExtension {
    pub id: String,
    pub update_url: String,
}

/// The key of the exam extension's managed storage (`3rdparty`) that names the app's platform
/// extension: the only other extension it takes `{cmd:"exit"}` from.
pub const EXAM_PLATFORM_KEY: &str = "platform_extension";

/// A `managed_config` file is at most this many bytes (64 KiB).
pub const MAX_MANAGED_CONFIG_BYTES: usize = 64 * 1024;

/// The rules for the contents of a `managed_config` file, where the contents are at hand: UTF-8
/// JSON whose top level is an object, at most [`MAX_MANAGED_CONFIG_BYTES`]. The object, or the
/// reason otherwise.
pub fn check_managed_config(bytes: &[u8]) -> Result<Map<String, Value>, String> {
    if bytes.len() > MAX_MANAGED_CONFIG_BYTES {
        return Err(format!(
            "is {} bytes, more than the {} KiB a managed configuration may have",
            bytes.len(),
            MAX_MANAGED_CONFIG_BYTES / 1024
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "is not UTF-8 text".to_string())?;
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err("is JSON, but not an object at the top level".into()),
        Err(e) => Err(format!("is not valid JSON ({e})")),
    }
}

/// The rules for the contents of an `inject` script, where the contents are at hand (the agent,
/// `arbella-os check`): at most [`MAX_INJECT_BYTES`], UTF-8, no NUL. The reason otherwise.
pub fn check_inject_source(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_INJECT_BYTES {
        return Err(format!(
            "is {} bytes, more than the {} KiB an inject script may have",
            bytes.len(),
            MAX_INJECT_BYTES / 1024
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "is not UTF-8 text".to_string())?;
    if text.contains('\0') {
        return Err("contains a NUL character".into());
    }
    Ok(())
}

/// What a Device knows about itself for the device attribute methods of `managed.js` (design
/// docs/specs/2026-11-10-kiosk-managed-apis-design.md §4): the matched `[[device]]`'s annotations,
/// the device id, `/etc/hostname` and the hardware serial. `None` where there is no value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceValues {
    pub asset_id: Option<String>,
    pub location: Option<String>,
    pub directory_id: Option<String>,
    pub hostname: Option<String>,
    pub serial: Option<String>,
}

/// Chrome 扩展的 id：32 个 a–p。
pub fn extension_id_ok(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// 校验不过的一处：`code` 是 lint 的代码，`field` 是应用下的字段名（id 本身是 `"id"`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KioskError {
    pub code: &'static str,
    pub message: String,
    pub field: &'static str,
}

fn fail<T>(code: &'static str, field: &'static str, message: String) -> Result<T, KioskError> {
    Err(KioskError {
        code,
        message,
        field,
    })
}

/// 应用的系统账号名。
pub fn account_name(id: &str) -> String {
    format!("kiosk-{id}")
}

/// TOML 表 → JSON 对象（Chrome 策略用；分组的 `chrome_policy` 也走这里）。日期时间报错「Chrome 策略里不支持
/// 日期时间」；非有限的浮点数（`nan`、`inf`）JSON 表示不了，同样报错。错误前面带上键的路径（`键 A: 键 b: …`）。
pub fn toml_table_to_json(t: &toml::Table) -> Result<Map<String, Value>, String> {
    let mut m = Map::new();
    for (k, v) in t {
        m.insert(
            k.clone(),
            toml_to_json(v).map_err(|e| format!("key {k}: {e}"))?,
        );
    }
    Ok(m)
}

fn toml_to_json(v: &toml::Value) -> Result<Value, String> {
    Ok(match v {
        toml::Value::String(s) => Value::String(s.clone()),
        toml::Value::Integer(i) => Value::from(*i),
        toml::Value::Float(f) => match serde_json::Number::from_f64(*f) {
            Some(n) => Value::Number(n),
            None => {
                return Err(format!(
                    "non-finite number {f} is not supported in a Chrome policy"
                ))
            }
        },
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Datetime(_) => {
            return Err("datetime is not supported in a Chrome policy".into())
        }
        toml::Value::Array(a) => {
            Value::Array(a.iter().map(toml_to_json).collect::<Result<_, _>>()?)
        }
        toml::Value::Table(t) => Value::Object(toml_table_to_json(t)?),
    })
}

/// Whether `id` is a valid app id: `^[a-z][a-z0-9-]{0,23}$`.
pub fn id_ok(id: &str) -> bool {
    id.len() <= MAX_ID_LEN
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// id：`^[a-z][a-z0-9-]{0,23}$`。
pub fn check_id(id: &str) -> Result<(), KioskError> {
    if id_ok(id) {
        Ok(())
    } else {
        fail(
            "kiosk_id_invalid",
            "id",
            format!(
                "Kiosk app id {id:?} must start with a lowercase letter, contain only lowercase letters, digits and -, and be at most {MAX_ID_LEN} characters"
            ),
        )
    }
}

/// `https://` 开头、有内容，不含空白、控制字符、引号与反斜杠（这些会进 `.desktop` 与 JSON）。
pub(crate) fn https_url(u: &str) -> Result<&str, &'static str> {
    let Some(rest) = u.strip_prefix("https://") else {
        return Err("is not an https:// address");
    };
    if u.len() > MAX_URL_LEN {
        return Err("is too long");
    }
    if u.chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\'))
    {
        return Err("contains whitespace, control characters, quotes or a backslash");
    }
    if rest.is_empty() {
        return Err("has no host name");
    }
    Ok(rest)
}

/// https 地址（[`https_url`]）的主机名，规范化后；不带用户名或密码，端口可以有（放行名单按主机名）。
/// `url` 与扩展的 `update_url` 共用。
pub fn https_host(u: &str) -> Result<String, String> {
    let rest = https_url(u)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err("must not carry a user name or password (@)".into());
    }
    let h = match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            if !matches!(port.parse::<u16>(), Ok(n) if n >= 1) {
                return Err(format!(
                    "has port {port} that is not a port number (1-65535)"
                ));
            }
            h
        }
        _ => authority,
    };
    host(h).map_err(|why| format!("has host name {h:?} that {why}"))
}

/// 主机名：小写、去掉结尾的点之后，字符集同 [`checks::allowed_domain`]（小写字母、数字、. 与 -），
/// 至少两段、每段 1–63 字节，顶级域不是纯数字（挡住 IP 地址）。不许 `*`、路径、端口；
/// 非 ASCII 的国际化域名要写成 punycode。
pub fn host(d: &str) -> Result<String, String> {
    if !d.is_ascii() {
        return Err("contains non-ASCII characters (write internationalized domain names as punycode, xn--...)".into());
    }
    if d.contains('*') {
        return Err(
            "must not use the wildcard * (a host name already includes its subdomains)".into(),
        );
    }
    if d.contains(['/', ':']) {
        return Err("must not include a scheme, path or port".into());
    }
    let h = d.to_ascii_lowercase();
    let h = h.strip_suffix('.').unwrap_or(&h).to_string();
    checks::allowed_domain(&h)
        .map_err(|_| "may contain only letters, digits, . and -".to_string())?;
    let labels: Vec<&str> = h.split('.').collect();
    if labels.iter().any(|l| l.is_empty() || l.len() > 63) {
        return Err("has an empty label or one longer than 63 bytes".into());
    }
    if labels
        .iter()
        .any(|l| l.starts_with('-') || l.ends_with('-'))
    {
        return Err("has a label starting or ending with -".into());
    }
    if labels.len() < 2 {
        return Err("has a single label (a whole top-level domain cannot be allowed)".into());
    }
    if labels
        .last()
        .is_some_and(|t| t.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(
            "is not a host name (the top-level label is all digits, like an IP address)".into(),
        );
    }
    Ok(h)
}

/// An absolute path under one of `prefixes` (each ends in `/`): every segment non-empty, not `.` or `..`,
/// only letters, digits, `.`, `_`, `-`, `+`. No arguments, so no shell commands either.
pub(crate) fn abs_path_under(x: &str, prefixes: &[&str]) -> bool {
    x.len() <= 4096
        && prefixes.iter().any(|p| {
            x.strip_prefix(p).is_some_and(|rest| {
                rest.split('/').all(|seg| {
                    !seg.is_empty()
                        && seg != "."
                        && seg != ".."
                        && seg.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')
                        })
                })
            })
        })
}

/// A program path a locked app's `exec` may name: an absolute path under `/usr/` or `/opt/` whose parts are letters,
/// digits, `.`, `_`, `-`, `+` ([`abs_path_under`]). The agent applies the same rule to the program it finds in a
/// `kiosk = true` .deb app, so an app it builds is never refused by the kiosk step afterwards.
pub fn exec_path_ok(x: &str) -> bool {
    abs_path_under(x, &["/usr/", "/opt/"])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 从 agent 挪过来的转换：整数不变浮点、日期时间与非有限数报错（带键路径）。
    #[test]
    fn toml_table_to_json_converts() {
        let t: toml::Table = "A = 1\nB = 1.5\nC = [\"x\", true]\n[D]\nE = { F = 2 }\n"
            .parse()
            .unwrap();
        let j = toml_table_to_json(&t).unwrap();
        assert_eq!(
            serde_json::Value::Object(j.clone()),
            serde_json::json!({"A": 1, "B": 1.5, "C": ["x", true], "D": {"E": {"F": 2}}})
        );
        assert!(j["A"].is_i64());
        let t: toml::Table = "A = [{ b = 1979-05-27 }]\n".parse().unwrap();
        assert_eq!(
            toml_table_to_json(&t).unwrap_err(),
            "key A: key b: datetime is not supported in a Chrome policy"
        );
        let t: toml::Table = "A = nan\n".parse().unwrap();
        assert!(toml_table_to_json(&t).unwrap_err().contains("non-finite"));
    }

    /// The local manifest is accepted as one exact string: no prefix match, no path normalisation.
    #[test]
    fn exam_extension_local_url_is_exact() {
        let with = |url: &str| ExamExtension {
            id: "abcdefghijklmnopabcdefghijklmnop".into(),
            update_url: url.into(),
        };
        assert_eq!(with(EXAM_LOCAL_UPDATE_URL).check(), Ok(()));
        for url in [
            "file:///usr/lib/arbella-os/kiosk-ext/other.xml",
            "file:///usr/lib/arbella-os/kiosk-ext/updates.xml.bak",
            "file:///usr/lib/arbella-os/kiosk-ext/",
            "file:///var/lib/os-public/kext/updates.xml",
            "file:///home/kiosk-nwea/updates.xml",
            "file:///usr/lib/arbella-os/kiosk-ext/../kiosk-ext/updates.xml",
            "file:///usr/lib/arbella-os/../arbella-os/kiosk-ext/updates.xml",
            "file:///usr/lib/arbella-os/kiosk-ext//updates.xml",
            "file:///usr/lib/arbella-os/kiosk-ext/updates.xml?v=1",
            "file:///usr/lib/arbella-os/kiosk-ext/updates.xml#a",
            "file://localhost/usr/lib/arbella-os/kiosk-ext/updates.xml",
            "FILE:///usr/lib/arbella-os/kiosk-ext/updates.xml",
            " file:///usr/lib/arbella-os/kiosk-ext/updates.xml",
            "file:///usr/lib/arbella-os/kiosk-ext/updates.xml ",
            "http:///usr/lib/arbella-os/kiosk-ext/updates.xml",
            "http://os.arbellalabs.com/usr/lib/arbella-os/kiosk-ext/updates.xml",
        ] {
            assert!(with(url).check().is_err(), "{url}");
        }
    }

    /// 镜像里的 `kiosk-ext.json` 读出来之后 agent 先校验（裁定 R1）：id 与 `extensions` 同一条规则，
    /// `update_url` 与扩展的 `update_url` 同一条 https 与主机规则。
    #[test]
    fn exam_extension_check() {
        let ok = ExamExtension {
            id: "abcdefghijklmnopabcdefghijklmnop".into(),
            update_url: "https://os.arbellalabs.com/chrome/updates.xml".into(),
        };
        assert_eq!(ok.check(), Ok(()));
        for (id, url) in [
            (
                "abcdefghijklmnopabcdefghijklmnoq",
                "https://os.arbellalabs.com/u.xml",
            ),
            ("abcdefghijklmnop", "https://os.arbellalabs.com/u.xml"),
            (
                "ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP",
                "https://os.arbellalabs.com/u.xml",
            ),
            ("", "https://os.arbellalabs.com/u.xml"),
            (ok.id.as_str(), "http://os.arbellalabs.com/u.xml"),
            (ok.id.as_str(), "https://user@os.arbellalabs.com/u.xml"),
            (ok.id.as_str(), "https://localhost/u.xml"),
            (ok.id.as_str(), "https://10.0.0.1/u.xml"),
            (ok.id.as_str(), "https://os.arbellalabs.com/u \"x\".xml"),
            (ok.id.as_str(), ""),
        ] {
            let e = ExamExtension {
                id: id.into(),
                update_url: url.into(),
            };
            assert!(e.check().is_err(), "{id} {url}");
        }
    }

    #[test]
    fn managed_config_source_rules() {
        let map = check_managed_config(br#"{"a":1}"#).unwrap();
        assert!(map.contains_key("a"));
        assert!(check_managed_config(b"[1]").is_err());
        assert!(check_managed_config(b"{").is_err());
        assert!(check_managed_config(&[0xff]).is_err());
        assert!(check_managed_config(b"null").is_err());
        // Exactly 64 KiB: a valid object padded with spaces.
        let mut full = br#"{"a":1}"#.to_vec();
        full.resize(MAX_MANAGED_CONFIG_BYTES, b' ');
        assert!(check_managed_config(&full).is_ok());
        full.push(b' ');
        let why = check_managed_config(&full).unwrap_err();
        assert!(why.contains("64 KiB"), "{why}");
    }

    #[test]
    fn inject_source_rules() {
        assert_eq!(check_inject_source(b"console.log(1);\n"), Ok(()));
        assert_eq!(check_inject_source(&vec![b' '; MAX_INJECT_BYTES]), Ok(()));
        assert!(check_inject_source(&vec![b' '; MAX_INJECT_BYTES + 1]).is_err());
        assert!(check_inject_source(b"\xff\xfe").is_err());
        assert!(check_inject_source(b"a\0b").is_err());
    }
}
