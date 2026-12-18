//! The ticket sender against a fake platform: the support host queues the ticket (as on a machine), one drain
//! pass sends it (protocol §4.7).

use std::io::Read;
use std::sync::{Arc, Mutex};

use chrono::TimeDelta;
use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use super::*;
use crate::backoff::Jitter;
use crate::client::SupportClient;
use crate::client::{Client, DeviceCred};
use crate::runner::FakeRunner;
use crate::support::host::Host;
use crate::support::identity::{Account, Peer, Who};
use crate::support::store::ItemState;
use crate::system::SysPaths;
use crate::upload::drain::{drain_once, Pass};
use crate::upload::queue::{support_name, Queue, MAX_QUEUE_BYTES};

const T0: &str = "2026-11-05T08:00:00Z";
const ME: u32 = 1000;
const SSO: u32 = 10_042;
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n-not-really-an-image";

fn t(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().to_utc()
}

fn at(min: i64) -> DateTime<Utc> {
    t(T0) + TimeDelta::minutes(min)
}

struct Everyone;

impl Who for Everyone {
    fn account(&self, uid: u32) -> Option<Account> {
        Some(Account {
            name: format!("user{uid}"),
            authd: uid >= SSO,
        })
    }
    fn is_greeter(&self, _: &Peer) -> bool {
        false
    }
    fn kiosk_uid(&self, _: &str) -> Option<u32> {
        None
    }
}

/// A machine: `root/` is the system root the collector reads, the agent's state directory
/// is inside it (so the screenshot is read through the root, as in production).
struct Machine {
    tmp: tempfile::TempDir,
    queue: Queue,
}

impl Machine {
    fn new() -> Machine {
        let tmp = tempfile::tempdir().unwrap();
        let m = Machine {
            queue: Queue::new(&tmp.path().join("root/var/lib/arbella-os")),
            tmp,
        };
        std::fs::create_dir_all(m.paths().state_dir).unwrap();
        m
    }

    fn paths(&self) -> SysPaths {
        let root = self.tmp.path().join("root");
        SysPaths {
            state_dir: root.join("var/lib/arbella-os"),
            public_dir: root.join("var/lib/os-public"),
            var_dir: root.join("var/lib/os-system"),
            root,
        }
    }

    fn store(&self) -> Store {
        store(&self.paths())
    }

    fn host(&self) -> Host {
        let p = self.paths();
        Host {
            store: self.store(),
            upload: Queue::new(&p.state_dir),
            root: p.root.clone(),
            os_release: p.root.join("os-release"),
            who: Box::new(Everyone),
            runner: Arc::new(FakeRunner::new()),
        }
    }

    fn ask(&self, req: Value, uid: u32, now: DateTime<Utc>) -> Value {
        let line = format!("{req}\n");
        let peer = Peer {
            uid,
            pid: Some(4242),
        };
        serde_json::to_value(self.host().handle(line.as_bytes(), peer, now)).unwrap()
    }

    /// A student presses Send; the client id.
    fn submit(&self, uid: u32, screenshot: bool, now: DateTime<Utc>) -> String {
        let mut req = json!({"op": "submit", "text": "no internet", "session": "desktop"});
        if screenshot {
            req["screenshot_png_b64"] = json!(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                PNG
            ));
        }
        let r = self.ask(req, uid, now);
        assert_eq!(r["ok"], json!(true), "{r}");
        r["client_id"].as_str().unwrap().to_string()
    }

    fn status(&self, id: &str, uid: u32) -> Value {
        self.ask(json!({"op": "status", "client_id": id}), uid, t(T0))
    }

    fn item(&self, id: &str) -> super::super::store::Item {
        self.store().get(id).unwrap().expect("in the store")
    }

    fn has_screenshot(&self, id: &str) -> bool {
        self.store().dir().join(format!("{id}.png")).exists()
    }
}

struct Seq<T> {
    answers: Mutex<Vec<T>>,
}

impl<T: Clone> Seq<T> {
    fn new(a: Vec<T>) -> Arc<Seq<T>> {
        Arc::new(Seq {
            answers: Mutex::new(a),
        })
    }
    /// The next answer; the last one repeats.
    fn next(&self) -> T {
        let mut a = self.answers.lock().unwrap();
        if a.len() > 1 {
            a.remove(0)
        } else {
            a[0].clone()
        }
    }
}

#[derive(Clone)]
struct Posted {
    headers: bool,
    /// The credential's device id, when it came with one.
    device: Option<String>,
    body: Value,
}

/// What the platform answers a ticket.
#[derive(Clone)]
enum Answer {
    /// This response as it is.
    Raw(ResponseTemplate),
    /// A ticket with an upload URL on the same server, `Content-Length` of the announced logs.
    Upload,
}

struct PostRec {
    seen: Arc<Mutex<Vec<Posted>>>,
    answers: Arc<Seq<Answer>>,
    base: String,
}

impl Respond for PostRec {
    fn respond(&self, r: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        self.seen.lock().unwrap().push(Posted {
            headers: r.headers.contains_key("x-arbella-device"),
            device: r
                .headers
                .get("x-arbella-device")
                .map(|v| v.to_str().unwrap().to_string()),
            body,
        });
        match self.answers.next() {
            Answer::Raw(r) => r,
            Answer::Upload => {
                let bytes = self.seen.lock().unwrap().last().unwrap().body["logs"]["bytes"]
                    .as_u64()
                    .unwrap();
                answer(&self.base, "T-1042", 900, bytes)
            }
        }
    }
}

struct PutRec {
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    codes: Arc<Seq<u16>>,
}

impl Respond for PutRec {
    fn respond(&self, r: &Request) -> ResponseTemplate {
        self.seen.lock().unwrap().push(r.body.clone());
        ResponseTemplate::new(self.codes.next())
    }
}

struct Platform {
    srv: MockServer,
    posts: Arc<Mutex<Vec<Posted>>>,
    puts: Arc<Mutex<Vec<Vec<u8>>>>,
}

/// An answer with a ticket and an upload URL on the same server.
fn answer(srv_uri: &str, ticket: &str, expires_in: u64, bytes: u64) -> ResponseTemplate {
    ResponseTemplate::new(201).set_body_json(json!({
        "ticket": ticket,
        "upload": {
            "method": "PUT",
            "url": format!("{srv_uri}/s3/obj?X-Amz-Signature=sig"),
            "headers": {"Content-Length": bytes.to_string()},
            "expires_at": "2026-11-05T08:15:00Z",
            "expires_in": expires_in,
        }
    }))
}

fn held(ticket: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({"ticket": ticket, "upload": null}))
}

fn error(status: u16, code: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"error": {"code": code, "message": "no"}}))
}

/// The platform: `POST support` answers `posts` in turn (the last repeats; `Fresh` entries get the server's URL), the
/// `PUT` answers `puts` in turn.
async fn platform(posts: Vec<Option<ResponseTemplate>>, puts: Vec<u16>) -> Platform {
    let srv = MockServer::start().await;
    let uri = srv.uri();
    let answers = Seq::new(
        posts
            .into_iter()
            .map(|a| a.map_or(Answer::Upload, Answer::Raw))
            .collect(),
    );
    let p = Platform {
        posts: Arc::default(),
        puts: Arc::default(),
        srv,
    };
    Mock::given(method("POST"))
        .and(path("/api/device/v2/support"))
        .respond_with(PostRec {
            seen: p.posts.clone(),
            answers,
            base: uri,
        })
        .mount(&p.srv)
        .await;
    Mock::given(method("PUT"))
        .and(path("/s3/obj"))
        .respond_with(PutRec {
            seen: p.puts.clone(),
            codes: Seq::new(puts),
        })
        .mount(&p.srv)
        .await;
    p
}

/// One drain pass (a fresh process each time) of a computer that may be joined: as `agent upload drain` does, the
/// selected school's pass with its credential, or a free computer's without one.
async fn pass(m: &Machine, c: &Platform, now: DateTime<Utc>) -> Pass {
    let schools = crate::school::load(&m.paths().state_dir).unwrap();
    pass_as(
        m,
        c,
        now,
        schools.selected().map(|s| (s.credential.clone(), true)),
    )
    .await
}

/// One pass of the school whose credential is `cred` (and whether it is the selected one); `None`: a free computer.
async fn pass_as(
    m: &Machine,
    c: &Platform,
    now: DateTime<Utc>,
    cred: Option<(DeviceCred, bool)>,
) -> Pass {
    let state = m.paths().state_dir;
    let queue = match &cred {
        Some((d, selected)) => Queue::for_device(&state, &d.device_id, *selected),
        None => Queue::new(&state),
    };
    let client = cred.map(|(d, _)| Client::new(&c.srv.uri(), d));
    let support = SupportClient::new(&c.srv.uri());
    let clock = move || now;
    let cx = DrainCtx {
        queue: &queue,
        client: client.as_ref(),
        support: &support,
        runner: Arc::new(FakeRunner::new()),
        paths: m.paths(),
        clock: &clock,
        jitter: Jitter::fixed(0.5),
        max_queue_bytes: MAX_QUEUE_BYTES,
    };
    drain_once(&cx).await
}

const SCHOOL_A: &str = "00000000-0000-4000-8000-00000000000a";
const SCHOOL_B: &str = "00000000-0000-4000-8000-00000000000b";

/// The computer joins `school` at a sign-in of `login` (it becomes the selected school); its credential.
fn join_as(m: &Machine, school: &str, login: &str) -> DeviceCred {
    let p = m.paths();
    crate::school::test_join(&p.state_dir, &p.root, school, login).credential
}

/// The computer joins a school: its record and credential are on disk (what a join leaves).
fn join(m: &Machine) -> DeviceCred {
    join_as(m, SCHOOL_A, "alice@a.example")
}

fn count<T>(b: &Mutex<Vec<T>>) -> usize {
    b.lock().unwrap().len()
}

fn job(m: &Machine, id: &str) -> Option<QueueItem> {
    m.queue
        .list()
        .unwrap()
        .into_iter()
        .find(|i| i.name() == support_name(id))
}

/// The files in the logs archive the platform received.
fn archive_names(tar_zst: &[u8]) -> Vec<String> {
    let mut tar = vec![];
    zstd::Decoder::new(tar_zst)
        .unwrap()
        .read_to_end(&mut tar)
        .unwrap();
    let mut a = tar::Archive::new(&tar[..]);
    a.entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect()
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// A free computer (no school, no credential): the ticket goes without credential headers, and the logs the ticket
/// announces (size, SHA-256) are the ones that are put, screenshot included.
#[tokio::test]
async fn a_free_computer_sends_the_ticket_and_its_logs() {
    let m = Machine::new();
    let id = m.submit(ME, true, t(T0));
    assert!(job(&m, &id).is_some(), "the host queued it for the sender");
    let c = platform(vec![None], vec![200]).await;
    let p = pass(&m, &c, at(1)).await;
    assert_eq!(p, Pass::default(), "nothing left");

    let posts = c.posts.lock().unwrap().clone();
    assert_eq!(posts.len(), 1);
    assert!(!posts[0].headers, "no credential on a free computer");
    assert_eq!(posts[0].body["client_id"], json!(id));
    assert_eq!(posts[0].body["place"], json!("desktop"));
    let puts = c.puts.lock().unwrap().clone();
    assert_eq!(puts.len(), 1);
    assert_eq!(
        posts[0].body["logs"]["bytes"].as_u64().unwrap(),
        puts[0].len() as u64
    );
    assert_eq!(posts[0].body["logs"]["sha256"], json!(sha256_hex(&puts[0])));
    let names = archive_names(&puts[0]);
    assert!(names.contains(&"screenshot.png".to_string()), "{names:?}");
    assert!(
        names.contains(&"journal/recent.txt".to_string()),
        "{names:?}"
    );

    let item = m.item(&id);
    assert_eq!(item.state, ItemState::Sent);
    assert_eq!(item.number.as_deref(), Some("T-1042"));
    assert!(item.logs_done);
    assert!(!m.has_screenshot(&id), "space freed once the logs are in");
    assert!(!m.store().archive_path(&id).unwrap().exists());
    assert!(m.queue.list().unwrap().is_empty());
    assert_eq!(
        m.status(&id, ME),
        json!({"ok": true, "state": "sent", "ticket": "T-1042"})
    );
}

/// A joined computer sends the credential (§4.7 rule 1); the credential choice is `ticket_credential`'s.
#[tokio::test]
async fn a_joined_computer_sends_its_credential() {
    let m = Machine::new();
    join(&m);
    m.submit(ME, false, t(T0));
    let c = platform(vec![Some(held("T-7"))], vec![200]).await;
    pass(&m, &c, at(1)).await;
    let posts = c.posts.lock().unwrap().clone();
    assert_eq!(posts.len(), 1);
    assert!(posts[0].headers);
    assert_eq!(count(&c.puts), 0, "the platform holds the logs already");
    assert!(m.queue.list().unwrap().is_empty());
}

/// Interface item 4 (plan Task 10): a ticket from a session of school A's person carries A's credential while B is
/// selected; a ticket from the sign-in screen (no person) carries B's.
#[tokio::test]
async fn a_ticket_carries_the_credential_of_its_persons_school() {
    let m = Machine::new();
    let a = join_as(&m, SCHOOL_A, &format!("user{SSO}"));
    let b = join_as(&m, SCHOOL_B, "bob@b.example");
    assert_eq!(
        crate::school::load(&m.paths().state_dir)
            .unwrap()
            .selected()
            .unwrap()
            .school_id,
        SCHOOL_B
    );
    let from_a = m.submit(SSO, false, t(T0));
    let from_screen = m.submit(ME, false, t(T0));
    let c = platform(vec![Some(held("T-7")), Some(held("T-8"))], vec![200]).await;
    pass_as(&m, &c, at(1), Some((b.clone(), true))).await;
    pass_as(&m, &c, at(1), Some((a.clone(), false))).await;
    let posts = c.posts.lock().unwrap().clone();
    let device_of = |id: &str| {
        posts
            .iter()
            .find(|p| p.body["client_id"] == json!(id))
            .and_then(|p| p.device.clone())
    };
    assert_eq!(device_of(&from_a), Some(a.device_id));
    assert_eq!(device_of(&from_screen), Some(b.device_id));
    assert!(m.queue.list().unwrap().is_empty());
}

/// `401` (§4.7 rule 1): the same ticket again without credential headers, and every later send of it too.
#[tokio::test]
async fn a_refused_credential_sends_the_ticket_again_without_one() {
    let m = Machine::new();
    join(&m);
    let id = m.submit(SSO, false, t(T0));
    let c = platform(vec![Some(error(401, "unauthorized")), None], vec![500, 200]).await;
    pass(&m, &c, at(1)).await;
    let posts = c.posts.lock().unwrap().clone();
    assert_eq!(posts.len(), 2);
    assert!(posts[0].headers);
    assert_eq!(posts[0].body["login_name"], json!("user10042"));
    assert!(!posts[1].headers);
    assert_eq!(posts[1].body["client_id"], json!(id));
    assert!(posts[1].body["login_name"].is_null());
    assert!(m.item(&id).anonymous);
    // The PUT failed; the next pass does not try the credential again.
    for k in 1..6 {
        pass(&m, &c, at(k * 60 * 24)).await;
    }
    let posts = c.posts.lock().unwrap().clone();
    assert!(posts.len() >= 3);
    assert!(posts.iter().skip(1).all(|p| !p.headers));
    assert!(m.item(&id).logs_done);
}

/// `403` on the PUT: the URL expired or was refused; the ticket is sent again for a fresh URL (same client id).
#[tokio::test]
async fn a_refused_upload_url_is_asked_for_again() {
    let m = Machine::new();
    let id = m.submit(ME, false, t(T0));
    let c = platform(vec![None], vec![403, 200]).await;
    pass(&m, &c, at(1)).await;
    let posts = c.posts.lock().unwrap().clone();
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[0].body["client_id"], posts[1].body["client_id"]);
    assert_eq!(count(&c.puts), 2);
    assert!(m.item(&id).logs_done);
    assert!(m.queue.list().unwrap().is_empty());
}

/// `400` on the PUT (the bytes differ from what the ticket announced): the ticket is made again under a new
/// `client_id`, with its logs collected again; nothing of the old one stays.
#[tokio::test]
async fn logs_the_platform_refuses_make_a_new_ticket() {
    let m = Machine::new();
    let old = m.submit(ME, true, t(T0));
    let c = platform(vec![None], vec![400, 200]).await;
    pass(&m, &c, at(1)).await;
    // The first pass ends with the rebuilt ticket queued; the next one sends it.
    let ids: Vec<String> = m
        .store()
        .list()
        .unwrap()
        .iter()
        .map(|i| i.client_id().to_string())
        .collect();
    assert_eq!(ids.len(), 1, "{ids:?}");
    assert_ne!(ids[0], old);
    assert!(job(&m, &old).is_none());
    assert!(!m.has_screenshot(&old));
    assert!(!m.store().archive_path(&old).unwrap().exists());
    assert!(job(&m, &ids[0]).is_some());
    pass(&m, &c, at(10)).await;
    let posts = c.posts.lock().unwrap().clone();
    assert_eq!(posts.last().unwrap().body["client_id"], json!(ids[0]));
    assert!(m.item(&ids[0]).logs_done);
    assert!(names_with_screenshot(&c));
}

fn names_with_screenshot(c: &Platform) -> bool {
    let puts = c.puts.lock().unwrap().clone();
    archive_names(puts.last().unwrap()).contains(&"screenshot.png".to_string())
}

/// `400` on the ticket: it will never be accepted; the person is told (`failed`), the logs go.
#[tokio::test]
async fn a_refused_ticket_fails() {
    let m = Machine::new();
    let id = m.submit(ME, true, t(T0));
    let c = platform(vec![Some(error(400, "invalid"))], vec![200]).await;
    pass(&m, &c, at(1)).await;
    assert_eq!(m.item(&id).state, ItemState::Failed);
    assert_eq!(m.status(&id, ME), json!({"ok": true, "state": "failed"}));
    assert!(m.queue.list().unwrap().is_empty());
    assert!(!m.has_screenshot(&id));
    assert!(!m.store().archive_path(&id).unwrap().exists());
    assert_eq!(count(&c.puts), 0);
}

/// `429` and `5xx`: the item stays, with the queue's backoff; the logs collected once are kept and put later, and
/// the next pass does not collect them again.
#[tokio::test]
async fn a_busy_platform_is_tried_again_with_the_same_logs() {
    let m = Machine::new();
    let id = m.submit(ME, false, t(T0));
    let c = platform(
        vec![
            Some(error(503, "unavailable")),
            Some(error(429, "too_many")),
            None,
        ],
        vec![200],
    )
    .await;
    pass(&m, &c, at(1)).await;
    let kept = m.item(&id).logs.clone().expect("collected before the POST");
    assert!(m.store().archive_path(&id).unwrap().is_file());
    assert!(job(&m, &id).is_some());
    for k in 1..6 {
        pass(&m, &c, at(k * 60 * 24)).await;
        if m.item(&id).logs_done {
            break;
        }
    }
    let item = m.item(&id);
    assert!(item.logs_done);
    assert_eq!(item.logs, Some(kept));
    let posts = c.posts.lock().unwrap().clone();
    assert!(posts
        .iter()
        .all(|p| p.body["logs"] == posts[0].body["logs"]));
}

/// The logs' journal is the window around the ticket's creation, however late it is sent.
#[tokio::test]
async fn the_journal_window_is_around_the_ticket() {
    let m = Machine::new();
    m.submit(ME, false, t(T0));
    let c = platform(vec![None], vec![200]).await;
    let r = Arc::new(FakeRunner::new());
    let client = SupportClient::new(&c.srv.uri());
    let clock = || at(600);
    let cx = DrainCtx {
        queue: &m.queue,
        client: None,
        support: &client,
        runner: r.clone(),
        paths: m.paths(),
        clock: &clock,
        jitter: Jitter::fixed(0.5),
        max_queue_bytes: MAX_QUEUE_BYTES,
    };
    drain_once(&cx).await;
    let window = r.calls().iter().find_map(|l| {
        let rest = l.strip_prefix("journalctl --since ")?;
        Some(rest[..rest.find(" -o ")?].to_string())
    });
    assert_eq!(
        window.as_deref(),
        Some("2026-11-05 07:30:00 UTC --until 2026-11-05 08:02:00 UTC")
    );
}

/// A ticket whose sender item was lost is queued again; a ticket nobody names is not sent twice.
#[tokio::test]
async fn a_lost_sender_item_is_queued_again() {
    let m = Machine::new();
    let id = m.submit(ME, false, t(T0));
    m.queue.remove(&job(&m, &id).unwrap()).unwrap();
    let c = platform(vec![None], vec![200]).await;
    pass(&m, &c, at(1)).await;
    assert!(m.item(&id).logs_done);
}

/// Finished tickets go after a week; a screenshot without a ticket goes after ten minutes.
#[tokio::test]
async fn finished_tickets_and_orphan_screenshots_are_swept() {
    let m = Machine::new();
    let id = m.submit(ME, false, t(T0));
    let c = platform(vec![None], vec![200]).await;
    pass(&m, &c, at(1)).await;
    pass(&m, &c, at(60 * 24 * 3)).await;
    assert!(m.store().get(&id).unwrap().is_some());
    pass(&m, &c, at(60 * 24 * 8)).await;
    assert!(m.store().get(&id).unwrap().is_none());

    let orphan = m
        .store()
        .dir()
        .join("0192f3a4-5b6c-7d8e-9f00-112233445566.png");
    std::fs::write(&orphan, PNG).unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    std::fs::File::options()
        .write(true)
        .open(&orphan)
        .unwrap()
        .set_modified(old)
        .unwrap();
    pass(&m, &c, at(60 * 24 * 9)).await;
    assert!(!orphan.exists());
}
