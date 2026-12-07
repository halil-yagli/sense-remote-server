//! Sense Remote: end-to-end check of the allowlist gate (Sürüm 14, K5 / K6 / SR-3).
//!
//! Each test starts a real hbbs + hbbr pair (the binaries of this package) in its own temporary
//! directory, next to a fake panel that serves a list signed with a throwaway test key. Clients
//! talk the RustDesk rendezvous protocol from the machine's LAN address (loopback is hbbs/hbbr's
//! admin console, so it cannot be used for clients).
//!
//! What is shown:
//! - `uygula`: no punch hole, no relay request, no online state for an unlisted id; a listed id
//!   works end to end through hbbr; hbbr pairs no uuid hbbs did not report; `OnlineRequest` is
//!   rate limited per IP.
//! - `yalniz-uyar`: nothing is refused.
//! - a list with a bad signature, or an older `seq`, is refused and the last valid list stays;
//! - with the panel down, the last valid list on disk is used even when it is days old; with no
//!   list at all, `uygula` refuses (fail closed).

use hbb_common::{
    bytes::Bytes,
    protobuf::Message as _,
    rendezvous_proto::*,
    tcp::FramedStream,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    },
    udp::FramedSocket,
};
use sodiumoxide::crypto::{hash::sha256, sign};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const ISS: &str = "panel.test";
const TOKEN: &str = "test-belirteci-yalniz-testte";
const LISTED: &str = "111111111";
const UNLISTED: &str = "222222222";
const PREFIX: &[u8] = b"sense-remote/relay-allowlist/v1\n";

fn now_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn b64(b: &[u8]) -> String {
    base64::encode_config(b, base64::URL_SAFE_NO_PAD)
}

// ----- signing (test key only, generated per run) --------------------------------------------

struct Signer {
    pk: sign::PublicKey,
    sk: sign::SecretKey,
}

impl Signer {
    fn new() -> Self {
        let (pk, sk) = sign::gen_keypair();
        Self { pk, sk }
    }

    fn k(&self) -> String {
        sha256::hash(&self.pk.0).0[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn keys_env(&self) -> String {
        format!("{}={}", self.k(), b64(&self.pk.0))
    }

    fn envelope(&self, seq: u64, iat: i64, exp: i64, ids: &[&str]) -> Vec<u8> {
        let payload = serde_json::json!({
            "exp": exp, "iat": iat, "ids": ids, "iss": ISS, "seq": seq,
            "typ": "relay-allowlist", "v": 1,
        })
        .to_string();
        let mut data = PREFIX.to_vec();
        data.extend_from_slice(payload.as_bytes());
        let signed = sign::sign(&data, &self.sk);
        serde_json::json!({
            "k": self.k(),
            "p": b64(payload.as_bytes()),
            "s": b64(&signed[..64]),
        })
        .to_string()
        .into_bytes()
    }

    fn fresh(&self, seq: u64, ids: &[&str]) -> Vec<u8> {
        let now = now_s();
        self.envelope(seq, now, now + 24 * 3600, ids)
    }
}

/// Same list, other payload: the signature no longer matches.
fn tampered(body: &[u8], ids: &[&str]) -> Vec<u8> {
    let mut env: serde_json::Value = serde_json::from_slice(body).unwrap();
    let now = now_s();
    let payload = serde_json::json!({
        "exp": now + 3600, "iat": now, "ids": ids, "iss": ISS, "seq": 99,
        "typ": "relay-allowlist", "v": 1,
    })
    .to_string();
    env["p"] = b64(payload.as_bytes()).into();
    env.to_string().into_bytes()
}

// ----- fake panel ------------------------------------------------------------------------------

struct Panel {
    port: u16,
    body: Arc<Mutex<Vec<u8>>>,
    status: Arc<AtomicU16>,
}

impl Panel {
    async fn start(body: Vec<u8>, status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = Arc::new(Mutex::new(body));
        let status = Arc::new(AtomicU16::new(status));
        let (b, s) = (body.clone(), status.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else { return };
                let (b, s) = (b.clone(), s.clone());
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let req = String::from_utf8_lossy(&req).to_lowercase();
                    let auth_ok = req.contains(&format!("authorization: bearer {}", TOKEN));
                    let (code, body) = if !auth_ok {
                        (401, br#"{"error":"unauthorized"}"#.to_vec())
                    } else {
                        let code = s.load(Ordering::SeqCst);
                        (code, b.lock().unwrap().clone())
                    };
                    let head = format!(
                        "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = conn.write_all(head.as_bytes()).await;
                    let _ = conn.write_all(&body).await;
                    let _ = conn.shutdown().await;
                });
            }
        });
        Self { port, body, status }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/api/relay/allowlist", self.port)
    }

    fn serve(&self, body: Vec<u8>, status: u16) {
        *self.body.lock().unwrap() = body;
        self.status.store(status, Ordering::SeqCst);
    }
}

// ----- hbbs + hbbr -----------------------------------------------------------------------------

struct Server {
    dir: PathBuf,
    hbbs: Child,
    hbbr: Child,
    port: u16,
    key: String,
    ip: IpAddr,
}

fn lan_ip() -> IpAddr {
    let ip = local_ip_address::local_ip().expect("no LAN address");
    assert!(!ip.is_loopback(), "clients need a non-loopback address");
    ip
}

fn base_port(slot: u16) -> u16 {
    21000 + (std::process::id() % 150) as u16 * 50 + slot * 10
}

fn wait_until(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < timeout, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl Server {
    fn start(
        name: &str,
        slot: u16,
        mode: &str,
        panel_url: &str,
        keys: &str,
        extra: &[(&str, &str)],
        stored: Option<Vec<u8>>,
    ) -> Self {
        let dir = std::env::temp_dir().join(format!("sense-it-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(body) = stored {
            std::fs::write(dir.join("sense-allowlist.json"), body).unwrap();
        }
        let port = base_port(slot);
        let ip = lan_ip();
        let envs: Vec<(String, String)> = [
            ("SENSE_ALLOWLIST_MODE", mode.to_owned()),
            ("SENSE_ALLOWLIST_URL", panel_url.to_owned()),
            ("RELAY_ALLOWLIST_TOKEN", TOKEN.to_owned()),
            ("SENSE_PANEL_KEYS", keys.to_owned()),
            ("SENSE_ALLOWLIST_ISS", ISS.to_owned()),
            ("SENSE_ALLOWLIST_INTERVAL_S", "1".to_owned()),
            ("SENSE_UUID_SOCKET", dir.join("u.sock").display().to_string()),
            ("TEST_HBBS", "no".to_owned()),
            ("RUST_LOG", "info".to_owned()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .chain(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())))
        .collect();
        let spawn = |bin: &str, args: &[String], log: &str| {
            let out = std::fs::File::create(dir.join(log)).unwrap();
            Command::new(bin)
                .args(args)
                .envs(envs.clone())
                .current_dir(&dir)
                .stdout(Stdio::from(out.try_clone().unwrap()))
                .stderr(Stdio::from(out))
                .spawn()
                .unwrap()
        };
        let hbbs = spawn(
            env!("CARGO_BIN_EXE_hbbs"),
            &[
                "-p".into(),
                port.to_string(),
                "-k".into(),
                "_".into(),
                "-r".into(),
                format!("{}:{}", ip, port + 1),
            ],
            "hbbs.log",
        );
        let pub_file = dir.join("id_ed25519.pub");
        wait_until("hbbs key", Duration::from_secs(20), || {
            std::fs::read_to_string(&pub_file)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
        });
        let key = std::fs::read_to_string(&pub_file).unwrap().trim().to_owned();
        let hbbr = spawn(
            env!("CARGO_BIN_EXE_hbbr"),
            &["-p".into(), (port + 1).to_string(), "-k".into(), "_".into()],
            "hbbr.log",
        );
        let s = Self {
            dir,
            hbbs,
            hbbr,
            port,
            key,
            ip,
        };
        let (a, b) = (s.hbbs_addr(), s.hbbr_addr());
        wait_until("listeners", Duration::from_secs(20), || {
            std::net::TcpStream::connect(a).is_ok() && std::net::TcpStream::connect(b).is_ok()
        });
        s
    }

    fn hbbs_addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }

    fn nat_addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port - 1)
    }

    fn hbbr_addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port + 1)
    }

    fn wait_for_list(&self) {
        let f = self.dir.join("sense-allowlist.json");
        wait_until("allowlist fetched", Duration::from_secs(20), || f.exists());
    }

    fn log(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }

    /// The services log asynchronously: wait up to 10 s for a line.
    async fn log_has(&self, name: &str, needle: &str) -> bool {
        for _ in 0..100 {
            if self.log(name).contains(needle) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.hbbs.kill();
        let _ = self.hbbr.kill();
        let _ = self.hbbs.wait();
        let _ = self.hbbr.wait();
        if std::thread::panicking() {
            eprintln!("----- hbbs.log -----\n{}", self.log("hbbs.log"));
            eprintln!("----- hbbr.log -----\n{}", self.log("hbbr.log"));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ----- protocol helpers ------------------------------------------------------------------------

fn msg(f: impl FnOnce(&mut RendezvousMessage)) -> RendezvousMessage {
    let mut m = RendezvousMessage::new();
    f(&mut m);
    m
}

fn parse(bytes: &[u8]) -> Option<rendezvous_message::Union> {
    RendezvousMessage::parse_from_bytes(bytes).ok()?.union
}

/// A registered peer (a Host): its UDP socket receives what hbbs forwards to it.
struct Peer {
    id: String,
    socket: FramedSocket,
    hbbs: SocketAddr,
}

impl Peer {
    async fn register(s: &Server, id: &str) -> Self {
        let mut socket = FramedSocket::new(SocketAddr::new(s.ip, 0)).await.unwrap();
        let hbbs = s.hbbs_addr();
        socket
            .send(
                &msg(|m| {
                    m.set_register_pk(RegisterPk {
                        id: id.to_owned(),
                        uuid: Bytes::from(format!("uuid-{id}")),
                        pk: Bytes::from(vec![7u8; 32]),
                        ..Default::default()
                    })
                }),
                hbbs,
            )
            .await
            .unwrap();
        let mut p = Self {
            id: id.to_owned(),
            socket,
            hbbs,
        };
        let ok = p
            .expect(2000, |u| {
                matches!(u, rendezvous_message::Union::RegisterPkResponse(r)
                    if r.result.enum_value() == Ok(register_pk_response::Result::OK))
            })
            .await;
        assert!(ok.is_some(), "{id} did not register");
        p
    }

    /// Keeps the peer online (hbbs drops it after 30 s without a registration).
    async fn refresh(&mut self) {
        let m = msg(|m| {
            m.set_register_peer(RegisterPeer {
                id: self.id.clone(),
                ..Default::default()
            })
        });
        self.socket.send(&m, self.hbbs).await.unwrap();
        let _ = self
            .expect(1000, |u| {
                matches!(u, rendezvous_message::Union::RegisterPeerResponse(_))
            })
            .await;
    }

    /// The first forwarded message that matches, within `ms`.
    async fn expect(
        &mut self,
        ms: u64,
        want: impl Fn(&rendezvous_message::Union) -> bool,
    ) -> Option<rendezvous_message::Union> {
        let deadline = Instant::now() + Duration::from_millis(ms);
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.socket.next_timeout(left.as_millis() as u64 + 1).await {
                Some(Ok((bytes, _))) => {
                    if let Some(u) = parse(&bytes) {
                        if want(&u) {
                            return Some(u);
                        }
                    }
                }
                _ => return None,
            }
        }
        None
    }
}

fn is_punch(u: &rendezvous_message::Union) -> bool {
    matches!(
        u,
        rendezvous_message::Union::PunchHole(_) | rendezvous_message::Union::FetchLocalAddr(_)
    )
}

fn is_relay_request(u: &rendezvous_message::Union) -> bool {
    matches!(u, rendezvous_message::Union::RequestRelay(_))
}

async fn tcp(s: &Server, to: SocketAddr) -> FramedStream {
    FramedStream::new(to, Some(SocketAddr::new(s.ip, 0)), 3000)
        .await
        .unwrap()
}

/// Controller → hbbs: punch hole to `id`. Returns hbbs's direct answer on TCP, if any.
async fn punch(s: &Server, id: &str) -> Option<rendezvous_message::Union> {
    let mut c = tcp(s, s.hbbs_addr()).await;
    c.send(&msg(|m| {
        m.set_punch_hole_request(PunchHoleRequest {
            id: id.to_owned(),
            licence_key: s.key.clone(),
            ..Default::default()
        })
    }))
    .await
    .unwrap();
    match c.next_timeout(1500).await {
        Some(Ok(b)) => parse(&b),
        _ => None,
    }
}

fn not_exist(u: &Option<rendezvous_message::Union>) -> bool {
    matches!(u, Some(rendezvous_message::Union::PunchHoleResponse(r))
        if r.failure.enum_value() == Ok(punch_hole_response::Failure::ID_NOT_EXIST))
}

/// Controller → hbbs: relay request to `id` with `uuid`; keeps the TCP stream for the answer.
async fn request_relay(s: &Server, id: &str, uuid: &str) -> FramedStream {
    let mut c = tcp(s, s.hbbs_addr()).await;
    c.send(&msg(|m| {
        m.set_request_relay(RequestRelay {
            id: id.to_owned(),
            uuid: uuid.to_owned(),
            relay_server: s.hbbr_addr().to_string(),
            licence_key: s.key.clone(),
            ..Default::default()
        })
    }))
    .await
    .unwrap();
    c
}

/// Host → hbbs: the relay answer (as a RustDesk Host sends it for a `RequestRelay`).
async fn answer_relay(s: &Server, rr: &RequestRelay) {
    let mut c = tcp(s, s.hbbs_addr()).await;
    c.send(&msg(|m| {
        m.set_relay_response(RelayResponse {
            socket_addr: rr.socket_addr.clone(),
            version: "1.4.0".to_owned(),
            ..Default::default()
        })
    }))
    .await
    .unwrap();
    // hbbs reads the message on its own task; keep the socket open a moment.
    tokio::time::sleep(Duration::from_millis(200)).await;
}

/// One end at hbbr.
async fn relay_end(s: &Server, uuid: &str) -> FramedStream {
    let mut c = tcp(s, s.hbbr_addr()).await;
    c.send(&msg(|m| {
        m.set_request_relay(RequestRelay {
            uuid: uuid.to_owned(),
            licence_key: s.key.clone(),
            ..Default::default()
        })
    }))
    .await
    .unwrap();
    c
}

/// Two ends with `uuid` at hbbr: does a message cross?
async fn relay_pairs(s: &Server, uuid: &str) -> bool {
    let (mut a, mut b) = relay_open(s, uuid).await;
    crosses(&mut a, &mut b, 42).await
}

/// Two ends with `uuid` at hbbr (`b` first, as the Host connects first).
async fn relay_open(s: &Server, uuid: &str) -> (FramedStream, FramedStream) {
    let b = relay_end(s, uuid).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let a = relay_end(s, uuid).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    (a, b)
}

/// Does a message sent on `a` arrive on `b`?
async fn crosses(a: &mut FramedStream, b: &mut FramedStream, serial: i32) -> bool {
    let ping = msg(|m| m.set_test_nat_request(TestNatRequest { serial, ..Default::default() }));
    if a.send(&ping).await.is_err() {
        return false;
    }
    match b.next_timeout(5000).await {
        Some(Ok(bytes)) => matches!(parse(&bytes),
            Some(rendezvous_message::Union::TestNatRequest(t)) if t.serial == serial),
        _ => false,
    }
}

/// `OnlineRequest` on the NAT-test port; `None` = no answer.
async fn online(s: &Server, peers: &[&str]) -> Option<Vec<bool>> {
    let mut c = tcp(s, s.nat_addr()).await;
    c.send(&msg(|m| {
        m.set_online_request(OnlineRequest {
            id: "999999999".to_owned(),
            peers: peers.iter().map(|x| x.to_string()).collect(),
            ..Default::default()
        })
    }))
    .await
    .ok()?;
    let bytes = match c.next_timeout(2000).await {
        Some(Ok(b)) => b,
        _ => return None,
    };
    match parse(&bytes) {
        Some(rendezvous_message::Union::OnlineResponse(r)) => Some(
            (0..peers.len())
                .map(|i| r.states[i / 8] & (1 << (7 - i % 8)) != 0)
                .collect(),
        ),
        _ => None,
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().unwrap()
}

const UUID_A: &str = "6f1c2b8e-3d4a-4b5c-9e7f-0a1b2c3d4e5f";
const UUID_B: &str = "aa1c2b8e-3d4a-4b5c-9e7f-0a1b2c3d4e5f";
const UUID_C: &str = "bb1c2b8e-3d4a-4b5c-9e7f-0a1b2c3d4e5f";

// ----- tests -----------------------------------------------------------------------------------

#[test]
fn uygula_listede_olmayana_delik_aktarma_cevrimici_yok() {
    rt().block_on(async {
        let signer = Signer::new();
        let panel = Panel::start(signer.fresh(1, &[LISTED]), 200).await;
        let s = Server::start(
            "uygula",
            0,
            "uygula",
            &panel.url(),
            &signer.keys_env(),
            &[("SENSE_ONLINE_LIMIT_PER_MIN", "5")],
            None,
        );
        s.wait_for_list();
        let mut host = Peer::register(&s, LISTED).await;
        let mut stranger = Peer::register(&s, UNLISTED).await;

        // Punch hole: listed target is reached, unlisted target "does not exist".
        assert!(punch(&s, LISTED).await.is_none());
        assert!(host.expect(2000, is_punch).await.is_some(), "listed host not reached");
        let r = punch(&s, UNLISTED).await;
        assert!(not_exist(&r), "unlisted punch answered {r:?}");
        assert!(stranger.expect(1500, is_punch).await.is_none(), "unlisted host reached");

        // Relay request to the unlisted id is not forwarded.
        host.refresh().await;
        stranger.refresh().await;
        let _c = request_relay(&s, UNLISTED, UUID_B).await;
        assert!(stranger.expect(1500, is_relay_request).await.is_none());

        // Full relay to the listed host: request → host answers → both ends pair at hbbr.
        let mut controller = request_relay(&s, LISTED, UUID_A).await;
        let rr = match host.expect(2000, is_relay_request).await {
            Some(rendezvous_message::Union::RequestRelay(rr)) => rr,
            other => panic!("host got no relay request: {other:?}"),
        };
        assert_eq!(rr.uuid, UUID_A);
        answer_relay(&s, &rr).await;
        assert!(
            matches!(controller.next_timeout(2000).await, Some(Ok(b))
                if matches!(parse(&b), Some(rendezvous_message::Union::RelayResponse(_)))),
            "controller got no relay answer"
        );
        assert!(relay_pairs(&s, UUID_A).await, "allowed relay did not pair");

        // hbbr pairs no uuid hbbs did not report (generic tunnel, SR-1 scenario 5).
        assert!(!relay_pairs(&s, UUID_C).await, "unknown uuid paired");

        // Online state: unlisted looks offline.
        host.refresh().await;
        stranger.refresh().await;
        assert_eq!(online(&s, &[LISTED, UNLISTED]).await, Some(vec![true, false]));

        // Rate limit: 5 a minute per IP (one used above).
        for _ in 0..4 {
            assert!(online(&s, &[LISTED]).await.is_some());
        }
        assert!(online(&s, &[LISTED]).await.is_none(), "rate limit not applied");

        let log = s.log("hbbs.log");
        assert!(!log.contains(TOKEN), "token in the log");
    });
}

#[test]
fn yalniz_uyar_hicbir_seyi_engellemez() {
    rt().block_on(async {
        let signer = Signer::new();
        let panel = Panel::start(signer.fresh(1, &[LISTED]), 200).await;
        let s = Server::start(
            "uyar",
            1,
            "yalniz-uyar",
            &panel.url(),
            &signer.keys_env(),
            &[],
            None,
        );
        s.wait_for_list();
        let mut stranger = Peer::register(&s, UNLISTED).await;
        assert!(punch(&s, UNLISTED).await.is_none());
        assert!(stranger.expect(2000, is_punch).await.is_some());
        assert_eq!(online(&s, &[UNLISTED]).await, Some(vec![true]));
        assert!(relay_pairs(&s, UUID_C).await, "warn mode must not refuse");
        // The would-be refusals are logged.
        assert!(s.log_has("hbbs.log", "reddedilirdi").await);
    });
}

#[test]
fn imza_bozuk_ya_da_eski_seq_liste_reddedilir() {
    rt().block_on(async {
        let signer = Signer::new();
        let first = signer.fresh(5, &[LISTED]);
        let panel = Panel::start(first.clone(), 200).await;
        let s = Server::start("imza", 2, "uygula", &panel.url(), &signer.keys_env(), &[], None);
        s.wait_for_list();
        let mut stranger = Peer::register(&s, UNLISTED).await;
        assert!(not_exist(&punch(&s, UNLISTED).await));

        // Bad signature: refused, the last valid list stays.
        panel.serve(tampered(&first, &[LISTED, UNLISTED]), 200);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(not_exist(&punch(&s, UNLISTED).await));

        // Another key: refused.
        let evil = Signer::new();
        panel.serve(evil.fresh(6, &[LISTED, UNLISTED]), 200);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(not_exist(&punch(&s, UNLISTED).await));

        // Older seq (replay of an earlier list): refused.
        panel.serve(signer.fresh(4, &[LISTED, UNLISTED]), 200);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(not_exist(&punch(&s, UNLISTED).await));
        assert!(s.log_has("hbbs.log", "bad_signature").await);
        assert!(s.log_has("hbbs.log", "unknown_key").await);
        assert!(s.log_has("hbbs.log", "replayed").await);

        // A newer valid list is taken.
        panel.serve(signer.fresh(6, &[LISTED, UNLISTED]), 200);
        tokio::time::sleep(Duration::from_secs(3)).await;
        stranger.refresh().await;
        assert!(punch(&s, UNLISTED).await.is_none());
        assert!(stranger.expect(2000, is_punch).await.is_some());
    });
}

#[test]
fn panel_yoksa_eski_son_gecerli_liste_kullanilir() {
    rt().block_on(async {
        let signer = Signer::new();
        // Signed three days ago, expired two days ago.
        let now = now_s();
        let stale = signer.envelope(3, now - 3 * 86400, now - 2 * 86400, &[LISTED]);
        let panel = Panel::start(Vec::new(), 503).await;
        let s = Server::start(
            "eski",
            3,
            "uygula",
            &panel.url(),
            &signer.keys_env(),
            &[],
            Some(stale),
        );
        let mut host = Peer::register(&s, LISTED).await;
        let mut stranger = Peer::register(&s, UNLISTED).await;
        assert!(punch(&s, LISTED).await.is_none());
        assert!(host.expect(2000, is_punch).await.is_some(), "stale list not used");
        assert!(not_exist(&punch(&s, UNLISTED).await));
        assert!(stranger.expect(1000, is_punch).await.is_none());
        assert!(s.log_has("hbbs.log", "(ESKI)").await);
    });
}

#[test]
fn liste_hic_yoksa_uygula_reddeder() {
    rt().block_on(async {
        let signer = Signer::new();
        let panel = Panel::start(Vec::new(), 503).await;
        let s = Server::start("yok", 4, "uygula", &panel.url(), &signer.keys_env(), &[], None);
        let mut host = Peer::register(&s, LISTED).await;
        assert!(not_exist(&punch(&s, LISTED).await));
        assert!(host.expect(1000, is_punch).await.is_none());
    });
}

/// D7: a relay already running survives a list change that drops its Host.
#[test]
fn kurulu_aktarma_liste_degisince_surer() {
    rt().block_on(async {
        let signer = Signer::new();
        let panel = Panel::start(signer.fresh(1, &[LISTED, "333333333"]), 200).await;
        let s = Server::start("surer", 5, "uygula", &panel.url(), &signer.keys_env(), &[], None);
        s.wait_for_list();
        let mut host = Peer::register(&s, LISTED).await;
        let mut controller = request_relay(&s, LISTED, UUID_A).await;
        let rr = match host.expect(2000, is_relay_request).await {
            Some(rendezvous_message::Union::RequestRelay(rr)) => rr,
            other => panic!("host got no relay request: {other:?}"),
        };
        answer_relay(&s, &rr).await;
        let _ = controller.next_timeout(2000).await;
        let (mut a, mut b) = relay_open(&s, UUID_A).await;
        assert!(crosses(&mut a, &mut b, 1).await, "relay did not pair");

        // Same size, the Host is gone from the list.
        panel.serve(signer.fresh(2, &["333333333", "444444444"]), 200);
        let t = Instant::now();
        loop {
            host.refresh().await;
            if not_exist(&punch(&s, LISTED).await) {
                break;
            }
            assert!(t.elapsed() < Duration::from_secs(15), "new list not taken");
        }
        assert!(crosses(&mut a, &mut b, 2).await, "running relay was cut");
        assert!(crosses(&mut b, &mut a, 3).await, "running relay was cut (other way)");
    });
}

/// O3 / Y-a: failed punch / relay requests are limited per IP; past the limit the source is
/// penalized for every target. UDP requests trigger nothing. O5: an empty or halved list is not taken.
#[test]
fn istek_siniri_ve_kuculen_liste() {
    rt().block_on(async {
        let signer = Signer::new();
        let ids = [LISTED, "333333333", "444444444"];
        let panel = Panel::start(signer.fresh(1, &ids), 200).await;
        let s = Server::start(
            "sinir",
            6,
            "uygula",
            &panel.url(),
            &signer.keys_env(),
            &[("SENSE_REQUEST_LIMIT_PER_MIN", "3")],
            None,
        );
        s.wait_for_list();
        let mut other = Peer::register(&s, "333333333").await;

        // 3 → 1 ids: more than half gone, not taken; "333333333" stays reachable.
        panel.serve(signer.fresh(2, &[LISTED]), 200);
        assert!(s.log_has("hbbs.log", "Sense izin listesi kurulmadi").await);
        assert!(punch(&s, "333333333").await.is_none());
        assert!(other.expect(2000, is_punch).await.is_some(), "halved list was taken");

        // Empty list: not taken either.
        panel.serve(signer.fresh(3, &[]), 200);
        tokio::time::sleep(Duration::from_secs(3)).await;
        other.refresh().await;
        assert!(punch(&s, "333333333").await.is_none());
        assert!(other.expect(2000, is_punch).await.is_some(), "empty list was taken");

        // Y-a: reachable targets are not counted, only failures (limit 3 a minute).
        for _ in 0..4 {
            other.refresh().await;
            assert!(punch(&s, "333333333").await.is_none());
            assert!(other.expect(2000, is_punch).await.is_some(), "listed target was limited");
        }
        // UDP failures (a UDP source can be forged) never trigger the penalty: hbbs does not take
        // punch requests over UDP at all, so they get no answer and change nothing.
        let mut udp = FramedSocket::new(SocketAddr::new(s.ip, 0)).await.unwrap();
        for _ in 0..6 {
            let m = msg(|m| {
                m.set_punch_hole_request(PunchHoleRequest {
                    id: "999999999".to_owned(),
                    licence_key: s.key.clone(),
                    ..Default::default()
                })
            });
            udp.send(&m, s.hbbs_addr()).await.unwrap();
        }
        assert!(udp.next_timeout(1000).await.is_none(), "UDP punch request was answered");
        other.refresh().await;
        assert!(punch(&s, "333333333").await.is_none());
        assert!(other.expect(2000, is_punch).await.is_some(), "UDP failures penalized the source");
        // TCP: 3 failures pass as "no such id"; the 4th penalizes the source, and for the rest of
        // the window even the listed online target looks unknown and is not reached.
        for _ in 0..4 {
            assert!(not_exist(&punch(&s, "999999999").await));
        }
        other.refresh().await;
        assert!(not_exist(&punch(&s, "333333333").await), "penalty not applied");
        assert!(other.expect(1500, is_punch).await.is_none(), "penalized source reached the target");
    });
}
