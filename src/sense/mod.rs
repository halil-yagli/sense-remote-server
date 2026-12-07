//! Sense Remote: allowlist gate for hbbs / hbbr (Sürüm 14: K5, K6, SR-3).
//!
//! - hbbs fetches the panel's signed list of allowed RustDesk ids every minute, verifies it with
//!   the panel's public key, keeps the last valid list on disk, and answers `PunchHoleRequest`,
//!   `RequestRelay` and `OnlineRequest` only for listed target ids. `OnlineRequest` is rate
//!   limited per source network.
//! - hbbs tells the local hbbr which relay uuids belong to an allowed request (Unix datagram
//!   socket); hbbr pairs only those uuids.
//! - Modes (`SENSE_ALLOWLIST_MODE`): unset / `kapali` = upstream behaviour; `yalniz-uyar` =
//!   everything works, would-be denials are logged and counted; `uygula` = enforced.
//!
//! Nothing here stores or logs the access token. The only identifiers logged are RustDesk ids
//! and source IPs of refused requests, sampled (at most `DETAIL_LOGS_PER_MIN` lines a minute).

#![allow(dead_code)] // hbbs and hbbr each use their half.

pub mod allowlist;
pub mod limits;
mod uuid_channel;

use allowlist::{Allowlist, Expect, TrustedKey};
use hbb_common::{bail, log, tokio, ResultType};
use limits::{FailureGate, PendingRelay, PendingRelays, RateLimiter, UuidRegistry};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const ENV_MODE: &str = "SENSE_ALLOWLIST_MODE";
pub const ENV_URL: &str = "SENSE_ALLOWLIST_URL";
pub const ENV_TOKEN: &str = "RELAY_ALLOWLIST_TOKEN";
pub const ENV_TOKEN_FILE: &str = "RELAY_ALLOWLIST_TOKEN_FILE";
pub const ENV_KEYS: &str = "SENSE_PANEL_KEYS";
pub const ENV_ISS: &str = "SENSE_ALLOWLIST_ISS";
pub const ENV_FILE: &str = "SENSE_ALLOWLIST_FILE";
pub const ENV_INTERVAL: &str = "SENSE_ALLOWLIST_INTERVAL_S";
pub const ENV_ONLINE_LIMIT: &str = "SENSE_ONLINE_LIMIT_PER_MIN";
pub const ENV_REQUEST_LIMIT: &str = "SENSE_REQUEST_LIMIT_PER_MIN";
pub const ENV_UUID_SOCKET: &str = "SENSE_UUID_SOCKET";

const DEFAULT_FILE: &str = "sense-allowlist.json";
const DEFAULT_UUID_SOCKET: &str = "sense-uuid.sock";
const DEFAULT_INTERVAL_S: u64 = 60;
const DEFAULT_ONLINE_LIMIT: u32 = 60;
/// Punch-hole + relay requests per source network a minute (one connection makes 1-4).
const DEFAULT_REQUEST_LIMIT: u32 = 120;
/// Peers looked up per `OnlineRequest`; the rest are reported offline.
pub const MAX_ONLINE_PEERS: usize = 1_000;
const MAX_BODY: usize = 2 * 1024 * 1024;
const PENDING_TTL: Duration = Duration::from_secs(30);
const UUID_TTL: Duration = Duration::from_secs(60);
/// How long hbbr waits for hbbs's word on a uuid (the target sends its answer to hbbs first and
/// connects to hbbr right after, so the word normally arrives first).
const UUID_WAIT: Duration = Duration::from_secs(3);
const SUMMARY_EVERY: Duration = Duration::from_secs(60);
const SAVE_EVERY_S: i64 = 3600;
const DETAIL_LOGS_PER_MIN: u64 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `yalniz-uyar`: log and count, never refuse.
    Warn,
    /// `uygula`: refuse.
    Enforce,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Warn => "yalniz-uyar",
            Mode::Enforce => "uygula",
        }
    }
}

/// `None` = gate off (upstream behaviour). An unknown value is an error: a typo must not turn
/// the gate off silently.
pub fn parse_mode(v: Option<&str>) -> Result<Option<Mode>, String> {
    match v.map(str::trim) {
        None | Some("") | Some("kapali") => Ok(None),
        Some("yalniz-uyar") => Ok(Some(Mode::Warn)),
        Some("uygula") => Ok(Some(Mode::Enforce)),
        Some(other) => Err(format!(
            "{ENV_MODE}={other:?}: expected kapali, yalniz-uyar or uygula"
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Punch,
    Relay,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Punch => "delik",
            Kind::Relay => "aktarma",
        }
    }
}

pub struct HbbsConfig {
    pub mode: Mode,
    pub url: String,
    token: String,
    pub keys: Vec<TrustedKey>,
    pub iss: String,
    pub file: PathBuf,
    pub interval: Duration,
    pub online_limit: u32,
    pub request_limit: u32,
    pub uuid_socket: PathBuf,
}

fn is_token(t: &str) -> bool {
    (1..=512).contains(&t.len()) && t.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn is_local_http(url: &reqwest::Url) -> bool {
    url.scheme() == "http"
        && matches!(
            url.host_str(),
            Some("127.0.0.1") | Some("localhost") | Some("[::1]")
        )
}

impl HbbsConfig {
    /// Reads the configuration through `get` (the environment in production). `Ok(None)` = off.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let Some(mode) = parse_mode(get(ENV_MODE).as_deref())? else {
            return Ok(None);
        };
        let url_text = get(ENV_URL).ok_or(format!("{ENV_URL} is required"))?;
        let url = reqwest::Url::parse(url_text.trim()).map_err(|_| format!("{ENV_URL} is not a URL"))?;
        if url.scheme() != "https" && !is_local_http(&url) {
            return Err(format!("{ENV_URL} must be https"));
        }
        let token = match get(ENV_TOKEN_FILE) {
            Some(path) => std::fs::read_to_string(path.trim())
                .map_err(|e| format!("{ENV_TOKEN_FILE}: cannot read ({})", e.kind()))?,
            None => get(ENV_TOKEN).ok_or(format!("{ENV_TOKEN} or {ENV_TOKEN_FILE} is required"))?,
        };
        let token = token.trim().to_owned();
        // The value itself never appears in an error.
        if !is_token(&token) {
            return Err("the access token must be 1-512 printable ASCII characters".to_owned());
        }
        let keys = allowlist::parse_keys(&get(ENV_KEYS).unwrap_or_default())
            .map_err(|e| format!("{ENV_KEYS}: {e}"))?;
        let iss = match get(ENV_ISS).map(|x| x.trim().to_owned()) {
            Some(x) if !x.is_empty() => x,
            _ => url.host_str().unwrap_or_default().to_owned(),
        };
        if iss.is_empty() {
            return Err(format!("{ENV_ISS} is empty"));
        }
        let interval = match get(ENV_INTERVAL) {
            Some(v) => v
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|s| (1..=3600).contains(s))
                .ok_or(format!("{ENV_INTERVAL} must be 1-3600"))?,
            None => DEFAULT_INTERVAL_S,
        };
        let online_limit = match get(ENV_ONLINE_LIMIT) {
            Some(v) => v
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|s| *s >= 1)
                .ok_or(format!("{ENV_ONLINE_LIMIT} must be a positive number"))?,
            None => DEFAULT_ONLINE_LIMIT,
        };
        let request_limit = match get(ENV_REQUEST_LIMIT) {
            Some(v) => v
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|s| *s >= 1)
                .ok_or(format!("{ENV_REQUEST_LIMIT} must be a positive number"))?,
            None => DEFAULT_REQUEST_LIMIT,
        };
        Ok(Some(Self {
            mode,
            url: url.to_string(),
            token,
            keys,
            iss,
            file: get(ENV_FILE)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_FILE)),
            interval: Duration::from_secs(interval),
            online_limit,
            request_limit,
            uuid_socket: uuid_socket_path(&get),
        }))
    }
}

fn uuid_socket_path(get: &impl Fn(&str) -> Option<String>) -> PathBuf {
    get(ENV_UUID_SOCKET)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_UUID_SOCKET))
}

fn env_get(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn now_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Default)]
struct Stats {
    punch_denied: AtomicU64,
    relay_denied: AtomicU64,
    online_hidden: AtomicU64,
    online_limited: AtomicU64,
    requests_limited: AtomicU64,
    pending_limited: AtomicU64,
    list_refused: AtomicU64,
    uuid_ok: AtomicU64,
    uuid_refused: AtomicU64,
    uuid_send_failed: AtomicU64,
    details: AtomicU64,
}

fn take(a: &AtomicU64) -> u64 {
    a.swap(0, Ordering::Relaxed)
}

fn bump(a: &AtomicU64) {
    a.fetch_add(1, Ordering::Relaxed);
}

impl Stats {
    /// Sampled detail lines: at most `DETAIL_LOGS_PER_MIN` between two summaries.
    fn detail_allowed(&self) -> bool {
        self.details.fetch_add(1, Ordering::Relaxed) < DETAIL_LOGS_PER_MIN
    }
}

// ---------------------------------------------------------------------------------------------
// hbbs

struct HbbsGate {
    cfg: HbbsConfig,
    list: RwLock<Option<Arc<Allowlist>>>,
    online: Mutex<RateLimiter>,
    requests: Mutex<FailureGate>,
    pending: Mutex<PendingRelays>,
    uuid_out: Option<uuid_channel::Sender>,
    stats: Stats,
}

static HBBS: OnceLock<HbbsGate> = OnceLock::new();

fn hbbs() -> Option<&'static HbbsGate> {
    HBBS.get()
}

impl HbbsGate {
    fn current(&self) -> Option<Arc<Allowlist>> {
        self.list.read().ok().and_then(|l| l.clone())
    }

    /// O3 / Y-a: counts one failed punch / relay request from `from`; false once over the limit.
    fn count_failure(&self, from: SocketAddr, ws: bool) -> bool {
        let ok = self
            .requests
            .lock()
            .map(|mut r| r.fail(from.ip(), ws, Instant::now()))
            .unwrap_or(true);
        if !ok {
            bump(&self.stats.requests_limited);
        }
        ok
    }

    /// Y-a: is `from` past the failure limit in the current window?
    fn penalized(&self, from: SocketAddr, ws: bool) -> bool {
        self.requests
            .lock()
            .map(|r| r.penalized(from.ip(), ws, Instant::now()))
            .unwrap_or(false)
    }

    /// `Some(listed)` when a list is loaded, `None` before the first valid list.
    fn listed(&self, id: &str) -> Option<bool> {
        self.current().map(|l| l.contains(id))
    }

    fn install(&self, list: Allowlist) {
        if let Ok(mut l) = self.list.write() {
            *l = Some(Arc::new(list));
        }
    }
}

/// Starts the gate in hbbs (inside its runtime). Off when `SENSE_ALLOWLIST_MODE` is unset.
pub fn hbbs_init() -> ResultType<()> {
    let cfg = match HbbsConfig::from_env(env_get) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            log::info!("Sense izin listesi: kapali (upstream davranisi)");
            return Ok(());
        }
        Err(e) => bail!("Sense izin listesi ayari hatali: {}", e),
    };
    let _ = sodiumoxide::init();
    let uuid_out = match uuid_channel::Sender::new(cfg.uuid_socket.clone()) {
        Ok(s) => Some(s),
        Err(e) => {
            log::error!("Sense izin listesi: hbbr kanali acilamadi: {}", e);
            None
        }
    };
    let stored = load_stored(&cfg);
    let gate = HbbsGate {
        online: Mutex::new(RateLimiter::new(cfg.online_limit, Duration::from_secs(60))),
        requests: Mutex::new(FailureGate::new(cfg.request_limit, Duration::from_secs(60))),
        pending: Mutex::new(PendingRelays::new(PENDING_TTL)),
        list: RwLock::new(stored.map(Arc::new)),
        uuid_out,
        stats: Stats::default(),
        cfg,
    };
    log::info!(
        "Sense izin listesi: kip={} adres={} veren={} dosya={} aralik={}sn",
        gate.cfg.mode.name(),
        gate.cfg.url,
        gate.cfg.iss,
        gate.cfg.file.display(),
        gate.cfg.interval.as_secs()
    );
    if HBBS.set(gate).is_err() {
        bail!("Sense izin listesi iki kez baslatildi");
    }
    tokio::spawn(fetch_loop());
    tokio::spawn(hbbs_summary_loop());
    Ok(())
}

fn load_stored(cfg: &HbbsConfig) -> Option<Allowlist> {
    let body = match std::fs::read(&cfg.file) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            log::warn!("Sense izin listesi: diskte liste yok ({})", cfg.file.display());
            return None;
        }
        Err(e) => {
            log::error!("Sense izin listesi: dosya okunamadi: {}", e.kind());
            return None;
        }
    };
    match allowlist::verify_stored(&body, &cfg.keys, &cfg.iss) {
        Ok(list) => {
            log::info!(
                "Sense izin listesi: diskten yuklendi seq={} kimlik={}{}",
                list.seq,
                list.ids.len(),
                if list.is_stale(now_s()) { " (ESKI)" } else { "" }
            );
            Some(list)
        }
        Err(r) => {
            log::error!("Sense izin listesi: diskteki liste reddedildi: {}", r.as_str());
            None
        }
    }
}

/// Writes the envelope atomically, readable only by the service user.
fn save(path: &std::path::Path, body: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

async fn fetch_once(client: &reqwest::Client, cfg: &HbbsConfig) -> Result<Vec<u8>, String> {
    let res = client
        .get(&cfg.url)
        .bearer_auth(&cfg.token)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("istek: {}", e.without_url()))?;
    let status = res.status();
    if !status.is_success() {
        return Err(format!("http {}", status.as_u16()));
    }
    if res.content_length().unwrap_or(0) > MAX_BODY as u64 {
        return Err("yanit cok buyuk".to_owned());
    }
    // Read in chunks and stop at the cap: a compressed body has no trustworthy length.
    let mut res = res;
    let mut body = Vec::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| format!("govde: {}", e.without_url()))?
    {
        if body.len() + chunk.len() > MAX_BODY {
            return Err("yanit cok buyuk".to_owned());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn fetch_loop() {
    let Some(g) = hbbs() else { return };
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        // Straight to the panel: an environment proxy never sees the token.
        .no_proxy()
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            log::error!("Sense izin listesi: HTTP istemcisi kurulamadi: {}", e);
            return;
        }
    };
    let mut failures: u32 = 0;
    let mut last_save: i64 = 0;
    loop {
        match fetch_once(&client, &g.cfg).await {
            Ok(body) => {
                let last_seq = g.current().map(|l| l.seq).unwrap_or(0);
                let expect = Expect {
                    iss: &g.cfg.iss,
                    now_s: now_s(),
                    last_seq,
                };
                match allowlist::verify(&body, &g.cfg.keys, Some(expect)) {
                    Ok(list)
                        if shrinks_too_much(g.current().map(|l| l.ids.len()), list.ids.len()) =>
                    {
                        failures = 0;
                        bump(&g.stats.list_refused);
                        log::warn!(
                            "Sense izin listesi kurulmadi: {} kimlik (onceki {}); bos ya da yariyi asan kuculme. Son gecerli liste kullaniliyor",
                            list.ids.len(),
                            g.current().map(|l| l.ids.len()).unwrap_or(0)
                        );
                    }
                    Ok(list) => {
                        if failures > 0 {
                            log::info!("Sense izin listesi: panele yeniden ulasildi");
                        }
                        failures = 0;
                        let changed = list.seq != last_seq;
                        if changed {
                            log::info!(
                                "Sense izin listesi: yeni liste seq={} kimlik={}",
                                list.seq,
                                list.ids.len()
                            );
                        }
                        g.install(list);
                        if changed || now_s() - last_save >= SAVE_EVERY_S {
                            match save(&g.cfg.file, &body) {
                                Ok(()) => last_save = now_s(),
                                Err(e) => log::error!(
                                    "Sense izin listesi: diske yazilamadi: {}",
                                    e.kind()
                                ),
                            }
                        }
                    }
                    Err(r) => {
                        failures += 1;
                        log::warn!(
                            "Sense izin listesi reddedildi ({}); son gecerli liste kullaniliyor",
                            r.as_str()
                        );
                    }
                }
            }
            Err(e) => {
                failures += 1;
                if failures == 1 || failures % 10 == 0 {
                    log::warn!(
                        "Sense izin listesi alinamadi ({}; {} kez ust uste); son gecerli liste kullaniliyor",
                        e,
                        failures
                    );
                }
            }
        }
        tokio::time::sleep(g.cfg.interval).await;
    }
}

async fn hbbs_summary_loop() {
    let Some(g) = hbbs() else { return };
    let mut tick = tokio::time::interval(SUMMARY_EVERY);
    tick.tick().await;
    loop {
        tick.tick().await;
        let now = now_s();
        let list = g.current();
        let (seq, n, age_min, stale) = match &list {
            Some(l) => (l.seq, l.ids.len(), (now - l.iat).max(0) / 60, l.is_stale(now)),
            None => (0, 0, 0, true),
        };
        let pending = g.pending.lock().map(|p| p.len()).unwrap_or(0);
        g.stats.details.store(0, Ordering::Relaxed);
        log::info!(
            "Sense izin ozeti: kip={} seq={} kimlik={} yas_dk={} eski={} | delik_ret={} aktarma_ret={} istek_sinir={} cevrimici_gizli={} cevrimici_sinir={} uuid_onay={} uuid_ret={} uuid_iletilemedi={} liste_kurulmadi={} bekleyen_sinir={} bekleyen={}",
            g.cfg.mode.name(),
            seq,
            n,
            age_min,
            if stale { "evet" } else { "hayir" },
            take(&g.stats.punch_denied),
            take(&g.stats.relay_denied),
            take(&g.stats.requests_limited),
            take(&g.stats.online_hidden),
            take(&g.stats.online_limited),
            take(&g.stats.uuid_ok),
            take(&g.stats.uuid_refused),
            take(&g.stats.uuid_send_failed),
            take(&g.stats.list_refused),
            take(&g.stats.pending_limited),
            pending,
        );
        if list.is_none() {
            log::warn!(
                "Sense izin listesi yok: {}",
                match g.cfg.mode {
                    Mode::Enforce => "liste gelene kadar delik/aktarma istekleri reddediliyor",
                    Mode::Warn => "yalniz uyari",
                }
            );
        } else if stale {
            log::warn!("Sense izin listesi 24 saatten eski; son gecerli liste kullaniliyor");
        }
    }
}

/// O5: a signed list that is empty, or loses more than half of the ids, is not installed (a panel
/// fault must not lock every device out). The operator sees it in the summary and the log.
pub fn shrinks_too_much(current: Option<usize>, new: usize) -> bool {
    new == 0 || current.map_or(false, |old| new * 2 < old)
}

/// K5: may hbbs pass a punch-hole / relay request on to `id`? Off → always.
/// O3 / Y-a: only failures count; a source past the limit gets "no such id" for every target for
/// the rest of the window (see `limits::FailureGate`; `ws`: the request came over WebSocket).
pub fn target_allowed(kind: Kind, id: &str, from: SocketAddr, ws: bool) -> bool {
    let Some(g) = hbbs() else { return true };
    if g.penalized(from, ws) {
        bump(&g.stats.requests_limited);
        if g.cfg.mode == Mode::Enforce {
            return false;
        }
    }
    if g.listed(id) == Some(true) {
        return true;
    }
    g.count_failure(from, ws);
    bump(match kind {
        Kind::Punch => &g.stats.punch_denied,
        Kind::Relay => &g.stats.relay_denied,
    });
    if g.stats.detail_allowed() {
        log::info!(
            "Sense izin: {} {} hedef={} kaynak={}{}",
            kind.name(),
            if g.cfg.mode == Mode::Enforce { "reddedildi" } else { "reddedilirdi (yalniz uyar)" },
            id,
            from.ip(),
            if g.current().is_none() { " (liste yok)" } else { "" }
        );
    }
    g.cfg.mode == Mode::Warn
}

/// O3 / Y2: a listed target was not reachable (offline or never registered). Counts the failure;
/// true when the answer must look like an unknown id, so that past the limit a source can no
/// longer tell "listed but offline" from "not listed" (no enumeration). Off → false.
pub fn failed_request(from: SocketAddr, id: &str, ws: bool) -> bool {
    let Some(g) = hbbs() else { return false };
    if g.listed(id) != Some(true) {
        // Already counted by `target_allowed` (yalniz-uyar lets unlisted requests through).
        return false;
    }
    !g.count_failure(from, ws) && g.cfg.mode == Mode::Enforce
}

/// SR-3: rate limit per source network. Off → always.
pub fn online_request_allowed(from: SocketAddr) -> bool {
    let Some(g) = hbbs() else { return true };
    let ok = g
        .online
        .lock()
        .map(|mut r| r.hit(from.ip(), Instant::now()))
        .unwrap_or(true);
    if ok {
        return true;
    }
    bump(&g.stats.online_limited);
    g.cfg.mode == Mode::Warn
}

/// SR-3: is `id`'s online state reported? Unlisted ids look offline (enforced only).
pub fn online_visible(index: usize, id: &str) -> bool {
    let Some(g) = hbbs() else { return true };
    if index < MAX_ONLINE_PEERS && g.listed(id) == Some(true) {
        return true;
    }
    bump(&g.stats.online_hidden);
    g.cfg.mode == Mode::Warn
}

/// K6: remember an allowed request so its relay answer can be matched. Y-b: at most
/// `limits::PENDING_PER_IP` pending requests per source network; past that nothing is noted
/// (its relay answer then opens nothing at hbbr in `uygula`).
pub fn note_relay_request(from: SocketAddr, target: &str, uuid: Option<&str>) {
    let Some(g) = hbbs() else { return };
    let noted = g
        .pending
        .lock()
        .map(|mut p| p.note(hbb_common::try_into_v4(from), target, uuid, Instant::now()))
        .unwrap_or(true);
    if !noted {
        bump(&g.stats.pending_limited);
    }
}

/// K6: the allowed request a relay answer (addressed to `requester`) belongs to. The entry stays
/// until a genuine answer uses it (a forged answer must not consume the real one).
pub fn pending_relay_request(requester: SocketAddr) -> Option<PendingRelay> {
    let g = hbbs()?;
    g.pending
        .lock()
        .ok()?
        .get(hbb_common::try_into_v4(requester), Instant::now())
}

/// K6: a relay answer for an allowed request arrived; tell hbbr its uuid if the answer is
/// genuine (sent from the target's own address, for the target, with the requested uuid).
pub fn relay_response(
    pending: &PendingRelay,
    responder: SocketAddr,
    target_ips: &[IpAddr],
    answer_uuid: &str,
    answer_id: &str,
    ws: bool,
) {
    let Some(g) = hbbs() else { return };
    match limits::relay_uuid_for(pending, responder.ip(), target_ips, answer_uuid, answer_id, ws) {
        Ok(uuid) => {
            if let Ok(mut p) = g.pending.lock() {
                p.remove(pending.requester);
            }
            bump(&g.stats.uuid_ok);
            match &g.uuid_out {
                Some(out) => {
                    if let Err(e) = out.send(&uuid) {
                        bump(&g.stats.uuid_send_failed);
                        if g.stats.detail_allowed() {
                            log::warn!("Sense izin: uuid hbbr'ye iletilemedi: {}", e.kind());
                        }
                    }
                }
                None => bump(&g.stats.uuid_send_failed),
            }
        }
        Err(why) => {
            bump(&g.stats.uuid_refused);
            if g.stats.detail_allowed() {
                log::info!(
                    "Sense izin: aktarma yaniti eslesmedi ({}) hedef={} yanitlayan={}",
                    why,
                    pending.target,
                    responder.ip()
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// hbbr

struct HbbrGate {
    mode: Mode,
    registry: Mutex<UuidRegistry>,
    received: AtomicU64,
    admitted: AtomicU64,
    refused: AtomicU64,
    details: AtomicU64,
}

static HBBR: OnceLock<HbbrGate> = OnceLock::new();

/// Starts the gate in hbbr (inside its runtime). Off when `SENSE_ALLOWLIST_MODE` is unset.
pub fn hbbr_init() -> ResultType<()> {
    let mode = match parse_mode(env_get(ENV_MODE).as_deref()) {
        Ok(Some(m)) => m,
        Ok(None) => {
            log::info!("Sense aktarma kapisi: kapali (upstream davranisi)");
            return Ok(());
        }
        Err(e) => bail!("Sense aktarma kapisi ayari hatali: {}", e),
    };
    let path = uuid_socket_path(&env_get);
    let gate = HbbrGate {
        mode,
        registry: Mutex::new(UuidRegistry::new(UUID_TTL)),
        received: AtomicU64::new(0),
        admitted: AtomicU64::new(0),
        refused: AtomicU64::new(0),
        details: AtomicU64::new(0),
    };
    if HBBR.set(gate).is_err() {
        bail!("Sense aktarma kapisi iki kez baslatildi");
    }
    match uuid_channel::bind(&path) {
        Ok(socket) => {
            tokio::spawn(uuid_channel::receive(socket, |uuid| {
                if let Some(g) = HBBR.get() {
                    bump(&g.received);
                    if let Ok(mut r) = g.registry.lock() {
                        r.authorize(uuid, Instant::now());
                    }
                }
            }));
        }
        Err(e) => {
            if mode == Mode::Enforce {
                bail!("Sense aktarma kapisi: kanal acilamadi ({}): {}", path.display(), e);
            }
            log::error!("Sense aktarma kapisi: kanal acilamadi ({}): {}", path.display(), e);
        }
    }
    log::info!(
        "Sense aktarma kapisi: kip={} kanal={}",
        mode.name(),
        path.display()
    );
    tokio::spawn(hbbr_summary_loop());
    Ok(())
}

async fn wait_for_uuid(g: &'static HbbrGate, uuid: &str) -> bool {
    let deadline = Instant::now() + UUID_WAIT;
    loop {
        if g
            .registry
            .lock()
            .map(|mut r| r.consume(uuid, Instant::now()))
            .unwrap_or(false)
        {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn note_admission(g: &HbbrGate, ok: bool, uuid: &str, from: SocketAddr) {
    if ok {
        bump(&g.admitted);
        return;
    }
    bump(&g.refused);
    if g.details.fetch_add(1, Ordering::Relaxed) < DETAIL_LOGS_PER_MIN {
        log::info!(
            "Sense aktarma: bilinmeyen uuid {} kaynak={} uuid={}",
            if g.mode == Mode::Enforce { "reddedildi" } else { "reddedilirdi (yalniz uyar)" },
            from.ip(),
            uuid
        );
    }
}

/// K6: may this relay connection be paired? Enforced: waits up to `UUID_WAIT` for hbbs's word.
/// Warn: answers yes at once and checks in the background.
pub async fn relay_uuid_admitted(uuid: &str, from: SocketAddr) -> bool {
    let Some(g) = HBBR.get() else { return true };
    match g.mode {
        Mode::Enforce => {
            let ok = wait_for_uuid(g, uuid).await;
            note_admission(g, ok, uuid, from);
            ok
        }
        Mode::Warn => {
            let uuid = uuid.to_owned();
            tokio::spawn(async move {
                let ok = wait_for_uuid(g, &uuid).await;
                note_admission(g, ok, &uuid, from);
            });
            true
        }
    }
}

async fn hbbr_summary_loop() {
    let Some(g) = HBBR.get() else { return };
    let mut tick = tokio::time::interval(SUMMARY_EVERY);
    tick.tick().await;
    loop {
        tick.tick().await;
        g.details.store(0, Ordering::Relaxed);
        log::info!(
            "Sense aktarma ozeti: kip={} uuid_bildirilen={} eslesme_izinli={} eslesme_ret={}",
            g.mode.name(),
            take(&g.received),
            take(&g.admitted),
            take(&g.refused),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    fn keys() -> String {
        let s = allowlist::test_util::Signer::new();
        format!(
            "{}={}",
            s.k(),
            base64::encode_config(s.pk.0, base64::URL_SAFE_NO_PAD)
        )
    }

    #[test]
    fn list_shrink_rule() {
        // No list yet: anything but empty is taken.
        assert!(shrinks_too_much(None, 0));
        assert!(!shrinks_too_much(None, 1));
        // Empty, or more than half gone: refused.
        assert!(shrinks_too_much(Some(10), 0));
        assert!(shrinks_too_much(Some(10), 4));
        assert!(!shrinks_too_much(Some(10), 5));
        assert!(!shrinks_too_much(Some(10), 30));
        assert!(!shrinks_too_much(Some(1), 1));
    }

    #[test]
    fn modes() {
        assert_eq!(parse_mode(None), Ok(None));
        assert_eq!(parse_mode(Some("kapali")), Ok(None));
        assert_eq!(parse_mode(Some("yalniz-uyar")), Ok(Some(Mode::Warn)));
        assert_eq!(parse_mode(Some(" uygula ")), Ok(Some(Mode::Enforce)));
        assert!(parse_mode(Some("uyar")).is_err());
    }

    #[test]
    fn config_off_without_mode() {
        assert!(HbbsConfig::from_env(env(&[])).unwrap().is_none());
    }

    #[test]
    fn config_reads_everything() {
        let k = keys();
        let c = HbbsConfig::from_env(env(&[
            (ENV_MODE, "uygula"),
            (ENV_URL, "https://panel.example/api/relay/allowlist"),
            (ENV_TOKEN, "abc"),
            (ENV_KEYS, k.as_str()),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(c.mode, Mode::Enforce);
        assert_eq!(c.iss, "panel.example");
        assert_eq!(c.interval, Duration::from_secs(60));
        assert_eq!(c.online_limit, DEFAULT_ONLINE_LIMIT);
    }

    #[test]
    fn config_rejects_plain_http_and_missing_token_without_echoing_it() {
        let k = keys();
        let http = HbbsConfig::from_env(env(&[
            (ENV_MODE, "uygula"),
            (ENV_URL, "http://panel.example/api/relay/allowlist"),
            (ENV_TOKEN, "abc"),
            (ENV_KEYS, k.as_str()),
        ]));
        assert!(http.is_err());
        let local = HbbsConfig::from_env(env(&[
            (ENV_MODE, "uygula"),
            (ENV_URL, "http://127.0.0.1:9/api/relay/allowlist"),
            (ENV_TOKEN, "abc"),
            (ENV_KEYS, k.as_str()),
        ]));
        assert!(local.is_ok());
        let bad = HbbsConfig::from_env(env(&[
            (ENV_MODE, "uygula"),
            (ENV_URL, "https://panel.example/x"),
            (ENV_TOKEN, "gizli deger"),
            (ENV_KEYS, k.as_str()),
        ]));
        let err = bad.err().unwrap();
        assert!(!err.contains("gizli"));
        let none = HbbsConfig::from_env(env(&[
            (ENV_MODE, "yalniz-uyar"),
            (ENV_URL, "https://panel.example/x"),
            (ENV_KEYS, k.as_str()),
        ]));
        assert!(none.is_err());
    }
}
