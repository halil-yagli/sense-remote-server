//! Sense Remote: small in-memory tables, pure (the caller passes `now`).
//! - `RateLimiter`: `OnlineRequest` per source network (SR-3).
//! - `FailureGate`: failed punch / relay requests per source, with a penalty (O3, Y-a).
//! - `PendingRelays`: hbbs remembers which allowed request a relay answer belongs to (K6).
//! - `UuidRegistry`: hbbr's list of relay uuids hbbs authorized (K6).

use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

/// Hard cap for every table: a flood can evict old entries, never grow memory without bound.
pub const MAX_ENTRIES: usize = 100_000;

/// A capped map that remembers insertion order (Y1). When full, the oldest entry goes in O(1)
/// (amortized): no scan of the table under the lock, whatever the flood.
pub struct AgedMap<K, V> {
    cap: usize,
    next: u64,
    map: HashMap<K, (V, u64)>,
    /// Insertion order; an entry whose generation no longer matches the map is stale.
    order: VecDeque<(K, u64)>,
}

impl<K: Clone + Eq + std::hash::Hash, V> AgedMap<K, V> {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            next: 0,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn contains_key(&self, k: &K) -> bool {
        self.map.contains_key(k)
    }

    pub fn get(&self, k: &K) -> Option<&V> {
        self.map.get(k).map(|(v, _)| v)
    }

    pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        self.map.get_mut(k).map(|(v, _)| v)
    }

    pub fn remove(&mut self, k: &K) -> Option<V> {
        self.map.remove(k).map(|(v, _)| v)
    }

    /// Inserts (or replaces, moving it to the newest place); drops the oldest entries when full.
    pub fn insert(&mut self, k: K, v: V) {
        if !self.map.contains_key(&k) {
            while self.map.len() >= self.cap {
                let Some((old, gen)) = self.order.pop_front() else {
                    break;
                };
                if self.map.get(&old).map(|(_, g)| *g) == Some(gen) {
                    self.map.remove(&old);
                }
            }
        }
        let gen = self.next;
        self.next += 1;
        self.map.insert(k.clone(), (v, gen));
        self.order.push_back((k, gen));
        // Stale order entries (removed or replaced keys) are dropped once they outnumber the
        // live ones; at least as many inserts pay for each pass, so it stays O(1) amortized.
        if self.order.len() > 2 * self.map.len() + 64 {
            let map = &self.map;
            self.order
                .retain(|(k, g)| map.get(k).map_or(false, |(_, mg)| mg == g));
        }
    }
}

/// Rate limit key: IPv4 address, or the /64 prefix of an IPv6 address (one home network).
pub fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// Fixed window per key.
pub struct RateLimiter {
    limit: u32,
    window: Duration,
    map: AgedMap<IpAddr, (Instant, u32)>,
}

impl RateLimiter {
    pub fn new(limit: u32, window: Duration) -> Self {
        Self::with_cap(limit, window, MAX_ENTRIES)
    }

    pub fn with_cap(limit: u32, window: Duration, cap: usize) -> Self {
        Self {
            limit,
            window,
            map: AgedMap::new(cap),
        }
    }

    /// Counts one request; false when the key is over its limit in the current window.
    pub fn hit(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = ip_key(ip);
        if !self.map.contains_key(&key) {
            self.map.insert(key, (now, 0));
        }
        let Some(e) = self.map.get_mut(&key) else {
            return true;
        };
        if now.duration_since(e.0) >= self.window {
            *e = (now, 0);
        }
        e.1 = e.1.saturating_add(1);
        e.1 <= self.limit
    }

    /// Is the key over its limit in the current window? Counts nothing.
    pub fn over(&self, ip: IpAddr, now: Instant) -> bool {
        self.map
            .get(&ip_key(ip))
            .map_or(false, |(start, n)| now.duration_since(*start) < self.window && *n > self.limit)
    }
}

/// O3 / Y-a: failed punch / relay requests per source network. Past the limit the source is
/// penalized for the rest of the window: every request (listed or not) looks like an unknown id,
/// so listed online ids cannot be enumerated either.
/// - Plain TCP failures penalize the source for all requests. A TCP source address cannot be
///   forged, so nobody can lock an office address out from elsewhere. (hbbs 1.1.16 does not take
///   punch / relay requests over UDP at all.)
/// - WebSocket failures carry an address from the `X-Real-IP` / `X-Forwarded-For` header, which a
///   client can write itself; they are counted apart and only penalize WebSocket requests.
pub struct FailureGate {
    tcp: RateLimiter,
    ws: RateLimiter,
}

impl FailureGate {
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            tcp: RateLimiter::new(limit, window),
            ws: RateLimiter::new(limit, window),
        }
    }

    pub fn penalized(&self, ip: IpAddr, ws: bool, now: Instant) -> bool {
        self.tcp.over(ip, now) || (ws && self.ws.over(ip, now))
    }

    /// Counts one failure; false once the source is over its limit.
    pub fn fail(&mut self, ip: IpAddr, ws: bool, now: Instant) -> bool {
        if ws {
            self.ws.hit(ip, now)
        } else {
            self.tcp.hit(ip, now)
        }
    }
}

/// An allowed punch-hole / relay request, waiting for the target's relay answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRelay {
    /// The requester's address (the key the relay answer carries back).
    pub requester: SocketAddr,
    pub target: String,
    /// Set for `RequestRelay` (the requester chose the uuid); `None` after `PunchHoleRequest`
    /// (the target chooses it and sends it in its `RelayResponse`).
    pub uuid: Option<String>,
    at: Instant,
}

/// Y-b: at most this many pending requests per source network.
pub const PENDING_PER_IP: usize = 32;

pub struct PendingRelays {
    ttl: Duration,
    map: AgedMap<SocketAddr, PendingRelay>,
    /// Pending requests of each source network (`ip_key`): requester address and time noted.
    per_ip: AgedMap<IpAddr, Vec<(SocketAddr, Instant)>>,
}

impl PendingRelays {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            map: AgedMap::new(MAX_ENTRIES),
            per_ip: AgedMap::new(MAX_ENTRIES),
        }
    }

    /// Remembers an allowed request. False (nothing noted) when the source network already has
    /// `PENDING_PER_IP` fresh pending requests (Y-b).
    pub fn note(
        &mut self,
        from: SocketAddr,
        target: &str,
        uuid: Option<&str>,
        now: Instant,
    ) -> bool {
        let key = ip_key(from.ip());
        if !self.per_ip.contains_key(&key) {
            self.per_ip.insert(key, Vec::new());
        }
        let (ttl, map) = (self.ttl, &self.map);
        let Some(mine) = self.per_ip.get_mut(&key) else {
            return false;
        };
        // At most PENDING_PER_IP + 1 entries: answered, evicted and expired ones go first.
        mine.retain(|(a, at)| {
            now.duration_since(*at) < ttl && map.get(a).map_or(false, |p| p.at == *at)
        });
        if let Some(e) = mine.iter_mut().find(|(a, _)| *a == from) {
            e.1 = now;
        } else if mine.len() >= PENDING_PER_IP {
            return false;
        } else {
            mine.push((from, now));
        }
        self.map.insert(
            from,
            PendingRelay {
                requester: from,
                target: target.to_owned(),
                uuid: uuid.filter(|u| !u.is_empty()).map(str::to_owned),
                at: now,
            },
        );
        true
    }

    /// The request the relay answer for `requester` belongs to, if still fresh. It stays in the
    /// table until `remove` (only a genuine answer removes it).
    pub fn get(&mut self, requester: SocketAddr, now: Instant) -> Option<PendingRelay> {
        let p = self.map.get(&requester)?;
        if now.duration_since(p.at) >= self.ttl {
            self.map.remove(&requester);
            return None;
        }
        Some(p.clone())
    }

    pub fn remove(&mut self, requester: SocketAddr) {
        self.map.remove(&requester);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}

/// Which uuid (if any) a relay answer may open at hbbr.
/// - Never from a WebSocket answer: its address comes from the client-written `X-Real-IP` /
///   `X-Forwarded-For` header, so the address check below would mean nothing (our clients use
///   plain TCP).
/// - The answer must come from the target's own registered address (one of `target_ips`).
/// - `RequestRelay`: the uuid is the one the requester sent (the answer carries none).
/// - `PunchHoleRequest`: the uuid is the one in the answer; when the answer names an id, it must
///   be the target.
pub fn relay_uuid_for(
    pending: &PendingRelay,
    responder: IpAddr,
    target_ips: &[IpAddr],
    answer_uuid: &str,
    answer_id: &str,
    ws: bool,
) -> Result<String, &'static str> {
    if ws {
        return Err("websocket_yaniti");
    }
    let responder = ip_key_exact(responder);
    if !target_ips.iter().any(|ip| ip_key_exact(*ip) == responder) {
        return Err("yanit_hedef_ipsinden_degil");
    }
    if !answer_id.is_empty() && answer_id != pending.target {
        return Err("yanit_kimligi_hedef_degil");
    }
    let uuid = match (&pending.uuid, answer_uuid) {
        (Some(u), "") => u.clone(),
        (Some(u), a) if a == u => u.clone(),
        (Some(_), _) => return Err("uuid_farkli"),
        (None, "") => return Err("uuid_yok"),
        (None, a) => a.to_owned(),
    };
    if !is_relay_uuid(&uuid) {
        return Err("uuid_bicimi");
    }
    Ok(uuid)
}

/// IPv4-mapped IPv6 → IPv4, so a UDP registration and a TCP answer compare equal.
fn ip_key_exact(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}

/// RustDesk relay uuids are UUID strings; accept a little more, never spaces or control bytes.
pub fn is_relay_uuid(u: &str) -> bool {
    (8..=64).contains(&u.len())
        && u
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// hbbr: uuids hbbs authorized. Each opens at most two connections (the two ends) for `ttl`.
pub struct UuidRegistry {
    ttl: Duration,
    map: AgedMap<String, (Instant, u8)>,
}

pub const USES_PER_UUID: u8 = 2;

impl UuidRegistry {
    pub fn new(ttl: Duration) -> Self {
        Self::with_cap(ttl, MAX_ENTRIES)
    }

    pub fn with_cap(ttl: Duration, cap: usize) -> Self {
        Self {
            ttl,
            map: AgedMap::new(cap),
        }
    }

    pub fn authorize(&mut self, uuid: &str, now: Instant) {
        if !is_relay_uuid(uuid) {
            return;
        }
        self.map.insert(uuid.to_owned(), (now, USES_PER_UUID));
    }

    /// Uses one of the uuid's openings; false when unknown, expired or used up.
    pub fn consume(&mut self, uuid: &str, now: Instant) -> bool {
        let key = uuid.to_owned();
        let ttl = self.ttl;
        let Some((at, left)) = self.map.get_mut(&key) else {
            return false;
        };
        if now.duration_since(*at) >= ttl || *left == 0 {
            self.map.remove(&key);
            return false;
        }
        *left -= 1;
        if *left == 0 {
            self.map.remove(&key);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn rate_limit_per_ip_and_window() {
        let t0 = Instant::now();
        let mut r = RateLimiter::new(3, Duration::from_secs(60));
        for _ in 0..3 {
            assert!(r.hit(ip("1.2.3.4"), t0));
        }
        assert!(!r.hit(ip("1.2.3.4"), t0));
        assert!(r.hit(ip("1.2.3.5"), t0));
        // IPv4-mapped is the same address.
        assert!(!r.hit(ip("::ffff:1.2.3.4"), t0));
        // Same /64 shares the budget.
        for _ in 0..3 {
            assert!(r.hit(ip("2001:db8:1:2::1"), t0));
        }
        assert!(!r.hit(ip("2001:db8:1:2::ffff"), t0));
        // New window.
        assert!(r.hit(ip("1.2.3.4"), t0 + Duration::from_secs(60)));
    }

    #[test]
    fn pending_stays_until_removed_and_expires() {
        let t0 = Instant::now();
        let a: SocketAddr = "1.1.1.1:1000".parse().unwrap();
        let mut p = PendingRelays::new(Duration::from_secs(30));
        p.note(a, "111", None, t0);
        // A forged answer looks it up but does not consume it.
        assert_eq!(p.get(a, t0).unwrap().target, "111");
        assert_eq!(p.get(a, t0).unwrap().requester, a);
        p.remove(a);
        assert!(p.get(a, t0).is_none());
        p.note(a, "111", Some("u"), t0);
        assert!(p.get(a, t0 + Duration::from_secs(31)).is_none());
    }

    #[test]
    fn failure_gate_penalty_and_websocket_apart() {
        let t0 = Instant::now();
        let w = Duration::from_secs(60);
        let mut g = FailureGate::new(3, w);
        let office = ip("5.5.5.5");
        // WebSocket failures (header address, can be forged) never penalize plain TCP.
        for _ in 0..10 {
            g.fail(office, true, t0);
        }
        assert!(!g.penalized(office, false, t0));
        assert!(g.penalized(office, true, t0));
        // Plain TCP: 3 failures pass, the 4th penalizes the source for both, until the window ends.
        let scanner = ip("6.6.6.6");
        for _ in 0..3 {
            assert!(g.fail(scanner, false, t0));
        }
        assert!(!g.penalized(scanner, false, t0));
        assert!(!g.fail(scanner, false, t0));
        assert!(g.penalized(scanner, false, t0 + Duration::from_secs(59)));
        assert!(g.penalized(scanner, true, t0));
        assert!(!g.penalized(scanner, false, t0 + w));
    }

    #[test]
    fn pending_per_ip_cap() {
        let t0 = Instant::now();
        let ttl = Duration::from_secs(30);
        let mut p = PendingRelays::new(ttl);
        let at = |ip: &str, port: u16| SocketAddr::new(ip.parse().unwrap(), port);
        for port in 0..PENDING_PER_IP as u16 {
            assert!(p.note(at("7.7.7.7", port), "111", None, t0));
        }
        // The 33rd from the same network is not noted; a re-note of a known one is.
        assert!(!p.note(at("7.7.7.7", 999), "111", None, t0));
        assert!(p.get(at("7.7.7.7", 999), t0).is_none());
        assert!(p.note(at("7.7.7.7", 0), "111", None, t0));
        // Another network is not affected; IPv6 counts per /64.
        assert!(p.note(at("8.8.8.8", 1), "111", None, t0));
        for port in 0..PENDING_PER_IP as u16 {
            let a = SocketAddr::new(format!("2001:db8::{port:x}").parse().unwrap(), 1);
            assert!(p.note(a, "111", None, t0));
        }
        assert!(!p.note(at("2001:db8::ffff", 1), "111", None, t0));
        // An answered request frees its place; expired ones free theirs too.
        p.remove(at("7.7.7.7", 5));
        assert!(p.note(at("7.7.7.7", 999), "111", None, t0));
        assert!(!p.note(at("7.7.7.7", 1000), "111", None, t0));
        assert!(p.note(at("7.7.7.7", 1000), "111", None, t0 + ttl));
    }

    #[test]
    fn full_table_drops_the_oldest_not_everything() {
        let t0 = Instant::now();
        let mut r = RateLimiter::with_cap(1, Duration::from_secs(60), 3);
        assert!(r.hit(ip("1.0.0.1"), t0));
        assert!(r.hit(ip("1.0.0.2"), t0 + Duration::from_secs(1)));
        assert!(r.hit(ip("1.0.0.3"), t0 + Duration::from_secs(2)));
        // A fourth key evicts only the oldest; the others keep their spent budget.
        assert!(r.hit(ip("1.0.0.4"), t0 + Duration::from_secs(3)));
        assert!(!r.hit(ip("1.0.0.3"), t0 + Duration::from_secs(3)));
        assert!(!r.hit(ip("1.0.0.2"), t0 + Duration::from_secs(3)));
    }

    /// Y1: inserting into a full table costs O(1), not a scan of the table. The old code took
    /// about 2·10⁹ steps for this (minutes); the bound holds even in a debug build.
    #[test]
    fn full_tables_take_new_keys_fast() {
        let t0 = Instant::now();
        let started = Instant::now();
        let n = MAX_ENTRIES as u32 + 10_000;
        let mut r = RateLimiter::new(1, Duration::from_secs(60));
        for i in 0..n {
            r.hit(IpAddr::V4(std::net::Ipv4Addr::from(i)), t0);
        }
        assert_eq!(r.map.len(), MAX_ENTRIES);
        let mut p = PendingRelays::new(Duration::from_secs(30));
        for i in 0..n {
            let a = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::from(i)), 1);
            p.note(a, "111", None, t0);
        }
        assert_eq!(p.len(), MAX_ENTRIES);
        let mut u = UuidRegistry::new(Duration::from_secs(60));
        for i in 0..n {
            u.authorize(&format!("uuid-{i:08}"), t0);
        }
        assert_eq!(u.map.len(), MAX_ENTRIES);
        // The oldest went, the newest stayed.
        assert!(!u.consume("uuid-00000000", t0));
        assert!(u.consume(&format!("uuid-{:08}", n - 1), t0));
        let took = started.elapsed();
        assert!(took < Duration::from_secs(10), "full-table inserts too slow: {took:?}");
    }

    #[test]
    fn aged_map_skips_stale_order_and_stays_small() {
        let mut m = AgedMap::new(2);
        m.insert("a", 1);
        m.insert("b", 2);
        // "a" replaced: it is now the newest, so "b" goes first.
        m.insert("a", 3);
        m.insert("c", 4);
        assert_eq!(m.get(&"a"), Some(&3));
        assert!(m.get(&"b").is_none());
        // Removed and re-added keys are not evicted by a stale order entry; order stays bounded.
        let t0 = Instant::now();
        let mut u = UuidRegistry::with_cap(Duration::from_secs(60), 4);
        for i in 0..10_000 {
            let id = format!("uuid-{:08}", i % 3);
            u.authorize(&id, t0);
            assert!(u.consume(&id, t0));
            assert!(u.consume(&id, t0));
        }
        u.authorize("uuid-keep-0001", t0);
        for i in 0..3 {
            u.authorize(&format!("uuid-{i:08}"), t0);
        }
        assert!(u.consume("uuid-keep-0001", t0));
        assert!(u.map.order.len() <= 2 * u.map.len() + 65);
    }

    #[test]
    fn relay_uuid_rules() {
        let t0 = Instant::now();
        let u = "0b5b8b4e-6f0e-4c39-9a35-5d8f5c0e2a11";
        let pend = |uuid: Option<&str>| {
            let mut p = PendingRelays::new(Duration::from_secs(30));
            let a: SocketAddr = "9.9.9.9:1".parse().unwrap();
            p.note(a, "111111111", uuid, t0);
            p.get(a, t0).unwrap()
        };
        let host = [ip("::ffff:5.5.5.5")];
        // RequestRelay: uuid from the request, answer from the host's IP.
        assert_eq!(
            relay_uuid_for(&pend(Some(u)), ip("5.5.5.5"), &host, "", "", false),
            Ok(u.to_owned())
        );
        // Over WebSocket, never: the address may be a forged header.
        assert_eq!(
            relay_uuid_for(&pend(Some(u)), ip("5.5.5.5"), &host, "", "", true),
            Err("websocket_yaniti")
        );
        assert_eq!(
            relay_uuid_for(&pend(None), ip("5.5.5.5"), &host, u, "111111111", true),
            Err("websocket_yaniti")
        );
        // PunchHole: uuid from the answer.
        assert_eq!(
            relay_uuid_for(&pend(None), ip("5.5.5.5"), &host, u, "111111111", false),
            Ok(u.to_owned())
        );
        // Answer from somewhere else.
        assert!(relay_uuid_for(&pend(Some(u)), ip("6.6.6.6"), &host, "", "", false).is_err());
        // Answer for another id.
        assert!(relay_uuid_for(&pend(None), ip("5.5.5.5"), &host, u, "222", false).is_err());
        // Different uuid than requested.
        let other = "11111111-2222-3333-4444-555555555555";
        assert!(relay_uuid_for(&pend(Some(u)), ip("5.5.5.5"), &host, other, "", false).is_err());
        assert!(relay_uuid_for(&pend(None), ip("5.5.5.5"), &host, "", "", false).is_err());
        assert!(relay_uuid_for(&pend(None), ip("5.5.5.5"), &host, "a b c d e f", "", false).is_err());
    }

    #[test]
    fn uuid_registry_two_uses_and_ttl() {
        let t0 = Instant::now();
        let u = "0b5b8b4e-6f0e-4c39-9a35-5d8f5c0e2a11";
        let mut r = UuidRegistry::new(Duration::from_secs(60));
        assert!(!r.consume(u, t0));
        r.authorize(u, t0);
        assert!(r.consume(u, t0));
        assert!(r.consume(u, t0));
        assert!(!r.consume(u, t0));
        r.authorize(u, t0);
        assert!(!r.consume(u, t0 + Duration::from_secs(60)));
        r.authorize("bad uuid", t0);
        assert!(!r.consume("bad uuid", t0));
    }
}
