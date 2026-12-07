//! Sense Remote: small in-memory tables, pure (the caller passes `now`).
//! - `RateLimiter`: `OnlineRequest` per source network (SR-3).
//! - `PendingRelays`: hbbs remembers which allowed request a relay answer belongs to (K6).
//! - `UuidRegistry`: hbbr's list of relay uuids hbbs authorized (K6).

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

/// Hard cap for every table: a flood can evict old entries, never grow memory without bound.
pub const MAX_ENTRIES: usize = 100_000;

/// Makes room for one entry: drops expired entries, then the oldest ones (never the whole table).
fn make_room<K: Clone + Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    cap: usize,
    at: impl Fn(&V) -> Instant,
    alive: impl Fn(&V) -> bool,
) {
    if map.len() < cap {
        return;
    }
    map.retain(|_, v| alive(v));
    while map.len() >= cap {
        let Some(oldest) = map.iter().min_by_key(|(_, v)| at(v)).map(|(k, _)| k.clone()) else {
            return;
        };
        map.remove(&oldest);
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
    cap: usize,
    map: HashMap<IpAddr, (Instant, u32)>,
}

impl RateLimiter {
    pub fn new(limit: u32, window: Duration) -> Self {
        Self::with_cap(limit, window, MAX_ENTRIES)
    }

    pub fn with_cap(limit: u32, window: Duration, cap: usize) -> Self {
        Self {
            limit,
            window,
            cap: cap.max(1),
            map: HashMap::new(),
        }
    }

    /// Counts one request; false when the key is over its limit in the current window.
    pub fn hit(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = ip_key(ip);
        if !self.map.contains_key(&key) {
            let window = self.window;
            make_room(&mut self.map, self.cap, |v| v.0, |v| now.duration_since(v.0) < window);
        }
        let e = self.map.entry(key).or_insert((now, 0));
        if now.duration_since(e.0) >= self.window {
            *e = (now, 0);
        }
        e.1 = e.1.saturating_add(1);
        e.1 <= self.limit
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

pub struct PendingRelays {
    ttl: Duration,
    map: HashMap<SocketAddr, PendingRelay>,
}

impl PendingRelays {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            map: HashMap::new(),
        }
    }

    pub fn note(&mut self, from: SocketAddr, target: &str, uuid: Option<&str>, now: Instant) {
        if !self.map.contains_key(&from) {
            let ttl = self.ttl;
            make_room(&mut self.map, MAX_ENTRIES, |p| p.at, |p| now.duration_since(p.at) < ttl);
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
) -> Result<String, &'static str> {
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
    map: HashMap<String, (Instant, u8)>,
}

pub const USES_PER_UUID: u8 = 2;

impl UuidRegistry {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            map: HashMap::new(),
        }
    }

    pub fn authorize(&mut self, uuid: &str, now: Instant) {
        if !is_relay_uuid(uuid) {
            return;
        }
        if !self.map.contains_key(uuid) {
            let ttl = self.ttl;
            make_room(&mut self.map, MAX_ENTRIES, |v| v.0, |v| now.duration_since(v.0) < ttl);
        }
        self.map.insert(uuid.to_owned(), (now, USES_PER_UUID));
    }

    /// Uses one of the uuid's openings; false when unknown, expired or used up.
    pub fn consume(&mut self, uuid: &str, now: Instant) -> bool {
        let Some((at, left)) = self.map.get_mut(uuid) else {
            return false;
        };
        if now.duration_since(*at) >= self.ttl || *left == 0 {
            self.map.remove(uuid);
            return false;
        }
        *left -= 1;
        if *left == 0 {
            self.map.remove(uuid);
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
            relay_uuid_for(&pend(Some(u)), ip("5.5.5.5"), &host, "", ""),
            Ok(u.to_owned())
        );
        // PunchHole: uuid from the answer.
        assert_eq!(
            relay_uuid_for(&pend(None), ip("5.5.5.5"), &host, u, "111111111"),
            Ok(u.to_owned())
        );
        // Answer from somewhere else.
        assert!(relay_uuid_for(&pend(Some(u)), ip("6.6.6.6"), &host, "", "").is_err());
        // Answer for another id.
        assert!(relay_uuid_for(&pend(None), ip("5.5.5.5"), &host, u, "222").is_err());
        // Different uuid than requested.
        let other = "11111111-2222-3333-4444-555555555555";
        assert!(relay_uuid_for(&pend(Some(u)), ip("5.5.5.5"), &host, other, "").is_err());
        assert!(relay_uuid_for(&pend(None), ip("5.5.5.5"), &host, "", "").is_err());
        assert!(relay_uuid_for(&pend(None), ip("5.5.5.5"), &host, "a b c d e f", "").is_err());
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
