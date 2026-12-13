#![forbid(unsafe_code)]
#![deny(clippy::all)]

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use lru::LruCache;
use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_BUCKETS: usize = 16_384;

pub const HONEYPOT_TRAP_PATHS: &[&str] = &[
    "/admin",
    "/wp-login.php",
    "/.env",
    "/.git/config",
    "/metrics",
    "/debug",
    "/v1/users",
    "/v1/logs",
    "/v1/receipts",
    "/v1/identities",
    "/v1/ip-log",
];

const SCRAPE_PATHS: &[&str] = &[
    "/v1/gossip/peers",
    "/v1/models",
    "/v1/inference/models",
    "/v1/inference/quote",
    "/v1/inference/health",
    "/v1/capabilities",
    "/v1/inference/capabilities",
    "/v1/health",
];

const POW_NONCE_MAX_LEN: usize = 64;

#[derive(Debug, Clone)]
pub struct SentinelConfig {
    pub max_buckets: usize,
    pub window_seconds: u64,
    pub max_scrapes_per_window: usize,
    pub max_not_found_probes_per_window: usize,
    pub max_auth_failures_per_window: usize,
    pub ban_duration_seconds: u64,
    pub pow_difficulty_bits: u8,
    pub salt_rotation_seconds: u64,
    pub tor_safe_loopback: bool,
}

impl Default for SentinelConfig {
    fn default() -> Self {
        Self {
            max_buckets: DEFAULT_MAX_BUCKETS,
            window_seconds: 60,
            max_scrapes_per_window: 25,
            max_not_found_probes_per_window: 10,
            max_auth_failures_per_window: 5,
            ban_duration_seconds: 900,
            pow_difficulty_bits: 14,
            salt_rotation_seconds: 86_400,
            tor_safe_loopback: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelVerdict {
    pub allowed: bool,
    pub status_code: u16,
    pub error_code: String,
    pub reason: String,
    pub pow_challenge: String,
    pub pow_difficulty_bits: u8,
}

impl SentinelVerdict {
    fn allow() -> Self {
        Self {
            allowed: true,
            status_code: 200,
            ..Self::default()
        }
    }

    fn blocked(reason: &str) -> Self {
        Self {
            allowed: false,
            status_code: 403,
            error_code: "SPY_BOT_BLOCKED".to_string(),
            reason: reason.to_string(),
            ..Self::default()
        }
    }
}

fn meets_difficulty(digest: &[u8; 32], difficulty_bits: u8) -> bool {
    let mut remaining = usize::from(difficulty_bits);
    for &byte in digest.iter() {
        if remaining == 0 {
            return true;
        }
        let take = remaining.min(8);
        let mask = 0xFFu8 << (8 - take);
        if byte & mask != 0 {
            return false;
        }
        remaining -= take;
    }
    true
}

fn pow_digest(challenge: &str, nonce: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(challenge.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.as_bytes());
    *hasher.finalize().as_bytes()
}

pub fn solve_pow_challenge(challenge: &str, difficulty_bits: u8) -> String {
    // Cap the work factor so an absurd difficulty can never wedge a solver in
    // an effectively infinite loop.
    let bits = difficulty_bits.min(64);
    let mut nonce: u64 = 0;
    loop {
        let candidate = format!("{nonce:x}");
        if verify_pow_solution(challenge, &candidate, bits) {
            return candidate;
        }
        nonce = nonce.wrapping_add(1);
    }
}

pub fn verify_pow_solution(challenge: &str, nonce: &str, difficulty_bits: u8) -> bool {
    if challenge.is_empty() || nonce.is_empty() || nonce.len() > POW_NONCE_MAX_LEN {
        return false;
    }
    let digest = pow_digest(challenge, nonce);
    meets_difficulty(&digest, difficulty_bits)
}

#[derive(Debug, Clone, Default, Serialize)]
struct SentinelStats {
    honeypot_bans: u64,
    oracle_probe_bans: u64,
    scrape_bans: u64,
    auth_stuffing_bans: u64,
    pow_challenges_issued: u64,
    pow_challenges_passed: u64,
    blocked_requests: u64,
}

#[derive(Debug, Default)]
struct BucketState {
    scrapes: VecDeque<u64>,
    probes_404: VecDeque<u64>,
    auth_fails: VecDeque<u64>,
    banned_until: u64,
    challenge: Option<String>,
}

struct Inner {
    config: SentinelConfig,
    salt: [u8; 32],
    salt_created_at: u64,
    buckets: LruCache<String, BucketState>,
    stats: SentinelStats,
}

impl Inner {
    fn new(config: SentinelConfig) -> Self {
        let capacity = NonZeroUsize::new(config.max_buckets).unwrap_or(NonZeroUsize::MIN);
        let salt = fresh_salt();
        Self {
            config,
            salt,
            salt_created_at: unix_now(),
            buckets: LruCache::new(capacity),
            stats: SentinelStats::default(),
        }
    }

    fn maybe_rotate_salt(&mut self, now: u64) {
        let period = self.config.salt_rotation_seconds;
        if period > 0 && now.saturating_sub(self.salt_created_at) >= period {
            self.salt = fresh_salt();
            self.salt_created_at = now;
            self.buckets.clear();
        }
    }

    fn bucket_id(&self, client_source: &str) -> String {
        let key = bucket_key(client_source);
        let hash = blake3::keyed_hash(&self.salt, key.as_bytes());
        hex::encode(&hash.as_bytes()[..16])
    }
}

pub struct BoundedSentinel {
    inner: Mutex<Inner>,
}

impl BoundedSentinel {
    pub fn new(config: SentinelConfig) -> Self {
        Self {
            inner: Mutex::new(Inner::new(config)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn inspect_request(
        &self,
        client_source: &str,
        path: &str,
        pow_solution: &str,
        now: u64,
    ) -> SentinelVerdict {
        let mut guard = self.lock();
        let inner = &mut *guard;
        inner.maybe_rotate_salt(now);
        let bucket = inner.bucket_id(client_source);

        let Inner {
            config,
            buckets,
            stats,
            ..
        } = inner;
        let state = buckets.get_or_insert_mut(bucket, BucketState::default);

        if state.banned_until > now {
            stats.blocked_requests = stats.blocked_requests.saturating_add(1);
            return SentinelVerdict::blocked(
                "Automated probing or spying behavior detected; ephemeral peer bucket temporarily banned.",
            );
        }
        if state.banned_until != 0 {
            state.banned_until = 0;
        }

        let normalized = normalize_path(path);
        let loopback_safe = config.tor_safe_loopback && is_loopback_source(client_source);

        // Honeypot triage runs before any PoW clearance. A non-loopback source
        // that earned a scrape challenge must never launder a honeypot probe
        // by solving that challenge.
        if HONEYPOT_TRAP_PATHS.contains(&normalized.as_str()) && !loopback_safe {
            state.banned_until = now.saturating_add(config.ban_duration_seconds.max(1));
            state.scrapes.clear();
            stats.honeypot_bans = stats.honeypot_bans.saturating_add(1);
            stats.blocked_requests = stats.blocked_requests.saturating_add(1);
            return SentinelVerdict::blocked(
                "Access to non-protocol honeypot endpoint detected; peer banned.",
            );
        }

        // A pending PoW challenge is enforced on every path, not just the
        // honeypot and scrape endpoints, so loopback 404/auth challenges cannot
        // be sidestepped by hitting `/v1/manifests/*`, `/v1/chunks/*` or
        // `/v1/inference/completions`.
        if let Some(challenge) = state.challenge.clone() {
            if verify_pow_solution(&challenge, pow_solution, config.pow_difficulty_bits) {
                clear_pow_state(state, loopback_safe);
                stats.pow_challenges_passed = stats.pow_challenges_passed.saturating_add(1);
                return SentinelVerdict::allow();
            }
            let challenge_path = HONEYPOT_TRAP_PATHS.contains(&normalized.as_str())
                || SCRAPE_PATHS.contains(&normalized.as_str());
            if !challenge_path {
                stats.blocked_requests = stats.blocked_requests.saturating_add(1);
                return SentinelVerdict {
                    allowed: false,
                    status_code: 429,
                    error_code: "POW_CHALLENGE_REQUIRED".to_string(),
                    reason: "Solve the pending proof-of-work challenge to continue.".to_string(),
                    pow_challenge: challenge,
                    pow_difficulty_bits: config.pow_difficulty_bits,
                };
            }
        }

        if HONEYPOT_TRAP_PATHS.contains(&normalized.as_str()) {
            // Only loopback-safe sources reach this point (non-loopback
            // honeypot access was banned above).
            challenge_or_allow(state, stats, config, pow_solution, loopback_safe)
        } else if SCRAPE_PATHS.contains(&normalized.as_str()) {
            let limit = config.max_scrapes_per_window.max(1);
            prune(&mut state.scrapes, config.window_seconds, now);
            push_bounded(
                &mut state.scrapes,
                now,
                limit.saturating_mul(2).saturating_add(1),
            );
            if state.scrapes.len() > limit.saturating_mul(2) {
                if loopback_safe {
                    return challenge_or_allow(state, stats, config, pow_solution, loopback_safe);
                }
                state.banned_until = now.saturating_add(config.ban_duration_seconds.max(1));
                state.scrapes.clear();
                stats.scrape_bans = stats.scrape_bans.saturating_add(1);
                stats.blocked_requests = stats.blocked_requests.saturating_add(1);
                return SentinelVerdict::blocked(
                    "Excessive swarm metadata/PEX harvesting detected; peer banned.",
                );
            }
            if state.scrapes.len() > limit {
                return challenge_or_allow(state, stats, config, pow_solution, loopback_safe);
            }
            SentinelVerdict::allow()
        } else {
            SentinelVerdict::allow()
        }
    }

    pub fn record_not_found_probe(&self, client_source: &str, now: u64) -> bool {
        let mut guard = self.lock();
        let inner = &mut *guard;
        inner.maybe_rotate_salt(now);
        let bucket = inner.bucket_id(client_source);

        let Inner {
            config,
            buckets,
            stats,
            ..
        } = inner;
        let state = buckets.get_or_insert_mut(bucket, BucketState::default);
        let limit = config.max_not_found_probes_per_window.max(1);
        prune(&mut state.probes_404, config.window_seconds, now);
        push_bounded(
            &mut state.probes_404,
            now,
            limit.saturating_mul(2).saturating_add(1),
        );
        if state.probes_404.len() < limit {
            return false;
        }
        if config.tor_safe_loopback && is_loopback_source(client_source) {
            issue_challenge_if_absent(state, stats);
            return false;
        }
        state.banned_until = now.saturating_add(config.ban_duration_seconds.max(1));
        state.probes_404.clear();
        stats.oracle_probe_bans = stats.oracle_probe_bans.saturating_add(1);
        true
    }

    pub fn record_auth_failure(&self, client_source: &str, now: u64) -> bool {
        let mut guard = self.lock();
        let inner = &mut *guard;
        inner.maybe_rotate_salt(now);
        let bucket = inner.bucket_id(client_source);

        let Inner {
            config,
            buckets,
            stats,
            ..
        } = inner;
        let state = buckets.get_or_insert_mut(bucket, BucketState::default);
        let limit = config.max_auth_failures_per_window.max(1);
        prune(&mut state.auth_fails, config.window_seconds, now);
        push_bounded(
            &mut state.auth_fails,
            now,
            limit.saturating_mul(2).saturating_add(1),
        );
        if state.auth_fails.len() < limit {
            return false;
        }
        if config.tor_safe_loopback && is_loopback_source(client_source) {
            issue_challenge_if_absent(state, stats);
            return false;
        }
        state.banned_until = now.saturating_add(config.ban_duration_seconds.max(1));
        state.auth_fails.clear();
        stats.auth_stuffing_bans = stats.auth_stuffing_bans.saturating_add(1);
        true
    }

    pub fn summary(&self) -> serde_json::Value {
        let guard = self.lock();
        let inner = &*guard;
        let now = unix_now();
        let active_bans = inner
            .buckets
            .iter()
            .filter(|(_, state)| state.banned_until > now)
            .count();
        serde_json::json!({
            "active_buckets": inner.buckets.len(),
            "max_buckets": inner.config.max_buckets,
            "active_ephemeral_bans": active_bans,
            "stats": inner.stats,
            "zero_ip_persistence": true,
        })
    }
}

fn challenge_or_allow(
    state: &mut BucketState,
    stats: &mut SentinelStats,
    config: &SentinelConfig,
    pow_solution: &str,
    loopback_safe: bool,
) -> SentinelVerdict {
    if let Some(challenge) = state.challenge.as_deref() {
        if verify_pow_solution(challenge, pow_solution, config.pow_difficulty_bits) {
            clear_pow_state(state, loopback_safe);
            stats.pow_challenges_passed = stats.pow_challenges_passed.saturating_add(1);
            return SentinelVerdict::allow();
        }
    }
    issue_challenge_if_absent(state, stats);
    let challenge = state.challenge.clone().unwrap_or_default();
    SentinelVerdict {
        allowed: false,
        status_code: 429,
        error_code: "POW_CHALLENGE_REQUIRED".to_string(),
        reason: "Unusual discovery rate; solve lightweight PoW challenge to continue.".to_string(),
        pow_challenge: challenge,
        pow_difficulty_bits: config.pow_difficulty_bits,
    }
}

/// Clear a solved PoW lock without laundering other abuse evidence.
///
/// A non-loopback source that solves a challenge only earned back its scrape
/// budget: pending 404-probe and auth-failure counts must survive so a solved
/// challenge can never wipe an imminent ban. Loopback Tor-safe sources share
/// exit circuits, so they may clear their pending counters entirely to let
/// unrelated users behind the same circuit recover.
fn clear_pow_state(state: &mut BucketState, loopback_safe: bool) {
    state.challenge = None;
    state.scrapes.clear();
    if loopback_safe {
        state.probes_404.clear();
        state.auth_fails.clear();
    }
}

fn issue_challenge_if_absent(state: &mut BucketState, stats: &mut SentinelStats) {
    if state.challenge.is_none() {
        state.challenge = Some(new_challenge());
        stats.pow_challenges_issued = stats.pow_challenges_issued.saturating_add(1);
    }
}

fn prune(queue: &mut VecDeque<u64>, window_seconds: u64, now: u64) {
    let cutoff = now.saturating_sub(window_seconds);
    while let Some(&stamp) = queue.front() {
        if stamp >= cutoff {
            break;
        }
        queue.pop_front();
    }
}

/// Push a timestamp while keeping the queue at `capacity` entries or fewer, so
/// memory per bucket stays strictly O(1) no matter how hard a source floods.
fn push_bounded(queue: &mut VecDeque<u64>, stamp: u64, capacity: usize) {
    queue.push_back(stamp);
    while queue.len() > capacity {
        queue.pop_front();
    }
}

fn normalize_path(path: &str) -> String {
    let end = path.find(['?', '#']).unwrap_or(path.len());
    let mut normalized = path[..end].to_ascii_lowercase();
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    if normalized.is_empty() {
        "/".to_string()
    } else {
        normalized
    }
}

/// The host portion of a `host` or `host:port` / `[v6]` / `[v6]:port` source.
fn source_host(source: &str) -> &str {
    let raw = source.trim();
    match raw.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(head, _)| head),
        None => raw,
    }
}

/// Parse a client source into an IP address, tolerating `host:port` and
/// bracketed IPv6 forms.
fn parse_source_ip(source: &str) -> Option<std::net::IpAddr> {
    let raw = source.trim();
    if let Ok(ip) = source_host(raw).parse::<std::net::IpAddr>() {
        return Some(ip);
    }
    if let Some((head, port)) = raw.rsplit_once(':') {
        let port_is_numeric = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
        if !head.is_empty() && port_is_numeric {
            return head.parse::<std::net::IpAddr>().ok();
        }
    }
    None
}

fn ip_is_loopback(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_loopback_source(source: &str) -> bool {
    let raw = source.trim();
    if source_host(raw).eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Some(ip) = parse_source_ip(raw) {
        return ip_is_loopback(ip);
    }
    false
}

/// Normalize a client source before it is keyed into the bounded LRU.
///
/// Non-loopback IPv6 sources are folded to their `/64` prefix so a single
/// allocation (18 quintillion addresses) cannot mint unlimited buckets, dodge
/// per-window limits or flush the whole 16,384-bucket table. Loopback sources
/// stay exact so distinct Tor-safe local users keep distinct budgets.
fn bucket_key(client_source: &str) -> String {
    let raw = client_source.trim();
    if is_loopback_source(raw) {
        return raw.to_owned();
    }
    if let Some(std::net::IpAddr::V6(v6)) = parse_source_ip(raw) {
        let segments = v6.segments();
        return format!(
            "[{:x}:{:x}:{:x}:{:x}::/64]",
            segments[0], segments[1], segments[2], segments[3]
        );
    }
    raw.to_owned()
}

fn fresh_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}

fn new_challenge() -> String {
    let mut bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("hfpow:{}", hex::encode(bytes))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with_max(max_buckets: usize) -> SentinelConfig {
        SentinelConfig {
            max_buckets,
            ..SentinelConfig::default()
        }
    }

    #[test]
    fn default_max_buckets_is_sixteen_thousand() {
        assert_eq!(DEFAULT_MAX_BUCKETS, 16_384);
        assert_eq!(SentinelConfig::default().max_buckets, DEFAULT_MAX_BUCKETS);
    }

    #[test]
    fn memory_is_bounded_by_max_buckets() {
        let max = 16;
        let sentinel = BoundedSentinel::new(config_with_max(max));
        for i in 0..(max * 3) {
            let source = format!("198.51.100.{i}");
            let verdict = sentinel.inspect_request(&source, "/v1/manifests/abc", "", 1_000);
            assert!(verdict.allowed);
        }
        let summary = sentinel.summary();
        let active = summary["active_buckets"].as_u64().unwrap_or(u64::MAX);
        assert!(
            active <= max as u64,
            "active buckets {active} exceeded {max}"
        );
        assert!(active > 0);
        assert_eq!(summary["zero_ip_persistence"], true);
    }

    #[test]
    fn raw_sources_never_appear_in_summary() {
        let sentinel = BoundedSentinel::new(config_with_max(8));
        assert!(
            sentinel
                .inspect_request("203.0.113.99", "/v1/manifests/abc", "", 10)
                .allowed
        );
        let blob = sentinel.summary().to_string();
        assert!(!blob.contains("203.0.113.99"));
    }

    #[test]
    fn honeypot_trap_bans_and_expires() {
        let config = SentinelConfig::default();
        let ban = config.ban_duration_seconds;
        let sentinel = BoundedSentinel::new(config);
        let source = "203.0.113.7";

        let verdict = sentinel.inspect_request(source, "/.env", "", 1_000);
        assert!(!verdict.allowed);
        assert_eq!(verdict.status_code, 403);
        assert_eq!(verdict.error_code, "SPY_BOT_BLOCKED");

        let blocked = sentinel.inspect_request(source, "/v1/manifests/abc", "", 1_001);
        assert!(!blocked.allowed);

        let after = sentinel.inspect_request(source, "/v1/manifests/abc", "", 1_000 + ban + 1);
        assert!(after.allowed);
    }

    #[test]
    fn honeypot_normalizes_case_and_slashes() {
        let sentinel = BoundedSentinel::new(config_with_max(8));
        let verdict = sentinel.inspect_request("203.0.113.8", "/ADMIN/", "", 50);
        assert!(!verdict.allowed);
        assert_eq!(verdict.status_code, 403);
    }

    #[test]
    fn tor_safe_loopback_honeypot_gets_pow_instead_of_ban() {
        let sentinel = BoundedSentinel::new(config_with_max(8));
        let source = "127.0.0.1";

        let challenge = sentinel.inspect_request(source, "/admin", "", 5_000);
        assert!(!challenge.allowed);
        assert_eq!(challenge.status_code, 429);
        assert_eq!(challenge.error_code, "POW_CHALLENGE_REQUIRED");
        assert!(!challenge.pow_challenge.is_empty());

        let nonce = solve_pow_challenge(&challenge.pow_challenge, challenge.pow_difficulty_bits);
        let passed = sentinel.inspect_request(source, "/admin", &nonce, 5_001);
        assert!(passed.allowed);
    }

    #[test]
    fn tor_safe_loopback_does_not_ban_other_loopback_users() {
        let sentinel = BoundedSentinel::new(config_with_max(8));
        let challenge = sentinel.inspect_request("127.0.0.1", "/.git/config", "", 7_000);
        assert_eq!(challenge.status_code, 429);

        // Same bucket receives a recoverable PoW challenge (429), never a hard ban (403).
        let same_bucket = sentinel.inspect_request("127.0.0.1", "/v1/manifests/abc", "", 7_001);
        assert_eq!(same_bucket.status_code, 429);
        assert_eq!(same_bucket.error_code, "POW_CHALLENGE_REQUIRED");

        // Other loopback buckets are unaffected.
        for i in 2..=5u8 {
            let source = format!("127.0.0.{i}");
            let verdict = sentinel.inspect_request(&source, "/v1/manifests/abc", "", 7_001);
            assert!(verdict.allowed, "loopback {source} was wrongly blocked");
        }
        let ipv6 = sentinel.inspect_request("::1", "/v1/manifests/abc", "", 7_002);
        assert!(ipv6.allowed);
    }

    #[test]
    fn loopback_hard_ban_when_tor_safe_disabled() {
        let config = SentinelConfig {
            tor_safe_loopback: false,
            ..SentinelConfig::default()
        };
        let sentinel = BoundedSentinel::new(config);
        let verdict = sentinel.inspect_request("127.0.0.1", "/admin", "", 100);
        assert!(!verdict.allowed);
        assert_eq!(verdict.status_code, 403);
    }

    #[test]
    fn pow_round_trip_and_rejections() {
        let challenge = "isidore-pow-test";
        let bits = 10;
        let nonce = solve_pow_challenge(challenge, bits);
        assert!(verify_pow_solution(challenge, &nonce, bits));
        assert!(verify_pow_solution(challenge, &nonce, 0));
        assert!(!verify_pow_solution("", &nonce, bits));
        assert!(!verify_pow_solution(challenge, "", bits));
        assert!(!verify_pow_solution(challenge, &"a".repeat(65), bits));
        assert!(!verify_pow_solution(challenge, &nonce, 255));
    }

    #[test]
    fn pow_does_not_overflow_at_extreme_difficulty() {
        assert!(!verify_pow_solution("challenge", "nonce", u8::MAX));
    }

    #[test]
    fn scrape_flood_gets_challenge_then_ban() {
        let config = SentinelConfig {
            max_scrapes_per_window: 3,
            ..SentinelConfig::default()
        };
        let sentinel = BoundedSentinel::new(config);
        let source = "198.51.100.23";

        let mut last = sentinel.inspect_request(source, "/v1/gossip/peers", "", 400);
        for _ in 0..3 {
            last = sentinel.inspect_request(source, "/v1/gossip/peers", "", 400);
            if !last.allowed {
                break;
            }
        }
        assert!(!last.allowed);
        assert_eq!(last.error_code, "POW_CHALLENGE_REQUIRED");

        for _ in 0..10 {
            last = sentinel.inspect_request(source, "/v1/gossip/peers", "", 400);
        }
        assert!(!last.allowed);
        assert_eq!(last.status_code, 403);
        assert_eq!(last.error_code, "SPY_BOT_BLOCKED");
    }

    #[test]
    fn scrape_paths_cover_gossip_and_capability_endpoints() {
        let config = SentinelConfig {
            max_scrapes_per_window: 1,
            ..SentinelConfig::default()
        };
        for path in [
            "/v1/gossip/peers",
            "/v1/inference/health",
            "/v1/capabilities",
            "/v1/inference/capabilities",
        ] {
            let sentinel = BoundedSentinel::new(config.clone());
            let source = "198.51.100.24";
            assert!(
                sentinel.inspect_request(source, path, "", 500).allowed,
                "{path} first request"
            );
            let limited = sentinel.inspect_request(source, path, "", 500);
            assert!(!limited.allowed, "{path} must be a scrape path");
            assert_eq!(limited.error_code, "POW_CHALLENGE_REQUIRED");
        }

        let sentinel = BoundedSentinel::new(config);
        for _ in 0..5 {
            assert!(
                sentinel
                    .inspect_request("198.51.100.25", "/v1/peers", "", 600)
                    .allowed,
                "/v1/peers is not a scrape path anymore"
            );
        }
    }

    #[test]
    fn non_loopback_cannot_launder_honeypot_probe_with_scrape_pow() {
        let config = SentinelConfig {
            max_scrapes_per_window: 1,
            ..SentinelConfig::default()
        };
        let sentinel = BoundedSentinel::new(config);
        let source = "198.51.100.44";

        assert!(
            sentinel
                .inspect_request(source, "/v1/gossip/peers", "", 700)
                .allowed
        );
        let challenge = sentinel.inspect_request(source, "/v1/gossip/peers", "", 701);
        assert_eq!(challenge.status_code, 429);
        assert_eq!(challenge.error_code, "POW_CHALLENGE_REQUIRED");

        let nonce = solve_pow_challenge(&challenge.pow_challenge, challenge.pow_difficulty_bits);
        let verdict = sentinel.inspect_request(source, "/.env", &nonce, 702);
        assert!(!verdict.allowed);
        assert_eq!(verdict.status_code, 403);
        assert_eq!(verdict.error_code, "SPY_BOT_BLOCKED");

        let after = sentinel.inspect_request(source, "/v1/manifests/abc", &nonce, 703);
        assert!(!after.allowed);
        assert_eq!(after.status_code, 403);
    }

    #[test]
    fn non_loopback_pow_clears_only_scrapes_not_auth_or_probe_evidence() {
        let config = SentinelConfig {
            max_scrapes_per_window: 1,
            max_auth_failures_per_window: 2,
            max_not_found_probes_per_window: 2,
            ..SentinelConfig::default()
        };
        let sentinel = BoundedSentinel::new(config);
        let source = "198.51.100.45";
        let now = 800;

        assert!(!sentinel.record_auth_failure(source, now));
        assert!(!sentinel.record_not_found_probe(source, now));

        assert!(
            sentinel
                .inspect_request(source, "/v1/gossip/peers", "", now)
                .allowed
        );
        let challenge = sentinel.inspect_request(source, "/v1/gossip/peers", "", now + 1);
        assert_eq!(challenge.error_code, "POW_CHALLENGE_REQUIRED");
        let nonce = solve_pow_challenge(&challenge.pow_challenge, challenge.pow_difficulty_bits);
        assert!(
            sentinel
                .inspect_request(source, "/v1/gossip/peers", &nonce, now + 2)
                .allowed,
            "solved PoW must clear the scrape challenge"
        );

        // The retained auth/probe evidence must ban this non-loopback source
        // on the next failure; a solved scrape PoW must not launder it.
        assert!(sentinel.record_auth_failure(source, now + 3));
        assert!(sentinel.record_not_found_probe(source, now + 4));
    }

    #[test]
    fn ipv4_mapped_loopback_is_treated_as_loopback() {
        assert!(is_loopback_source("::ffff:127.0.0.1"));
        assert!(is_loopback_source("[::ffff:127.0.0.1]:1234"));
        assert!(!is_loopback_source("::ffff:8.8.8.8"));

        let sentinel = BoundedSentinel::new(config_with_max(8));
        let verdict = sentinel.inspect_request("::ffff:127.0.0.1", "/admin", "", 9_000);
        assert_eq!(verdict.status_code, 429);
        assert_eq!(verdict.error_code, "POW_CHALLENGE_REQUIRED");
    }

    #[test]
    fn non_loopback_ipv6_sources_share_a_slash_64_bucket() {
        let sentinel = BoundedSentinel::new(config_with_max(64));
        for source in [
            "2001:db8:0:7::1",
            "2001:db8:0:7::2",
            "2001:db8:0:7:ffff::3",
            "[2001:db8:0:7::4]:443",
        ] {
            assert!(
                sentinel
                    .inspect_request(source, "/v1/manifests/abc", "", 100)
                    .allowed,
                "{source}"
            );
        }
        assert_eq!(sentinel.summary()["active_buckets"], 1);

        assert!(
            sentinel
                .inspect_request("2001:db8:0:8::1", "/v1/manifests/abc", "", 100)
                .allowed
        );
        assert_eq!(sentinel.summary()["active_buckets"], 2);
    }

    #[test]
    fn single_slash_64_allocation_cannot_flush_the_bucket_table() {
        let config = SentinelConfig {
            max_buckets: 8,
            max_scrapes_per_window: 2,
            ..SentinelConfig::default()
        };
        let sentinel = BoundedSentinel::new(config);

        let mut blocked = false;
        for host in 0..40u16 {
            let source = format!("2001:db8:4:9::{host:x}");
            if !sentinel
                .inspect_request(&source, "/v1/gossip/peers", "", 1_000)
                .allowed
            {
                blocked = true;
            }
        }
        assert!(blocked, "flooding one /64 must trip the per-bucket limiter");
        assert!(
            sentinel.summary()["active_buckets"]
                .as_u64()
                .unwrap_or(u64::MAX)
                <= 2,
            "one /64 allocation must not mint 40 buckets"
        );
    }

    #[test]
    fn not_found_oracle_probing_is_banned() {
        let config = SentinelConfig::default();
        let threshold = config.max_not_found_probes_per_window;
        let sentinel = BoundedSentinel::new(config);
        let source = "203.0.113.50";

        let mut banned = false;
        for _ in 0..threshold {
            banned = sentinel.record_not_found_probe(source, 900);
        }
        assert!(banned);

        let verdict = sentinel.inspect_request(source, "/v1/manifests/missing", "", 901);
        assert!(!verdict.allowed);
        assert_eq!(verdict.status_code, 403);
    }

    #[test]
    fn auth_stuffing_is_banned() {
        let config = SentinelConfig::default();
        let threshold = config.max_auth_failures_per_window;
        let sentinel = BoundedSentinel::new(config);
        let source = "198.51.100.77";

        let mut banned = false;
        for _ in 0..threshold {
            banned = sentinel.record_auth_failure(source, 1_500);
        }
        assert!(banned);

        let verdict = sentinel.inspect_request(source, "/v1/manifests/abc", "", 1_501);
        assert!(!verdict.allowed);
    }

    #[test]
    fn loopback_oracle_probing_never_hard_bans() {
        let config = SentinelConfig::default();
        let sentinel = BoundedSentinel::new(config);
        let source = "127.0.0.1";

        for _ in 0..50 {
            assert!(!sentinel.record_not_found_probe(source, 2_000));
        }
        // Loopback oracle probing requires PoW (429) on normal routes instead of hard-banning (403).
        let verdict = sentinel.inspect_request(source, "/v1/manifests/abc", "", 2_001);
        assert!(!verdict.allowed);
        assert_eq!(verdict.status_code, 429);
        assert_eq!(verdict.error_code, "POW_CHALLENGE_REQUIRED");
        let nonce = solve_pow_challenge(&verdict.pow_challenge, verdict.pow_difficulty_bits);
        assert!(
            sentinel
                .inspect_request(source, "/v1/manifests/abc", &nonce, 2_002)
                .allowed
        );
        assert!(
            sentinel.summary()["active_ephemeral_bans"]
                .as_u64()
                .unwrap_or(u64::MAX)
                == 0
        );
    }

    #[test]
    fn salt_rotation_clears_buckets() {
        let config = SentinelConfig {
            salt_rotation_seconds: 10,
            ..SentinelConfig::default()
        };
        let sentinel = BoundedSentinel::new(config);
        assert!(
            sentinel
                .inspect_request("203.0.113.60", "/v1/manifests/abc", "", 1_000)
                .allowed
        );
        assert_eq!(sentinel.summary()["active_buckets"], 1);
        assert!(
            sentinel
                .inspect_request("203.0.113.60", "/v1/manifests/abc", "", 1_011)
                .allowed
        );
        assert_eq!(sentinel.summary()["active_buckets"], 1);
    }

    #[test]
    fn loopback_pow_is_enforced_on_completion_manifest_and_chunk_paths() {
        let config = SentinelConfig {
            max_not_found_probes_per_window: 3,
            ..SentinelConfig::default()
        };
        let sentinel = BoundedSentinel::new(config);
        let source = "127.0.0.1";
        let now = 10_000;

        for _ in 0..3 {
            assert!(!sentinel.record_not_found_probe(source, now));
        }

        for path in [
            "/v1/inference/completions",
            "/v1/manifests/abc",
            "/v1/chunks/abc",
        ] {
            let blocked = sentinel.inspect_request(source, path, "", now + 1);
            assert!(
                !blocked.allowed,
                "{path} bypassed the pending PoW challenge"
            );
            assert_eq!(blocked.status_code, 429);
            assert_eq!(blocked.error_code, "POW_CHALLENGE_REQUIRED");
            assert!(!blocked.pow_challenge.is_empty());
        }

        let challenge = sentinel.inspect_request(source, "/v1/inference/completions", "", now + 2);
        let nonce = solve_pow_challenge(&challenge.pow_challenge, challenge.pow_difficulty_bits);
        let passed = sentinel.inspect_request(source, "/v1/inference/completions", &nonce, now + 3);
        assert!(
            passed.allowed,
            "valid PoW solution must clear the challenge"
        );
    }

    #[test]
    fn loopback_auth_pow_is_enforced_on_completion_path() {
        let config = SentinelConfig {
            max_auth_failures_per_window: 2,
            ..SentinelConfig::default()
        };
        let sentinel = BoundedSentinel::new(config);
        let source = "::1";
        let now = 20_000;

        for _ in 0..2 {
            assert!(!sentinel.record_auth_failure(source, now));
        }

        let blocked = sentinel.inspect_request(source, "/v1/inference/completions", "", now + 1);
        assert!(!blocked.allowed);
        assert_eq!(blocked.error_code, "POW_CHALLENGE_REQUIRED");

        let nonce = solve_pow_challenge(&blocked.pow_challenge, blocked.pow_difficulty_bits);
        let passed = sentinel.inspect_request(source, "/v1/inference/completions", &nonce, now + 2);
        assert!(passed.allowed);
    }

    #[test]
    fn quote_flood_is_rate_limited_as_a_scrape_path() {
        let config = SentinelConfig {
            max_scrapes_per_window: 2,
            ..SentinelConfig::default()
        };
        let sentinel = BoundedSentinel::new(config);
        let source = "198.51.100.90";

        let mut last = sentinel.inspect_request(source, "/v1/inference/quote", "", 30_000);
        for _ in 0..3 {
            last = sentinel.inspect_request(source, "/v1/inference/quote", "", 30_000);
        }
        assert!(!last.allowed);
        assert_eq!(last.error_code, "POW_CHALLENGE_REQUIRED");
    }

    #[test]
    fn bucket_queues_stay_bounded_under_flood() {
        let config = SentinelConfig {
            max_not_found_probes_per_window: 2,
            max_auth_failures_per_window: 2,
            max_scrapes_per_window: 2,
            ..SentinelConfig::default()
        };
        let sentinel = BoundedSentinel::new(config);
        let source = "127.0.0.1";

        for _ in 0..100 {
            assert!(!sentinel.record_not_found_probe(source, 40_000));
            assert!(!sentinel.record_auth_failure(source, 40_000));
            let _ = sentinel.inspect_request(source, "/v1/inference/quote", "", 40_000);
        }

        let guard = sentinel.lock();
        let bucket_id = guard.bucket_id(source);
        let state = guard.buckets.peek(&bucket_id).expect("bucket exists");
        assert!(
            state.probes_404.len() <= 2 * 2 + 1,
            "probes_404 grew to {}",
            state.probes_404.len()
        );
        assert!(
            state.auth_fails.len() <= 2 * 2 + 1,
            "auth_fails grew to {}",
            state.auth_fails.len()
        );
        assert!(
            state.scrapes.len() <= 2 * 2 + 1,
            "scrapes grew to {}",
            state.scrapes.len()
        );
        assert!(state.challenge.is_some());
    }

    #[test]
    fn summary_counts_only_live_bans() {
        let sentinel = BoundedSentinel::new(SentinelConfig::default());

        // A ban recorded on a long-past virtual clock is already expired and
        // must not be counted as active against the real wall clock.
        let expired = sentinel.inspect_request("203.0.113.77", "/.env", "", 1_000);
        assert_eq!(expired.status_code, 403);
        assert_eq!(sentinel.summary()["active_ephemeral_bans"], 0);

        // A ban issued now is live and must be counted.
        let now = unix_now();
        let live = sentinel.inspect_request("203.0.113.78", "/.env", "", now);
        assert_eq!(live.status_code, 403);
        assert_eq!(sentinel.summary()["active_ephemeral_bans"], 1);
    }
}
