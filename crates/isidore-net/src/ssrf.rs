#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! DNS-rebinding-proof SSRF protection.
//!
//! Outbound peer connections are guarded in two layers:
//!
//! 1. [`validate_peer_url`] statically vets an advertised peer URL (scheme,
//!    credentials, query/fragment, metadata hostnames, IP literals and
//!    decimal/hex/octal obfuscation).
//! 2. [`connect_tcp_ssrf_safe`] resolves the host **once**, validates every
//!    resolved address, and then connects only to those exact
//!    [`SocketAddr`]s. The hostname is never handed back to the resolver,
//!    which closes the v2 DNS-rebinding hole.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout as tokio_timeout;
use url::Url;

/// Network layer errors shared by the SSRF guard, the TLS transport and peer
/// gossip.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// SSRF policy violation.
    #[error("{0}")]
    Ssrf(String),
    /// TLS/TCP transport failure.
    #[error("{0}")]
    Transport(String),
    /// Signed peer gossip failure.
    #[error("{0}")]
    Gossip(String),
}

/// Cloud metadata hostnames and addresses that are always rejected, even
/// when the caller opted into private networking.
const METADATA_HOSTNAMES: &[&str] = &[
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
];

/// IPv4 cloud metadata endpoints, always rejected.
const METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(100, 100, 100, 200),
];

/// AWS Nitro Enclaves / EC2 IPv6 metadata endpoint, always rejected.
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

fn err_ssrf(message: impl Into<String>) -> NetError {
    NetError::Ssrf(message.into())
}

fn err_transport(message: impl Into<String>) -> NetError {
    NetError::Transport(message.into())
}

/// Validate an advertised peer URL before it is ever dialed.
///
/// Allows only `http` and `https`, rejects embedded credentials, query
/// strings, fragments, cloud metadata hostnames, obfuscated numeric IP
/// literals, `localhost`/`*.localhost` names, and any IP literal that is
/// forbidden for public peers (loopback, RFC 1918, CGNAT, ULA, link-local,
/// unspecified, documentation, multicast, broadcast and IPv4-mapped, NAT64,
/// 6to4, Teredo and IPv4-translated equivalents thereof). `.onion` v3
/// hostnames are allowed because they are only reachable through the
/// SOCKS5h connector.
///
/// Rejecting `localhost` matters even though no local resolution happens: a
/// forwarded `CONNECT localhost:<port>` is resolved by the SOCKS5h proxy, so a
/// peer-supplied name could otherwise reach the proxy's own loopback.
///
/// Returns the normalized URL on success.
pub fn validate_peer_url(raw: &str) -> Result<String, NetError> {
    validate_http_target_url(raw, false).map(|url| url.to_string())
}

/// Validate an arbitrary outbound HTTP(S) target before it is dialed.
///
/// This is the shared guard for outbound HTTP(S) endpoints that are not peer
/// URLs (for example an EVM JSON-RPC endpoint, which may carry a path). It
/// enforces the same scheme, credential, control-character, query, fragment,
/// obfuscated-literal and forbidden-address rules as [`validate_peer_url`],
/// with two differences:
///
/// * `localhost`/`*.localhost` names are allowed only when `allow_private` is
///   set.
/// * plain IP literals are always checked with [`is_forbidden_ip`] using the
///   caller's `allow_private` policy. HTTP clients such as `hyper-util` skip
///   the DNS resolver entirely for literal addresses, so a resolver-based
///   guard alone never sees them.
///
/// Cloud metadata hostnames and addresses are rejected unconditionally, even
/// when `allow_private` is set.
pub fn validate_http_target_url(raw: &str, allow_private: bool) -> Result<Url, NetError> {
    let candidate = raw.trim();
    if candidate.is_empty() {
        return Err(err_ssrf("URL is empty"));
    }
    if candidate.chars().any(char::is_control) {
        return Err(err_ssrf("URL contains control characters"));
    }

    // Inspect the raw authority before `url` normalizes numeric hosts, so
    // decimal/hex/octal forms such as `0x7f.1` cannot slip through.
    let authority = raw_authority(candidate).ok_or_else(|| err_ssrf("URL has no authority"))?;
    if authority.contains('@') {
        return Err(err_ssrf("URL must not embed credentials"));
    }
    let raw_host = raw_authority_host(authority).ok_or_else(|| err_ssrf("URL has no host"))?;

    let url = Url::parse(candidate).map_err(|e| err_ssrf(format!("invalid URL: {e}")))?;

    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err(err_ssrf(format!(
            "URL scheme must be http or https, got {scheme}"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(err_ssrf("URL must not embed credentials"));
    }
    if url.query().is_some() {
        return Err(err_ssrf("URL must not contain a query string"));
    }
    if url.fragment().is_some() {
        return Err(err_ssrf("URL must not contain a fragment"));
    }

    let host = url.host_str().ok_or_else(|| err_ssrf("URL has no host"))?;
    let normalized_host = host.trim_end_matches('.').to_ascii_lowercase();
    if METADATA_HOSTNAMES.contains(&normalized_host.as_str()) {
        return Err(err_ssrf(format!(
            "host is a cloud metadata endpoint: {host}"
        )));
    }
    if is_obfuscated_numeric_host(raw_host) {
        return Err(err_ssrf(format!(
            "host uses an obfuscated numeric IP literal: {raw_host}"
        )));
    }
    if !allow_private && is_localhost_name(&normalized_host) {
        return Err(err_ssrf(format!("host is a loopback-only name: {host}")));
    }

    match url.host() {
        Some(url::Host::Ipv4(v4)) => {
            if is_forbidden_ip(IpAddr::V4(v4), allow_private) {
                return Err(err_ssrf(format!("host IP is forbidden: {v4}")));
            }
        }
        Some(url::Host::Ipv6(v6)) => {
            if is_forbidden_ip(IpAddr::V6(v6), allow_private) {
                return Err(err_ssrf(format!("host IP is forbidden: {v6}")));
            }
        }
        Some(url::Host::Domain(_)) => {}
        None => return Err(err_ssrf("URL has no host")),
    }

    Ok(url)
}

/// Whether a normalized (lowercase, trailing-dot-stripped) host is
/// `localhost` or a `*.localhost` name.
fn is_localhost_name(normalized_host: &str) -> bool {
    normalized_host == "localhost" || normalized_host.ends_with(".localhost")
}

/// Whether `ip` must be refused as a connection target.
///
/// Unspecified, "this network" (`0.0.0.0/8`), link-local, multicast,
/// benchmarking (`198.18.0.0/15`), documentation, reserved (`240.0.0.0/4`,
/// which includes broadcast) and cloud metadata addresses are always blocked,
/// as are IPv4-mapped IPv6 addresses that wrap a forbidden IPv4 address and
/// IPv4-compatible (`::/96`), NAT64 (`64:ff9b::/96`), Local-Use NAT64
/// (`64:ff9b:1::/48`), IPv4-translated (`::ffff:0:0:0/96`), 6to4 (`2002::/16`),
/// Teredo (`2001::/32`) and IPv6 site-local (`fec0::/10`) addresses. Loopback,
/// RFC 1918, CGNAT and IPv6 ULA ranges are additionally blocked unless
/// `allow_private` is set.
pub fn is_forbidden_ip(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4, allow_private),
        IpAddr::V6(v6) => is_forbidden_v6(v6, allow_private),
    }
}

fn is_forbidden_v4(ip: Ipv4Addr, allow_private: bool) -> bool {
    let octets = ip.octets();
    let this_network = octets[0] == 0;
    let benchmarking = octets[0] == 198 && (octets[1] & 0xfe) == 18;
    let reserved = octets[0] >= 240;
    if ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || this_network
        || benchmarking
        || reserved
        || METADATA_V4.contains(&ip)
    {
        return true;
    }

    if !allow_private {
        let cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
        if ip.is_loopback() || ip.is_private() || cgnat {
            return true;
        }
    }

    false
}

fn is_forbidden_v6(ip: Ipv6Addr, allow_private: bool) -> bool {
    if let Some(v4) = mapped_ipv4(ip) {
        return is_forbidden_v4(v4, allow_private);
    }

    let segments = ip.segments();
    let link_local = (segments[0] & 0xffc0) == 0xfe80;
    let documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    // Deprecated IPv4-compatible `::/96` (excluding `::` and `::1`, which are
    // handled by the unspecified/loopback checks below).
    let ipv4_compatible = segments[..6] == [0u16; 6] && !ip.is_unspecified() && !ip.is_loopback();
    let nat64 = segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0u16; 4];
    // RFC 8215 Local-Use NAT64 `64:ff9b:1::/48`.
    let local_use_nat64 = segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001;
    // RFC 2765 IPv4-translated `::ffff:0:a.b.c.d/96`.
    let ipv4_translated = segments[..4] == [0u16; 4] && segments[4] == 0xffff && segments[5] == 0;
    let six_to_four = segments[0] == 0x2002;
    let teredo = segments[0] == 0x2001 && segments[1] == 0;
    let site_local = (segments[0] & 0xffc0) == 0xfec0;
    if ip.is_unspecified()
        || ip.is_multicast()
        || link_local
        || documentation
        || ipv4_compatible
        || nat64
        || local_use_nat64
        || ipv4_translated
        || six_to_four
        || teredo
        || site_local
        || ip == METADATA_V6
    {
        return true;
    }

    if !allow_private {
        let unique_local = (segments[0] & 0xfe00) == 0xfc00;
        if ip.is_loopback() || unique_local {
            return true;
        }
    }

    false
}

/// Extract the IPv4 address embedded in an IPv4-mapped IPv6 address.
fn mapped_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = ip.segments();
    if segments[..6] == [0, 0, 0, 0, 0, 0xffff] {
        let octets = ip.octets();
        Some(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ))
    } else {
        None
    }
}

/// The raw authority component of a URL (`scheme://AUTHORITY/...`).
fn raw_authority(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The host portion of a raw authority, with userinfo and port removed.
fn raw_authority_host(authority: &str) -> Option<&str> {
    let after_user = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if after_user.is_empty() {
        return None;
    }
    if after_user.starts_with('[') {
        let close = after_user.find(']')?;
        return Some(&after_user[..=close]);
    }
    let host = match after_user.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => after_user,
    };
    (!host.is_empty()).then_some(host)
}

/// Detect decimal, hex, octal or mixed obfuscated IPv4 literals such as
/// `2130706433`, `0x7f000001`, `017700000001`, `127.1` or `0x7f.0.0.1`.
///
/// A canonical dotted-quad is not itself obfuscation; it is still subject to
/// [`is_forbidden_ip`].
fn is_obfuscated_numeric_host(host: &str) -> bool {
    let lowered = host.trim_end_matches('.').to_ascii_lowercase();
    if lowered.is_empty() {
        return false;
    }

    let parts: Vec<&str> = lowered.split('.').collect();
    if parts.len() == 1 {
        return lowered.chars().all(|c| c.is_ascii_digit()) || lowered.starts_with("0x");
    }
    if parts.iter().any(|part| part.is_empty()) {
        return false;
    }
    if !parts.iter().all(|part| is_numeric_part(part)) {
        return false;
    }

    let canonical = parts.len() == 4 && parts.iter().all(|part| is_canonical_decimal_octet(part));
    !canonical
}

fn is_numeric_part(part: &str) -> bool {
    let all_digits = part.chars().all(|c| c.is_ascii_digit());
    let hex = part
        .strip_prefix("0x")
        .is_some_and(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_hexdigit()));
    all_digits || hex
}

fn is_canonical_decimal_octet(part: &str) -> bool {
    if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    if part.len() > 1 && part.starts_with('0') {
        return false;
    }
    part.parse::<u16>().is_ok_and(|value| value <= 255)
}

/// Resolve `host` once and validate **every** resolved address.
///
/// Fails closed: if any resolved address is forbidden, or the resolver
/// returns nothing, no addresses are handed back to the caller.
pub async fn resolve_and_validate_addr(
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, NetError> {
    let host = host.trim();
    if host.is_empty() {
        return Err(err_ssrf("host is empty"));
    }
    if host.chars().any(char::is_control) {
        return Err(err_ssrf("host contains control characters"));
    }

    let addrs: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .map_err(|e| err_transport(format!("DNS resolution failed for {host}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(err_ssrf(format!("DNS returned no addresses for {host}")));
    }

    for addr in &addrs {
        if is_forbidden_ip(addr.ip(), allow_private) {
            return Err(err_ssrf(format!(
                "host {host} resolves to forbidden address {}",
                addr.ip()
            )));
        }
    }

    Ok(addrs)
}

/// Connect to `host:port` without ever re-resolving its DNS name.
///
/// Resolution happens exactly once through [`resolve_and_validate_addr`];
/// the validated [`SocketAddr`]s are then dialed directly, so a DNS-rebinding
/// attacker cannot swap in a forbidden address between validation and
/// connection.
pub async fn connect_tcp_ssrf_safe(
    host: &str,
    port: u16,
    allow_private: bool,
    timeout: Duration,
) -> Result<TcpStream, NetError> {
    let addrs = resolve_and_validate_addr(host, port, allow_private).await?;
    let started = Instant::now();
    let mut last_error: Option<String> = None;

    for addr in addrs {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }
        match tokio_timeout(remaining, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_error = Some(format!("{addr}: {e}")),
            Err(_) => {
                last_error = Some(format!("{addr}: connect timed out"));
                break;
            }
        }
    }

    Err(err_transport(format!(
        "could not connect to {host}:{port}: {}",
        last_error.unwrap_or_else(|| "connect budget exhausted".to_owned())
    )))
}

/// A `reqwest` DNS resolver that only ever hands back SSRF-validated
/// addresses.
///
/// `reqwest` resolves once per connection attempt and then dials exactly the
/// returned [`SocketAddr`]s. Because every address is validated at resolution
/// time, a DNS-rebinding attacker cannot swap in a forbidden address between
/// the check and the TCP connect. Resolved port `0` is intentional: `reqwest`
/// replaces it with the port from the request URI (or the scheme default)
/// after resolution.
#[derive(Debug, Clone)]
pub struct SsrfSafeResolver {
    allow_private: bool,
}

impl SsrfSafeResolver {
    pub fn new(allow_private: bool) -> Self {
        Self { allow_private }
    }
}

impl reqwest::dns::Resolve for SsrfSafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = resolve_and_validate_addr(&host, 0, allow_private)
                .await
                .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(error) })?;
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn allows_public_https_and_onion_peers() {
        assert_eq!(
            validate_peer_url("https://peer.example.com/path").unwrap(),
            "https://peer.example.com/path"
        );
        let onion = "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/";
        assert_eq!(validate_peer_url(onion).unwrap(), onion);
        assert!(validate_peer_url("https://93.184.216.34/").is_ok());
        assert!(validate_peer_url("http://[2606:4700:4700::1111]/").is_ok());
    }

    #[test]
    fn rejects_non_http_schemes_and_credentials() {
        for url in [
            "ftp://example.com/file",
            "file:///etc/passwd",
            "gopher://example.com/",
            "javascript:alert(1)",
            "http://user:pass@example.com/",
            "http://@example.com/",
            "https://user@example.com/",
        ] {
            assert!(validate_peer_url(url).is_err(), "{url} should be rejected");
        }
    }

    #[test]
    fn rejects_query_fragments_and_missing_host() {
        for url in [
            "https://example.com/?next=1",
            "https://example.com/#fragment",
            "http:///no-host",
        ] {
            assert!(validate_peer_url(url).is_err(), "{url} should be rejected");
        }
    }

    #[test]
    fn rejects_cloud_metadata_hosts() {
        for url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.google.internal./",
            "http://metadata.goog/",
            "http://100.100.100.200/latest/meta-data/",
            "http://[fd00:ec2::254]/",
        ] {
            assert!(validate_peer_url(url).is_err(), "{url} should be rejected");
        }
    }

    #[test]
    fn rejects_obfuscated_and_private_ip_literals() {
        for url in [
            "http://2130706433/",
            "http://0x7f000001/",
            "http://017700000001/",
            "http://127.1/",
            "http://0x7f.0.0.1/",
            "http://0177.0.0.1/",
            "http://127.0.0.1/",
            "http://192.168.1.10/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[64:ff9b:1::1]/",
            "http://[::ffff:0:7f00:1]/",
        ] {
            assert!(validate_peer_url(url).is_err(), "{url} should be rejected");
        }
    }

    #[test]
    fn rejects_localhost_names_in_peer_urls() {
        for url in [
            "http://localhost/",
            "http://localhost:8080/health",
            "http://LOCALHOST./",
            "http://api.localhost/",
            "https://peer.localhost./path",
            "http://foo.bar.localhost:7744/",
        ] {
            assert!(validate_peer_url(url).is_err(), "{url} should be rejected");
        }
    }

    #[test]
    fn validate_http_target_url_allows_paths_and_policy_scoped_private_targets() {
        assert_eq!(
            validate_http_target_url("https://rpc.example.com/v3/API_KEY", false)
                .expect("public RPC with path")
                .as_str(),
            "https://rpc.example.com/v3/API_KEY"
        );
        assert!(validate_http_target_url("http://127.0.0.1:8545", true).is_ok());
        assert!(validate_http_target_url("http://localhost:8545", true).is_ok());
        assert!(validate_http_target_url("http://[::1]:8545", true).is_ok());
        assert!(validate_http_target_url("http://10.1.2.3:8545", true).is_ok());

        assert!(validate_http_target_url("http://127.0.0.1:8545", false).is_err());
        assert!(validate_http_target_url("http://localhost:8545", false).is_err());
        assert!(validate_http_target_url("http://api.localhost/", false).is_err());
        assert!(validate_http_target_url("http://192.168.1.10:8545", false).is_err());
        assert!(validate_http_target_url("http://[::1]:8545", false).is_err());
    }

    #[test]
    fn validate_http_target_url_rejects_metadata_even_with_private_allowed() {
        for url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://[fd00:ec2::254]/",
            "http://[fe80::1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://100.100.100.200/latest/meta-data/",
            "http://metadata.google.internal/",
            "http://metadata.goog./",
            "http://[64:ff9b:1::a9fe:a9fe]/",
        ] {
            assert!(
                validate_http_target_url(url, true).is_err(),
                "{url} must be rejected even when private networking is allowed"
            );
        }
    }

    #[test]
    fn validate_http_target_url_rejects_bad_shapes() {
        for url in [
            "",
            "ftp://rpc.example.com",
            "file:///tmp/rpc.sock",
            "http://user:pass@rpc.example.com",
            "http://@rpc.example.com",
            "http://rpc.example.com/?key=1",
            "http://rpc.example.com/#frag",
            "http://rpc.example.com/\u{7f}",
            "http://2130706433/",
            "http://0x7f.0.0.1/",
        ] {
            assert!(
                validate_http_target_url(url, true).is_err(),
                "{url} should be rejected"
            );
        }
    }

    #[test]
    fn forbidden_ip_matrix() {
        let cases = [
            ("0.0.0.0", true, true),
            ("0.0.0.1", false, true),
            ("0.0.0.1", true, true),
            ("0.255.255.255", true, true),
            ("::", true, true),
            ("169.254.169.254", true, true),
            ("169.254.170.2", true, true),
            ("100.100.100.200", true, true),
            ("fd00:ec2::254", true, true),
            ("fe80::1", true, true),
            ("224.0.0.1", true, true),
            ("239.255.255.250", true, true),
            ("ff02::1", true, true),
            ("192.0.2.10", true, true),
            ("198.51.100.7", true, true),
            ("203.0.113.9", true, true),
            ("198.18.0.1", false, true),
            ("198.18.0.1", true, true),
            ("198.19.255.255", true, true),
            ("240.0.0.1", true, true),
            ("247.255.255.254", false, true),
            ("2001:db8::1", true, true),
            ("2002::1", true, true),
            ("2002:c000:0201::1", true, true),
            ("2001::1", true, true),
            ("2001:0:53aa:64c::1", true, true),
            ("64:ff9b::1.2.3.4", true, true),
            ("64:ff9b::c0a8:101", false, true),
            ("64:ff9b:1::1", false, true),
            ("64:ff9b:1::1", true, true),
            ("64:ff9b:1:a9fe:a9fe::1", true, true),
            ("::ffff:0:8.8.8.8", false, true),
            ("::ffff:0:8.8.8.8", true, true),
            ("::2", false, true),
            ("::2", true, true),
            ("::ffff:0.0.0.1", true, true),
            ("fec0::1", true, true),
            ("feff::1", true, true),
            ("255.255.255.255", true, true),
            ("127.0.0.1", false, true),
            ("127.0.0.1", true, false),
            ("10.1.2.3", false, true),
            ("10.1.2.3", true, false),
            ("172.16.0.5", false, true),
            ("192.168.0.7", false, true),
            ("100.64.0.1", false, true),
            ("100.100.100.201", false, true),
            ("100.100.100.201", true, false),
            ("::1", false, true),
            ("::1", true, false),
            ("fd12:3456::1", false, true),
            ("fd12:3456::1", true, false),
            ("::ffff:169.254.169.254", true, true),
            ("::ffff:127.0.0.1", false, true),
            ("::ffff:10.0.0.1", false, true),
            ("::ffff:10.0.0.1", true, false),
            ("93.184.216.34", false, false),
            ("2606:4700:4700::1111", false, false),
            ("2606:4700:4700::1111", true, false),
            ("2001:4860:4860::8888", false, false),
        ];
        for (ip, allow_private, expected) in cases {
            let parsed: IpAddr = ip.parse().unwrap();
            assert_eq!(
                is_forbidden_ip(parsed, allow_private),
                expected,
                "ip={ip} allow_private={allow_private}"
            );
        }
    }

    #[tokio::test]
    async fn ssrf_safe_resolver_validates_at_resolution_time() {
        use reqwest::dns::Resolve as _;

        let name: reqwest::dns::Name = "localhost".parse().unwrap();
        let denied = SsrfSafeResolver::new(false)
            .resolve(name)
            .await
            .err()
            .expect("loopback must be refused when private networking is off");
        assert!(denied.to_string().contains("forbidden"));

        let name: reqwest::dns::Name = "localhost".parse().unwrap();
        let addrs: Vec<SocketAddr> = SsrfSafeResolver::new(true)
            .resolve(name)
            .await
            .expect("loopback is allowed when private networking is on")
            .collect();
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|addr| addr.ip().is_loopback()));
        assert!(addrs.iter().all(|addr| addr.port() == 0));
    }

    #[tokio::test]
    async fn resolution_fails_closed_on_loopback() {
        assert!(resolve_and_validate_addr("127.0.0.1", 8080, false)
            .await
            .is_err());
        assert!(resolve_and_validate_addr("::1", 8080, false).await.is_err());
        assert!(resolve_and_validate_addr("", 80, false).await.is_err());

        let allowed = resolve_and_validate_addr("127.0.0.1", 8080, true)
            .await
            .unwrap();
        assert_eq!(allowed[0].ip().to_string(), "127.0.0.1");
    }

    #[tokio::test]
    async fn connect_validates_before_connecting() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();

        assert!(
            connect_tcp_ssrf_safe("127.0.0.1", port, false, Duration::from_secs(2))
                .await
                .is_err()
        );

        let accept = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"ok").await.unwrap();
        });
        let mut stream = connect_tcp_ssrf_safe("127.0.0.1", port, true, Duration::from_secs(5))
            .await
            .unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        accept.await.unwrap();
    }
}
