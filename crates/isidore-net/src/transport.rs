#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Post-quantum TLS 1.3 transport and an RFC 1928 SOCKS5h connector.
//!
//! TLS uses rustls with the aws-lc-rs provider. Because the workspace enables
//! rustls' `prefer-post-quantum` feature, `X25519MLKEM768` is the preferred
//! key exchange group; [`pq_tls_key_exchange_names`] exposes the active
//! configuration so capabilities endpoints can prove it.
//!
//! [`connect_via_socks5h`] performs SOCKS5 no-auth with a remote-domain
//! (`ATYP=0x03`) CONNECT, so the proxy, not the local resolver, resolves the
//! target. That keeps `.onion` lookups off local DNS entirely.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout as tokio_timeout;
use url::Url;

use crate::ssrf::{NetError, SsrfSafeResolver};

const ALPN_H2: &[u8] = b"h2";
const ALPN_HTTP11: &[u8] = b"http/1.1";
const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_DEFAULT_PORT: u16 = 1080;
const PEM_BEGIN: &str = "-----BEGIN";
const PEM_END: &str = "-----END";
const PEM_TRAILER: &str = "-----";

fn pq_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

fn alpn_protocols() -> Vec<Vec<u8>> {
    vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]
}

/// Build a client config that speaks TLS 1.3 only with the post-quantum
/// aws-lc-rs provider.
///
/// The Mozilla root store baked into `webpki-roots` is always loaded so that
/// real public HTTPS peers verify. `extra_root_pem` is an optional PEM bundle
/// of additional trust anchors (for example a self-signed node certificate).
/// When it is supplied every certificate in the bundle is added to the root
/// store; malformed input is a hard error rather than a silent fallback.
pub fn build_pq_tls_client_config(
    extra_root_pem: Option<&[u8]>,
) -> Result<Arc<rustls::ClientConfig>, NetError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_root_pem {
        for cert in parse_cert_pem(pem)? {
            roots
                .add(cert)
                .map_err(|e| NetError::Transport(format!("invalid extra root certificate: {e}")))?;
        }
    }

    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(pq_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Transport(format!("TLS 1.3 is unavailable: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols();
    Ok(Arc::new(config))
}

/// Validate a SOCKS5 proxy URL used for outbound HTTP traffic and normalize
/// `socks5://` to `socks5h://` so `reqwest` always performs remote DNS
/// resolution at the proxy and never leaks `.onion` or peer hostnames locally.
fn validate_and_normalize_socks5_proxy_url(proxy_url: &str) -> Result<String, NetError> {
    let mut proxy = Url::parse(proxy_url)
        .map_err(|e| NetError::Transport(format!("invalid SOCKS5 proxy URL: {e}")))?;
    let scheme = proxy.scheme();
    if !matches!(scheme, "socks5" | "socks5h") {
        return Err(NetError::Transport(format!(
            "SOCKS5 proxy scheme must be socks5 or socks5h, got {scheme}"
        )));
    }
    if !proxy.username().is_empty() || proxy.password().is_some() {
        return Err(NetError::Transport(
            "SOCKS5 proxy URL must not embed credentials".to_owned(),
        ));
    }
    if proxy.query().is_some() || proxy.fragment().is_some() {
        return Err(NetError::Transport(
            "SOCKS5 proxy URL must not contain a query or fragment".to_owned(),
        ));
    }
    if proxy.host_str().is_none() {
        return Err(NetError::Transport(
            "SOCKS5 proxy URL has no host".to_owned(),
        ));
    }
    if scheme == "socks5" {
        proxy
            .set_scheme("socks5h")
            .map_err(|_| NetError::Transport("could not normalize socks5 proxy scheme".into()))?;
    }
    Ok(proxy.to_string())
}

/// Build an outbound HTTP client hardened for untrusted peer traffic.
///
/// * Preconfigured PQ TLS 1.3 (`X25519MLKEM768` via `aws_lc_rs`) with the
///   Mozilla root store plus optional `extra_root_pem` anchors.
/// * Redirects are never followed, so a malicious 3xx cannot bounce the
///   request into a private address.
/// * With `proxy_url`, every request goes through the SOCKS5 proxy using
///   remote name resolution (`socks5h` semantics); no local DNS resolver is
///   installed, so `.onion` and all other names resolve at the proxy and
///   never leak to local DNS.
/// * Without a proxy, ambient proxy settings are ignored and a
///   [`SsrfSafeResolver`] validates every resolved address at connect time,
///   closing DNS rebinding.
pub fn build_pq_http_client(
    proxy_url: Option<&str>,
    allow_private: bool,
    extra_root_pem: Option<&[u8]>,
    timeout: Duration,
) -> Result<reqwest::Client, NetError> {
    let tls_config = build_pq_tls_client_config(extra_root_pem)?;
    let mut builder = reqwest::Client::builder()
        .use_preconfigured_tls((*tls_config).clone())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout);

    match proxy_url {
        Some(proxy) => {
            let normalized = validate_and_normalize_socks5_proxy_url(proxy)?;
            let proxy = reqwest::Proxy::all(&normalized)
                .map_err(|e| NetError::Transport(format!("invalid SOCKS5 proxy URL: {e}")))?;
            builder = builder.proxy(proxy);
        }
        None => {
            builder = builder
                .no_proxy()
                .dns_resolver(Arc::new(SsrfSafeResolver::new(allow_private)));
        }
    }

    builder
        .build()
        .map_err(|e| NetError::Transport(format!("could not build HTTP client: {e}")))
}

/// Read a response body into memory without ever exceeding `max_bytes`.
///
/// The body is streamed chunk by chunk. A declared `Content-Length` above the
/// limit is rejected before any body bytes are read, and each streamed chunk
/// is checked before it is appended, so an oversized or lying server cannot
/// force an unbounded allocation.
pub async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, NetError> {
    if let Some(content_length) = resp.content_length() {
        if content_length > max_bytes as u64 {
            return Err(NetError::Transport(format!(
                "response content length {content_length} exceeds limit of {max_bytes} bytes"
            )));
        }
    }

    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| NetError::Transport(format!("response body read failed: {e}")))?
    {
        let next_len = body
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| NetError::Transport("response body length overflow".to_owned()))?;
        if next_len > max_bytes {
            return Err(NetError::Transport(format!(
                "response body exceeded limit of {max_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Build a server config with a freshly generated self-signed certificate.
///
/// Returns the shared server config and the certificate PEM, which a peer can
/// pass to [`build_pq_tls_client_config`] as an additional trust anchor.
pub fn build_pq_tls_server_config_self_signed(
    san_names: Vec<String>,
) -> Result<(Arc<rustls::ServerConfig>, String), NetError> {
    if san_names.is_empty() {
        return Err(NetError::Transport(
            "at least one SAN name is required".to_owned(),
        ));
    }

    let rcgen::CertifiedKey { cert, key_pair } = rcgen::generate_simple_self_signed(san_names)
        .map_err(|e| {
            NetError::Transport(format!("self-signed certificate generation failed: {e}"))
        })?;

    let cert_pem = cert.pem();
    let certs = vec![cert.der().clone()];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let config = build_server_config(certs, key)?;
    Ok((config, cert_pem))
}

/// Build a server config from an existing PEM certificate chain and PEM
/// private key (PKCS#8, PKCS#1/RSA, or SEC1/EC).
pub fn build_pq_tls_server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<rustls::ServerConfig>, NetError> {
    let certs = parse_cert_pem(cert_pem)?;
    let key = parse_private_key_pem(key_pem)?;
    build_server_config(certs, key)
}

fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>, NetError> {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(pq_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Transport(format!("TLS 1.3 is unavailable: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| NetError::Transport(format!("invalid server certificate or key: {e}")))?;
    config.alpn_protocols = alpn_protocols();
    Ok(Arc::new(config))
}

/// Names of the key exchange groups the active TLS provider offers, in
/// preference order. With `prefer-post-quantum` enabled the first entry is
/// `X25519MLKEM768`.
pub fn pq_tls_key_exchange_names() -> Vec<&'static str> {
    pq_provider()
        .kx_groups
        .iter()
        .filter_map(|group| group.name().as_str())
        .collect()
}

/// Open a TCP connection to `target_host:target_port` through a SOCKS5 proxy
/// using remote-domain name resolution (`socks5h` semantics).
///
/// The target hostname is sent verbatim as an `ATYP=0x03` domain, so the
/// proxy performs DNS resolution and the target name is never looked up by
/// the local resolver. `proxy_url` must be `socks5://` or `socks5h://` and
/// must not embed credentials (no-auth only).
pub async fn connect_via_socks5h(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, NetError> {
    tokio_timeout(
        timeout,
        socks5h_connect(proxy_url, target_host, target_port),
    )
    .await
    .map_err(|_| NetError::Transport(format!("SOCKS5 handshake timed out after {timeout:?}")))?
}

async fn socks5h_connect(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, NetError> {
    let proxy = Url::parse(proxy_url)
        .map_err(|e| NetError::Transport(format!("invalid SOCKS5 proxy URL: {e}")))?;
    let scheme = proxy.scheme();
    if !matches!(scheme, "socks5" | "socks5h") {
        return Err(NetError::Transport(format!(
            "SOCKS5 proxy scheme must be socks5 or socks5h, got {scheme}"
        )));
    }
    if !proxy.username().is_empty() || proxy.password().is_some() {
        return Err(NetError::Transport(
            "SOCKS5 proxy URL must not embed credentials".to_owned(),
        ));
    }
    if proxy.query().is_some() || proxy.fragment().is_some() {
        return Err(NetError::Transport(
            "SOCKS5 proxy URL must not contain a query or fragment".to_owned(),
        ));
    }
    let proxy_host = proxy
        .host_str()
        .ok_or_else(|| NetError::Transport("SOCKS5 proxy URL has no host".to_owned()))?
        // `Url::host_str` keeps the square brackets around IPv6 literals, but
        // `lookup_host` needs the bare address (`::1`, not `[::1]`).
        .trim_start_matches('[')
        .trim_end_matches(']');
    let proxy_port = proxy.port().unwrap_or(SOCKS5_DEFAULT_PORT);

    let target_bytes = target_host.as_bytes();
    if target_bytes.is_empty() {
        return Err(NetError::Transport(
            "SOCKS5 target host is empty".to_owned(),
        ));
    }
    if target_bytes.len() > 255 {
        return Err(NetError::Transport(
            "SOCKS5 target host exceeds 255 bytes".to_owned(),
        ));
    }
    if target_host.chars().any(char::is_control) {
        return Err(NetError::Transport(
            "SOCKS5 target host contains control characters".to_owned(),
        ));
    }
    if target_port == 0 {
        return Err(NetError::Transport(
            "SOCKS5 target port must be non-zero".to_owned(),
        ));
    }

    let mut stream = connect_proxy(proxy_host, proxy_port).await?;

    stream
        .write_all(&[SOCKS5_VERSION, 0x01, 0x00])
        .await
        .map_err(|e| NetError::Transport(format!("SOCKS5 greeting failed: {e}")))?;
    let mut method = [0u8; 2];
    stream
        .read_exact(&mut method)
        .await
        .map_err(|e| NetError::Transport(format!("SOCKS5 greeting response failed: {e}")))?;
    if method[0] != SOCKS5_VERSION {
        return Err(NetError::Transport(format!(
            "SOCKS5 proxy replied with version {:#04x}",
            method[0]
        )));
    }
    if method[1] == 0xff {
        return Err(NetError::Transport(
            "SOCKS5 proxy rejected no-auth authentication".to_owned(),
        ));
    }
    if method[1] != 0x00 {
        return Err(NetError::Transport(format!(
            "SOCKS5 proxy selected unsupported auth method {:#04x}",
            method[1]
        )));
    }

    let mut request = Vec::with_capacity(7 + target_bytes.len());
    request.extend_from_slice(&[SOCKS5_VERSION, 0x01, 0x00, 0x03, target_bytes.len() as u8]);
    request.extend_from_slice(target_bytes);
    request.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|e| NetError::Transport(format!("SOCKS5 CONNECT request failed: {e}")))?;

    let mut reply = [0u8; 4];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|e| NetError::Transport(format!("SOCKS5 CONNECT response failed: {e}")))?;
    if reply[0] != SOCKS5_VERSION {
        return Err(NetError::Transport(format!(
            "SOCKS5 proxy replied with version {:#04x}",
            reply[0]
        )));
    }
    if reply[2] != 0x00 {
        return Err(NetError::Transport(
            "SOCKS5 CONNECT response has a non-zero reserved byte".to_owned(),
        ));
    }
    if reply[1] != 0x00 {
        return Err(NetError::Transport(format!(
            "SOCKS5 CONNECT failed: {}",
            socks5_reply_message(reply[1])
        )));
    }

    match reply[3] {
        0x01 => skip_exact(&mut stream, 4).await?,
        0x04 => skip_exact(&mut stream, 16).await?,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|e| {
                NetError::Transport(format!("SOCKS5 bound domain read failed: {e}"))
            })?;
            skip_exact(&mut stream, usize::from(len[0])).await?;
        }
        other => {
            return Err(NetError::Transport(format!(
                "SOCKS5 proxy used unknown address type {other:#04x}"
            )));
        }
    }
    let mut bound_port = [0u8; 2];
    stream
        .read_exact(&mut bound_port)
        .await
        .map_err(|e| NetError::Transport(format!("SOCKS5 bound port read failed: {e}")))?;

    Ok(stream)
}

async fn connect_proxy(host: &str, port: u16) -> Result<TcpStream, NetError> {
    let addrs = lookup_host((host, port)).await.map_err(|e| {
        NetError::Transport(format!("SOCKS5 proxy resolution failed for {host}: {e}"))
    })?;
    let mut last_error: Option<String> = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_error = Some(format!("{addr}: {e}")),
        }
    }
    Err(NetError::Transport(format!(
        "could not connect to SOCKS5 proxy {host}:{port}: {}",
        last_error.unwrap_or_else(|| "no addresses resolved".to_owned())
    )))
}

async fn skip_exact(stream: &mut TcpStream, len: usize) -> Result<(), NetError> {
    let mut buf = [0u8; 16];
    let mut remaining = len;
    while remaining > 0 {
        let chunk = remaining.min(buf.len());
        stream
            .read_exact(&mut buf[..chunk])
            .await
            .map_err(|e| NetError::Transport(format!("SOCKS5 reply address read failed: {e}")))?;
        remaining -= chunk;
    }
    Ok(())
}

fn socks5_reply_message(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 error",
    }
}

/// Decode every PEM block in a bundle into its label and DER payload.
fn decode_pem_blocks(pem: &[u8]) -> Result<Vec<(String, Vec<u8>)>, NetError> {
    let text = std::str::from_utf8(pem)
        .map_err(|e| NetError::Transport(format!("PEM data is not valid UTF-8: {e}")))?;
    let mut blocks = Vec::new();
    let mut rest = text;

    while let Some(begin_at) = rest.find(PEM_BEGIN) {
        let after_begin = &rest[begin_at + PEM_BEGIN.len()..];
        let Some(label_end) = after_begin.find(PEM_TRAILER) else {
            return Err(NetError::Transport("malformed PEM block header".to_owned()));
        };
        let label = after_begin[..label_end].trim().to_owned();
        let after_header = &after_begin[label_end + PEM_TRAILER.len()..];
        let Some(end_at) = after_header.find(PEM_END) else {
            return Err(NetError::Transport(format!(
                "unterminated PEM block: {label}"
            )));
        };
        let encoded: String = after_header[..end_at]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|e| NetError::Transport(format!("invalid base64 in PEM data: {e}")))?;
        blocks.push((label, der));
        rest = &after_header[end_at + PEM_END.len()..];
    }

    if blocks.is_empty() {
        return Err(NetError::Transport("no PEM block found".to_owned()));
    }
    Ok(blocks)
}

fn parse_cert_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, NetError> {
    let certs: Vec<CertificateDer<'static>> = decode_pem_blocks(pem)?
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        return Err(NetError::Transport(
            "no CERTIFICATE PEM block found".to_owned(),
        ));
    }
    Ok(certs)
}

fn parse_private_key_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>, NetError> {
    for (label, der) in decode_pem_blocks(pem)? {
        match label.as_str() {
            "PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)));
            }
            "RSA PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)));
            }
            "EC PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)));
            }
            _ => {}
        }
    }

    Err(NetError::Transport(
        "no supported PEM private key block found".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::ProtocolVersion;
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    const ONION: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";

    #[test]
    fn pq_key_exchange_is_active() {
        let names = pq_tls_key_exchange_names();
        assert!(
            names.contains(&"X25519MLKEM768") || names.iter().any(|name| name.contains("MLKEM")),
            "expected a post-quantum key exchange group, got {names:?}"
        );
        assert_eq!(names.first().copied(), Some("X25519MLKEM768"));
    }

    async fn handshake_roundtrip(
        server_config: Arc<rustls::ServerConfig>,
        client_config: Arc<rustls::ClientConfig>,
    ) -> (Option<ProtocolVersion>, Option<Vec<u8>>, String) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(server_config).accept(tcp).await.unwrap();
            tls.write_all(b"pong").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost".to_owned()).unwrap();
        let mut tls = TlsConnector::from(client_config)
            .connect(name, tcp)
            .await
            .unwrap();

        let connection = tls.get_ref().1;
        let version = connection.protocol_version();
        let alpn = connection.alpn_protocol().map(<[u8]>::to_vec);
        let group = connection
            .negotiated_key_exchange_group()
            .and_then(|group| group.name().as_str())
            .unwrap_or_default()
            .to_owned();

        let mut body = Vec::new();
        tls.read_to_end(&mut body).await.unwrap();
        server.await.unwrap();
        assert_eq!(body.as_slice(), b"pong");

        (version, alpn, group)
    }

    #[tokio::test]
    async fn self_signed_pq_tls13_handshake_over_localhost() {
        let (server_config, cert_pem) =
            build_pq_tls_server_config_self_signed(vec!["localhost".to_owned()]).unwrap();
        let client_config = build_pq_tls_client_config(Some(cert_pem.as_bytes())).unwrap();

        let (version, alpn, group) = handshake_roundtrip(server_config, client_config).await;

        assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(alpn.as_deref(), Some(&b"h2"[..]));
        assert!(
            group.contains("MLKEM"),
            "expected post-quantum key exchange, got {group}"
        );
    }

    #[tokio::test]
    async fn server_config_from_pem_handshakes() {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();

        let server_config =
            build_pq_tls_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        let client_config = build_pq_tls_client_config(Some(cert_pem.as_bytes())).unwrap();

        let (version, _alpn, group) = handshake_roundtrip(server_config, client_config).await;

        assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
        assert!(
            group.contains("MLKEM"),
            "expected post-quantum key exchange, got {group}"
        );
    }

    #[test]
    fn rejects_invalid_pem_material() {
        assert!(build_pq_tls_client_config(Some(b"not a certificate")).is_err());
        assert!(build_pq_tls_server_config_from_pem(b"junk", b"junk").is_err());

        let (_config, cert_pem) =
            build_pq_tls_server_config_self_signed(vec!["localhost".to_owned()]).unwrap();
        assert!(build_pq_tls_server_config_from_pem(cert_pem.as_bytes(), b"no key here").is_err());
    }

    #[tokio::test]
    async fn socks5h_sends_remote_domain_and_connects() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();

            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut head = [0u8; 5];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..4], &[0x05, 0x01, 0x00, 0x03]);
            let mut host = vec![0u8; usize::from(head[4])];
            sock.read_exact(&mut host).await.unwrap();
            assert_eq!(host, ONION.as_bytes());
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            assert_eq!(u16::from_be_bytes(port), 443);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90])
                .await
                .unwrap();
            sock.write_all(b"ok").await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let proxy_url = format!("socks5h://127.0.0.1:{proxy_port}");
        let mut stream = connect_via_socks5h(&proxy_url, ONION, 443, Duration::from_secs(5))
            .await
            .unwrap();
        let mut ack = [0u8; 2];
        stream.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5h_accepts_bracketed_ipv6_proxy_hosts() {
        let Ok(listener) = TcpListener::bind(("::1", 0)).await else {
            // Sandboxes without an IPv6 loopback cannot exercise this path.
            return;
        };
        let proxy_port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut head = [0u8; 5];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..4], &[0x05, 0x01, 0x00, 0x03]);
            let mut host = vec![0u8; usize::from(head[4])];
            sock.read_exact(&mut host).await.unwrap();
            assert_eq!(host, ONION.as_bytes());
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            assert_eq!(u16::from_be_bytes(port), 443);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90])
                .await
                .unwrap();
            sock.write_all(b"ok").await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let proxy_url = format!("socks5h://[::1]:{proxy_port}");
        let mut stream = connect_via_socks5h(&proxy_url, ONION, 443, Duration::from_secs(5))
            .await
            .expect("a bracketed IPv6 SOCKS5 proxy host must connect");
        let mut ack = [0u8; 2];
        stream.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5h_rejects_when_proxy_requires_auth() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            sock.write_all(&[0x05, 0xff]).await.unwrap();
        });

        let proxy_url = format!("socks5h://127.0.0.1:{proxy_port}");
        let err = connect_via_socks5h(&proxy_url, "peer.onion", 443, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(err, NetError::Transport(_)));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5h_reports_connect_refusal() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            sock.write_all(&[0x05, 0x00]).await.unwrap();
            sock.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let proxy_url = format!("socks5h://127.0.0.1:{proxy_port}");
        let err = connect_via_socks5h(&proxy_url, "peer.onion", 443, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("connection refused"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5h_times_out_when_proxy_stalls() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(sock);
        });

        let proxy_url = format!("socks5h://127.0.0.1:{proxy_port}");
        let err = connect_via_socks5h(&proxy_url, "peer.onion", 443, Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"));
        server.abort();
    }

    async fn read_http1_head<S>(stream: &mut S) -> Vec<u8>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 16_384 {
            match stream.read(&mut byte).await {
                Ok(0) | Err(_) => break,
                Ok(_) => head.push(byte[0]),
            }
        }
        head
    }

    fn http1_only_tls_server_config() -> (Arc<rustls::ServerConfig>, String) {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_pem = cert.pem();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(pq_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        config.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
        (Arc::new(config), cert_pem)
    }

    async fn serve_tls_http1_once(
        listener: TcpListener,
        server_config: Arc<rustls::ServerConfig>,
        body: &'static [u8],
    ) -> tokio::task::JoinHandle<Option<String>> {
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(server_config).accept(tcp).await.unwrap();
            let group = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .and_then(|group| group.name().as_str())
                .map(str::to_owned);
            let _ = read_http1_head(&mut tls).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(head.as_bytes()).await.unwrap();
            tls.write_all(body).await.unwrap();
            tls.shutdown().await.unwrap();
            group
        })
    }

    #[tokio::test]
    async fn pq_http_client_handshakes_pq_tls13_with_self_signed_peer() {
        let (server_config, cert_pem) = http1_only_tls_server_config();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = serve_tls_http1_once(listener, server_config, b"pq-ok").await;

        let client = build_pq_http_client(
            None,
            true,
            Some(cert_pem.as_bytes()),
            Duration::from_secs(10),
        )
        .expect("build PQ HTTP client");

        let resp = client
            .get(format!("https://localhost:{port}/"))
            .send()
            .await
            .expect("HTTPS request over PQ TLS");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert_eq!(body, "pq-ok");

        let group = server
            .await
            .unwrap()
            .expect("negotiated key exchange group");
        assert!(
            group.contains("MLKEM"),
            "expected post-quantum key exchange, got {group}"
        );
    }

    #[tokio::test]
    async fn http_client_never_follows_redirects() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let responder = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_http1_head(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            listener
        });

        let client = build_pq_http_client(None, true, None, Duration::from_secs(5)).unwrap();
        let resp = client
            .get(format!("http://127.0.0.1:{port}/start"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);

        let listener = responder.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(400), listener.accept())
                .await
                .is_err(),
            "client followed a redirect instead of returning the 3xx"
        );
    }

    #[tokio::test]
    async fn ssrf_http_client_refuses_private_resolution() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let client = build_pq_http_client(None, false, None, Duration::from_secs(2)).unwrap();
        let result = client.get(format!("http://localhost:{port}/")).send().await;
        assert!(
            result.is_err(),
            "SsrfSafeResolver must refuse loopback when private networking is off"
        );
    }

    #[tokio::test]
    async fn read_bounded_bytes_accepts_small_and_rejects_oversized() {
        let client = build_pq_http_client(None, true, None, Duration::from_secs(5)).unwrap();

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_http1_head(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
            )
            .await
            .unwrap();
        });
        let resp = client
            .get(format!("http://127.0.0.1:{port}/small"))
            .send()
            .await
            .unwrap();
        let body = read_bounded_bytes(resp, 1024).await.unwrap();
        assert_eq!(body, b"hello");
        server.await.unwrap();

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_http1_head(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let chunk = [b'x'; 512];
            for _ in 0..8 {
                sock.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                sock.write_all(&chunk).await.unwrap();
                sock.write_all(b"\r\n").await.unwrap();
            }
            sock.write_all(b"0\r\n\r\n").await.unwrap();
        });
        let resp = client
            .get(format!("http://127.0.0.1:{port}/big"))
            .send()
            .await
            .unwrap();
        let err = read_bounded_bytes(resp, 1024).await.unwrap_err();
        assert!(err.to_string().contains("exceeded"), "{err}");
        server.await.unwrap();

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_http1_head(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let resp = client
            .get(format!("http://127.0.0.1:{port}/declared"))
            .send()
            .await
            .unwrap();
        let err = read_bounded_bytes(resp, 1024).await.unwrap_err();
        assert!(err.to_string().contains("content length"), "{err}");
        server.abort();
    }

    #[tokio::test]
    async fn pq_http_client_upgrades_socks5_to_socks5h_remote_dns() {
        let normalized =
            validate_and_normalize_socks5_proxy_url("socks5://127.0.0.1:9050").unwrap();
        assert_eq!(normalized, "socks5h://127.0.0.1:9050");

        let proxy_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel::<(u8, String, u16)>();

        let mock_proxy = tokio::spawn(async move {
            let (mut sock, _) = proxy_listener.accept().await.unwrap();
            let mut greeting = [0u8; 2];
            sock.read_exact(&mut greeting).await.unwrap();
            let mut methods = vec![0u8; usize::from(greeting[1])];
            sock.read_exact(&mut methods).await.unwrap();
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut head = [0u8; 4];
            sock.read_exact(&mut head).await.unwrap();
            let atyp = head[3];
            assert_eq!(atyp, 0x03, "expected ATYP=0x03 remote domain");
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await.unwrap();
            let mut host = vec![0u8; usize::from(len[0])];
            sock.read_exact(&mut host).await.unwrap();
            let mut port_bytes = [0u8; 2];
            sock.read_exact(&mut port_bytes).await.unwrap();
            let port = u16::from_be_bytes(port_bytes);
            let _ = tx.send((atyp, String::from_utf8_lossy(&host).into_owned(), port));

            // Reply success and serve a tiny HTTP/1.1 200 OK response directly.
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            let _ = read_http1_head(&mut sock).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });

        let client = build_pq_http_client(
            Some(&format!("socks5://127.0.0.1:{proxy_port}")),
            false,
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        let resp = client
            .get("http://isidoretestpeer123456.onion:7744/health")
            .send()
            .await
            .expect("socks5:// must be upgraded to socks5h:// so .onion never resolves locally");
        let body = read_bounded_bytes(resp, 64).await.unwrap();
        assert_eq!(body, b"ok");

        let (atyp, host, port) = rx.await.unwrap();
        assert_eq!(atyp, 0x03);
        assert_eq!(host, "isidoretestpeer123456.onion");
        assert_eq!(port, 7744);
        mock_proxy.await.unwrap();
    }
}
