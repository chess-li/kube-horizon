//! Multi-cluster `kube::Client` + `reqwest::Client` construction with full auth resolution
//! (client mTLS certs, Bearer token, `tokenFile`, Basic auth, `exec` credential plugins, OIDC/GCP
//! `auth-provider`), custom/OS CA trust stores (excluding expired `DST Root CA X3`),
//! `insecure-skip-tls-verify` / `allowUntrustedCAs`, and proxy/`NO_PROXY` precedence (Feature F10).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use kh_core::ClusterPreferences;
use kube::config::{AuthInfo, Cluster, ExecConfig, Kubeconfig};
use parking_lot::Mutex;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;

use crate::discovery::sha256_hex;
use crate::error::{KubeError, KubeResult, truncate_utf8};
use crate::kubeconfig::{absolutize_dir, resolve_relative_paths};

/// Default connect / request timeout when `ClientBuildOptions.request_timeout` is `None`.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum runtime for an `exec` credential plugin invocation before killing the subprocess.
pub const EXEC_PLUGIN_TIMEOUT: Duration = Duration::from_secs(30);

/// SHA-256 fingerprint of the historical expired `DST Root CA X3` root certificate
/// (`O=Digital Signature Trust Co., CN=DST Root CA X3`), matching OpenLens
/// `inject-system-cas.injectable.ts`.
pub const DST_ROOT_CA_X3_SHA256: &str =
    "0687260331a72403d909f105e69bcf0d32e1bd2493ffc6d9206d11bcd6770739";

/// CommonName string of the expired `DST Root CA X3` certificate.
const DST_ROOT_CA_X3_CN: &str = "DST Root CA X3";

/// Standard Unix/Linux OS CA bundle paths in `openssl-probe` discovery order.
const UNIX_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
    "/opt/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/certs/cacert.pem",
];

type OsCaCacheKey = (Option<String>, Option<String>);

static OS_CA_CACHE: LazyLock<Mutex<HashMap<OsCaCacheKey, Vec<Vec<u8>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Options controlling global proxy, TLS verification, timeout, and CA discovery when building
/// cluster clients.
#[derive(Debug, Clone, Default)]
pub struct ClientBuildOptions {
    /// Global HTTPS/HTTP/SOCKS proxy from `UserPreferences.https_proxy`.
    pub global_https_proxy: Option<String>,
    /// Global `UserPreferences.allow_untrusted_cas` (skips TLS certificate verification).
    pub allow_untrusted_cas: bool,
    /// Optional request & connect timeout (defaults to 30 seconds).
    pub request_timeout: Option<Duration>,
    /// Explicit `NO_PROXY` override (`None` reads `NO_PROXY` / `no_proxy` env vars).
    pub no_proxy_override: Option<String>,
    /// Optional OS CA bundle file override (enables deterministic TLS tests without env mutation).
    pub system_ca_file_override: Option<PathBuf>,
}

/// Paired Kubernetes API client and HTTP client built from an isolated cluster kubeconfig.
#[derive(Clone)]
pub struct BuiltClusterClients {
    /// Configured `kube::Client` (`default_retry = false`, matching auth/TLS/proxy).
    pub kube_client: kube::Client,
    /// Paired `reqwest::Client` for auxiliary endpoints (e.g., OpenShift root probe, proxy calls).
    pub http_client: reqwest::Client,
    /// Resolved auth & multi-value impersonation headers (including all `impersonate-group` values).
    ///
    /// Note: `reqwest 0.13.5`'s `ClientBuilder::default_headers` deduplicates repeated header names
    /// via `HeaderMap::insert` / `Entry::Vacant`; callers needing multi-value `impersonate-group`
    /// parity on HTTP requests should build requests via [`BuiltClusterClients::http_request`].
    pub default_headers: HeaderMap,
    /// Normalized cluster API server base URL (without trailing slash).
    pub api_base_url: String,
    /// Default namespace from the kubeconfig context (before cluster preference override).
    pub default_namespace: Option<String>,
    /// Resolved active proxy URL (after precedence + `no_proxy` evaluation), if any.
    pub effective_proxy: Option<String>,
    /// Whether TLS certificate verification was disabled (`insecure-skip-tls-verify` or `allow_untrusted_cas`).
    pub effective_insecure_tls: bool,
    /// Configured per-request timeout enforced on `http_client` and non-watch RPCs.
    pub request_timeout: Duration,
    /// Optional credential expiration timestamp reported by an `exec` credential plugin.
    pub credential_expiration: Option<jiff::Timestamp>,
}

impl BuiltClusterClients {
    /// Build a [`reqwest::RequestBuilder`] pre-populated with all resolved auth and multi-value
    /// impersonation headers (preserving every `impersonate-group` header identically to `kube_client`).
    pub fn http_request(
        &self,
        method: reqwest::Method,
        url: impl reqwest::IntoUrl,
    ) -> reqwest::RequestBuilder {
        self.http_client
            .request(method, url)
            .headers(self.default_headers.clone())
    }
}

impl std::fmt::Debug for BuiltClusterClients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_proxy = self.effective_proxy.as_deref().map(redact_proxy_url);
        f.debug_struct("BuiltClusterClients")
            .field("api_base_url", &self.api_base_url)
            .field("default_namespace", &self.default_namespace)
            .field("effective_proxy", &redacted_proxy)
            .field("effective_insecure_tls", &self.effective_insecure_tls)
            .field("request_timeout", &self.request_timeout)
            .field("credential_expiration", &self.credential_expiration)
            .finish_non_exhaustive()
    }
}

/// Plain-string mirror of `kube::config::AuthInfo` for extracting `SecretString` fields
/// via `serde_json::to_value` without depending on `secrecy`.
#[derive(Debug, Clone, Default, Deserialize)]
struct RawAuthInfo {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default, rename = "tokenFile")]
    token_file: Option<String>,
    #[serde(default, rename = "client-certificate")]
    client_certificate: Option<String>,
    #[serde(default, rename = "client-certificate-data")]
    client_certificate_data: Option<String>,
    #[serde(default, rename = "client-key")]
    client_key: Option<String>,
    #[serde(default, rename = "client-key-data")]
    client_key_data: Option<String>,
    #[serde(default, rename = "as")]
    impersonate: Option<String>,
    #[serde(default, rename = "as-uid")]
    impersonate_uid: Option<String>,
    #[serde(default, rename = "as-groups")]
    impersonate_groups: Option<Vec<String>>,
    #[serde(default, rename = "as-user-extra")]
    impersonate_user_extra: Option<HashMap<String, Vec<String>>>,
    #[serde(default, rename = "auth-provider")]
    auth_provider: Option<RawAuthProvider>,
    #[serde(default)]
    exec: Option<ExecConfig>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawAuthProvider {
    name: String,
    #[serde(default)]
    config: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct ExecCredentialOutput {
    #[serde(default, rename = "apiVersion")]
    api_version: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    status: Option<ExecCredentialStatus>,
}

#[derive(Debug, Deserialize)]
struct ExecCredentialStatus {
    #[serde(default)]
    token: Option<String>,
    #[serde(default, rename = "clientCertificateData")]
    client_certificate_data: Option<String>,
    #[serde(default, rename = "clientKeyData")]
    client_key_data: Option<String>,
    #[serde(default, rename = "expirationTimestamp")]
    expiration_timestamp: Option<String>,
}

/// Parse all strict `-----BEGIN CERTIFICATE-----` PEM blocks into DER-encoded X.509 byte vectors.
///
/// Non-certificate blocks (such as `PRIVATE KEY` or `TRUSTED CERTIFICATE`) and comments are skipped.
pub fn parse_pem_certificates(pem_bytes: &[u8]) -> Vec<Vec<u8>> {
    const BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
    const END_MARKER: &str = "-----END CERTIFICATE-----";

    let text = String::from_utf8_lossy(pem_bytes);
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64_buf = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == BEGIN_MARKER {
            in_block = true;
            b64_buf.clear();
            continue;
        }
        if line == END_MARKER {
            if in_block {
                if let Ok(der) = BASE64_STANDARD.decode(b64_buf.as_bytes())
                    && !der.is_empty()
                {
                    certs.push(der);
                }
                b64_buf.clear();
                in_block = false;
            }
            continue;
        }
        if in_block {
            for b in line.bytes() {
                if !b.is_ascii_whitespace() {
                    b64_buf.push(b as char);
                }
            }
        }
    }

    certs
}

/// Extract all Subject CommonName (`OID 2.5.4.3`) values from a DER-encoded X.509 certificate
/// using a strict zero-panic pure-Rust RFC 5280 ASN.1 DER parser.
pub fn extract_subject_common_names(der: &[u8]) -> Vec<String> {
    let Some((cert_tag, cert_val, _)) = read_der_tlv(der) else {
        return Vec::new();
    };
    if cert_tag != 0x30 {
        return Vec::new();
    }

    // TBSCertificate SEQUENCE
    let Some((tbs_tag, mut tbs, _)) = read_der_tlv(cert_val) else {
        return Vec::new();
    };
    if tbs_tag != 0x30 {
        return Vec::new();
    }

    // Optional [0] EXPLICIT version (tag 0xA0)
    if let Some((tag, _, rest)) = read_der_tlv(tbs)
        && tag == 0xA0
    {
        tbs = rest;
    }

    // serialNumber (INTEGER 0x02), signature (SEQUENCE 0x30), issuer (SEQUENCE 0x30), validity (SEQUENCE 0x30)
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30] {
        let Some((tag, _, rest)) = read_der_tlv(tbs) else {
            return Vec::new();
        };
        if tag != expected_tag {
            return Vec::new();
        }
        tbs = rest;
    }

    // subject Name (SEQUENCE 0x30)
    let Some((subj_tag, mut subject_bytes, _)) = read_der_tlv(tbs) else {
        return Vec::new();
    };
    if subj_tag != 0x30 {
        return Vec::new();
    }

    const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
    let mut cns = Vec::new();

    // RelativeDistinguishedName SET (0x31)
    while let Some((rdn_tag, mut rdn_bytes, rest_subject)) = read_der_tlv(subject_bytes) {
        subject_bytes = rest_subject;
        if rdn_tag != 0x31 {
            continue;
        }
        // AttributeTypeAndValue SEQUENCE (0x30)
        while let Some((atv_tag, atv_bytes, rest_rdn)) = read_der_tlv(rdn_bytes) {
            rdn_bytes = rest_rdn;
            if atv_tag != 0x30 {
                continue;
            }
            let Some((oid_tag, oid_val, after_oid)) = read_der_tlv(atv_bytes) else {
                continue;
            };
            if oid_tag != 0x06 || oid_val != OID_COMMON_NAME {
                continue;
            }
            let Some((val_tag, val_bytes, _)) = read_der_tlv(after_oid) else {
                continue;
            };
            if let Some(decoded) = decode_asn1_string(val_tag, val_bytes) {
                cns.push(decoded);
            }
        }
    }

    cns
}

/// Returns `true` if `der` matches the expired `DST Root CA X3` root certificate either by
/// exact SHA-256 fingerprint or by RFC 5280 Subject CommonName (`CN=DST Root CA X3`).
pub fn is_dst_root_ca_x3(der: &[u8]) -> bool {
    if sha256_hex(der) == DST_ROOT_CA_X3_SHA256 {
        return true;
    }
    extract_subject_common_names(der)
        .iter()
        .any(|cn| cn == DST_ROOT_CA_X3_CN)
}

/// Remove any expired `DST Root CA X3` certificates from a list of DER-encoded CA certificates
/// and deduplicate remaining entries preserving order.
pub fn filter_out_dst_root_ca_x3(certs_der: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(certs_der.len());
    for der in certs_der {
        if is_dst_root_ca_x3(&der) {
            continue;
        }
        if seen.insert(der.clone()) {
            out.push(der);
        }
    }
    out
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let len_byte = *input.get(1)?;
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let len_slice = input.get(2..2 + num_bytes)?;
        let mut len = 0usize;
        for &b in len_slice {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = header_len.checked_add(len)?;
    let value = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, value, rest))
}

fn decode_asn1_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        // UTF8String, PrintableString, IA5String
        0x0C | 0x13 | 0x16 => std::str::from_utf8(bytes).ok().map(str::to_owned),
        // TeletexString / T61String (Latin-1 byte mapping)
        0x14 => Some(bytes.iter().map(|&b| b as char).collect()),
        // BMPString (UTF-16BE)
        0x1E if bytes.len().is_multiple_of(2) => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

/// Evaluate whether `target` URL matches a comma-separated `NO_PROXY` rule list.
///
/// Supports `*`, IPv4/IPv6 CIDR blocks (`10.0.0.0/8`, `::1/128`), exact IPv4/IPv6 addresses
/// (with optional `:port` / `[::1]:port`), exact hostnames, and domain suffixes
/// (`.example.com`, `*.example.com`, `example.com`) without false-positive substring matches.
pub fn matches_no_proxy(target: &reqwest::Url, no_proxy: &str) -> bool {
    let Some(raw_host) = target.host_str() else {
        return false;
    };
    let host_unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    let host_lower = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();
    let target_ip = host_unbracketed.parse::<IpAddr>().ok();
    let target_port = target.port_or_known_default();

    for raw_token in no_proxy.split(',') {
        let token = raw_token.trim();
        if token.is_empty() {
            continue;
        }
        if token == "*" {
            return true;
        }

        // CIDR match (IPv4 or IPv6)
        if let Some((net_str, prefix_str)) = token.split_once('/') {
            let trimmed_prefix = prefix_str.trim();
            if let (Some(ip), Ok(net_ip), Some(prefix)) = (
                target_ip,
                net_str.trim().parse::<IpAddr>(),
                parse_strict_u8(trimmed_prefix),
            ) && ip_in_cidr(ip, net_ip, prefix)
            {
                return true;
            }
            continue;
        }

        let Some((rule_host_raw, rule_port)) = split_host_and_optional_port(token) else {
            continue;
        };
        if let Some(expected_port) = rule_port
            && target_port != Some(expected_port)
        {
            continue;
        }

        let rule_unbracketed = rule_host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(rule_host_raw);

        if let (Some(t_ip), Ok(r_ip)) = (target_ip, rule_unbracketed.parse::<IpAddr>()) {
            if t_ip == r_ip {
                return true;
            }
            continue;
        }

        let rule_trimmed = rule_unbracketed.trim();
        let rule_clean = rule_trimmed
            .strip_prefix("*.")
            .or_else(|| rule_trimmed.strip_prefix('.'))
            .unwrap_or(rule_trimmed)
            .trim_end_matches('.')
            .to_ascii_lowercase();

        if rule_clean.is_empty() {
            continue;
        }

        if host_lower == rule_clean
            || (host_lower.len() > rule_clean.len()
                && host_lower.ends_with(&rule_clean)
                && host_lower.as_bytes()[host_lower.len() - rule_clean.len() - 1] == b'.')
        {
            return true;
        }
    }

    false
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok()
}

fn parse_strict_u8(raw: &str) -> Option<u8> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u8>().ok()
}

fn split_host_and_optional_port(token: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = token.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        if inside.is_empty() {
            return None;
        }
        if after.is_empty() {
            return Some((inside, None));
        }
        let port_str = after.strip_prefix(':')?;
        let port = parse_strict_port(port_str)?;
        return Some((inside, Some(port)));
    }

    // Bare IPv6 address without brackets has multiple colons; never split port on it.
    if token.matches(':').count() > 1 {
        return Some((token, None));
    }

    if let Some((host, port_str)) = token.rsplit_once(':') {
        let port = parse_strict_port(port_str)?;
        return Some((host, Some(port)));
    }

    Some((token, None))
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip4), IpAddr::V4(net4)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(ip4) & mask) == (u32::from(net4) & mask)
        }
        (IpAddr::V6(ip6), IpAddr::V6(net6)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(ip6) & mask) == (u128::from(net6) & mask)
        }
        _ => false,
    }
}

/// Resolve the active proxy URL according to OpenLens precedence and `NO_PROXY` rules:
/// 1. Per-cluster `cluster_prefs.https_proxy` (non-empty trimmed)
/// 2. Global `options.global_https_proxy` (non-empty trimmed)
/// 3. Kubeconfig `cluster.proxy-url` (non-empty trimmed)
/// 4. Environment `HTTPS_PROXY` / `https_proxy` (non-empty trimmed)
///
/// Validates proxy URL scheme (`http`, `https`, `socks5`, `socks5h`) and non-empty host,
/// and returns `Ok(None)` when `target_server` matches `no_proxy`.
pub fn resolve_effective_proxy(
    target_server: &str,
    kubeconfig_proxy: Option<&str>,
    cluster_prefs: &ClusterPreferences,
    options: &ClientBuildOptions,
) -> KubeResult<Option<String>> {
    let candidate = nonempty_trimmed(cluster_prefs.https_proxy.as_deref())
        .or_else(|| nonempty_trimmed(options.global_https_proxy.as_deref()))
        .or_else(|| nonempty_trimmed(kubeconfig_proxy))
        .or_else(|| {
            std::env::var("HTTPS_PROXY")
                .ok()
                .and_then(|s| nonempty_trimmed(Some(&s)))
        })
        .or_else(|| {
            std::env::var("https_proxy")
                .ok()
                .and_then(|s| nonempty_trimmed(Some(&s)))
        });

    let Some(proxy_str) = candidate else {
        return Ok(None);
    };

    let redacted = redact_proxy_url(&proxy_str);
    // Reject embedded control/whitespace characters that WHATWG `reqwest::Url::parse` silently
    // strips or percent-encodes, which would fail RFC 3986 `http::Uri` parsing in `build_cluster_clients`.
    if proxy_str.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(KubeError::Proxy(format!(
            "invalid proxy URI '{redacted}': contains whitespace or control characters"
        )));
    }

    let parsed_proxy = reqwest::Url::parse(&proxy_str)
        .map_err(|e| KubeError::Proxy(format!("invalid proxy URL '{redacted}': {e}")))?;

    // Reject non-hierarchical URLs (e.g., `user:pass@host:port`, `socks5:user:pass@host:port`,
    // or `http:host:port/a://b`) BEFORE formatting `parsed_proxy.scheme()`, because `Url::parse`
    // treats a bare username before `:` as the URL scheme and accepts `http:host` without `//`.
    let Some((raw_scheme, rest)) = proxy_str.split_once("://") else {
        return Err(KubeError::Proxy(format!(
            "invalid proxy URL '{redacted}': missing scheme delimiter '://'"
        )));
    };
    if parsed_proxy.cannot_be_a_base() || !raw_scheme.eq_ignore_ascii_case(parsed_proxy.scheme()) {
        return Err(KubeError::Proxy(format!(
            "invalid proxy URL '{redacted}': missing scheme delimiter '://'"
        )));
    }

    if !matches!(
        parsed_proxy.scheme(),
        "http" | "https" | "socks5" | "socks5h"
    ) {
        return Err(KubeError::Proxy(format!(
            "unsupported proxy scheme '{}' in proxy URL '{redacted}'",
            parsed_proxy.scheme()
        )));
    }
    if parsed_proxy.host_str().is_none_or(str::is_empty) {
        return Err(KubeError::Proxy(format!(
            "proxy URL '{redacted}' is missing host"
        )));
    }

    // Normalize the URI scheme to lowercase (RFC 3986 §3.1) while preserving the rest of the
    // proxy URI verbatim so `http::Uri` / `kube-client` (`"socks5" | "socks5h"`) accept valid
    // uppercase/mixed-case proxy schemes identically to `reqwest::Url`.
    let normalized_proxy = format!("{}://{rest}", parsed_proxy.scheme());
    let redacted_normalized = redact_proxy_url(&normalized_proxy);

    // Verify strict RFC 3986 `http::Uri` and `reqwest::Proxy` compatibility identically to
    // `build_cluster_clients` so `update_cluster_preferences` never commits an unusable proxy URI.
    if let Err(err) = normalized_proxy.parse().map(kube::Config::new) {
        return Err(KubeError::Proxy(format!(
            "invalid proxy URI '{redacted_normalized}': {err}"
        )));
    }
    reqwest::Proxy::all(&normalized_proxy).map_err(|e| {
        KubeError::Proxy(format!(
            "invalid proxy '{redacted_normalized}': {}",
            e.without_url()
        ))
    })?;

    let no_proxy_str = match &options.no_proxy_override {
        Some(explicit) => Some(explicit.clone()),
        None => std::env::var("NO_PROXY")
            .ok()
            .and_then(|s| nonempty_trimmed(Some(&s)))
            .or_else(|| {
                std::env::var("no_proxy")
                    .ok()
                    .and_then(|s| nonempty_trimmed(Some(&s)))
            }),
    };

    if let Some(np) = no_proxy_str
        && let Ok(target_url) = reqwest::Url::parse(target_server)
        && matches_no_proxy(&target_url, &np)
    {
        return Ok(None);
    }

    Ok(Some(normalized_proxy))
}

/// Build paired `kube::Client` and `reqwest::Client` instances for an isolated single-context
/// kubeconfig, enforcing identical auth, TLS/CA (excluding `DST Root CA X3`), timeout, and
/// proxy settings across both clients.
pub async fn build_cluster_clients(
    kubeconfig_path: &Path,
    isolated_kubeconfig: &Kubeconfig,
    cluster_prefs: &ClusterPreferences,
    options: &ClientBuildOptions,
) -> KubeResult<BuiltClusterClients> {
    let raw_kubeconfig_dir = kubeconfig_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let kubeconfig_dir = absolutize_dir(raw_kubeconfig_dir);

    let mut kc = isolated_kubeconfig.clone();
    resolve_relative_paths(&mut kc, &kubeconfig_dir);

    let context_name = kc
        .current_context
        .clone()
        .or_else(|| kc.contexts.first().map(|c| c.name.clone()))
        .ok_or_else(|| KubeError::Kubeconfig("kubeconfig has no context".to_owned()))?;

    let named_context = kc
        .contexts
        .iter()
        .find(|c| c.name == context_name)
        .ok_or_else(|| KubeError::ContextNotFound(context_name.clone()))?;

    let ctx_inner = named_context
        .context
        .as_ref()
        .ok_or_else(|| KubeError::Kubeconfig(format!("context '{context_name}' is empty")))?;

    let default_namespace = nonempty_trimmed(ctx_inner.namespace.as_deref());
    let cluster_name = ctx_inner.cluster.clone();
    let user_name = ctx_inner.user.clone();

    let cluster_ref = kc
        .clusters
        .iter()
        .find(|c| c.name == cluster_name)
        .and_then(|c| c.cluster.as_ref())
        .ok_or_else(|| {
            KubeError::Kubeconfig(format!(
                "cluster '{cluster_name}' not found for context '{context_name}'"
            ))
        })?
        .clone();

    let api_server = nonempty_trimmed(cluster_ref.server.as_deref()).ok_or_else(|| {
        KubeError::Kubeconfig(format!("cluster '{cluster_name}' has no server URL"))
    })?;
    let api_base_url = api_server.trim_end_matches('/').to_owned();

    let effective_proxy = resolve_effective_proxy(
        &api_server,
        cluster_ref.proxy_url.as_deref(),
        cluster_prefs,
        options,
    )?;

    let effective_insecure_tls =
        cluster_ref.insecure_skip_tls_verify.unwrap_or(false) || options.allow_untrusted_cas;
    let disable_compression = cluster_ref.disable_compression.unwrap_or(false);
    let timeout = options.request_timeout.unwrap_or(DEFAULT_REQUEST_TIMEOUT);

    // Resolve user credentials explicitly for both kube::Client and reqwest::Client.
    let mut auth_info = user_name
        .as_deref()
        .and_then(|uname| kc.auth_infos.iter().find(|u| u.name == uname))
        .and_then(|u| u.auth_info.clone())
        .unwrap_or_default();

    let auth_ctx = AuthResolveContext {
        cluster: &cluster_ref,
        kubeconfig_dir: &kubeconfig_dir,
        cluster_prefs,
        options,
        effective_insecure_tls,
        timeout,
    };
    let resolved_auth = resolve_auth_info(&mut auth_info, &auth_ctx).await?;

    // Resolve TLS root CAs (custom CA vs filtered OS CAs excluding DST Root CA X3).
    let root_certs: Option<Vec<Vec<u8>>> = if effective_insecure_tls {
        None
    } else {
        resolve_root_ca_certs(
            &cluster_ref,
            effective_proxy.as_deref(),
            options.system_ca_file_override.as_deref(),
        )?
    };

    // Construct `kube::Config` directly via `kube::Config::new` rather than
    // `kube::Config::from_custom_kubeconfig` so `kube-client` never reads ambient
    // `HTTPS_PROXY`/`NO_PROXY` env vars (which would bypass our precedence, reject
    // whitespace-padded env proxies, or fail on empty `NO_PROXY` segments) and never reads
    // or decodes cluster CA data when `effective_insecure_tls` is enabled.
    let mut kube_config = api_server
        .parse()
        .map(kube::Config::new)
        .map_err(|e| KubeError::Kubeconfig(format!("failed to parse cluster url: {e}")))?;
    kube_config.default_namespace = default_namespace
        .clone()
        .unwrap_or_else(|| "default".to_owned());
    kube_config.auth_info = auth_info;
    kube_config.tls_server_name = nonempty_trimmed(cluster_ref.tls_server_name.as_deref());

    // CRITICAL: disable kube 5.3.0's 15-retry / 1000s default RetryPolicy!
    kube_config.default_retry = false;
    kube_config.connect_timeout = Some(timeout);
    kube_config.write_timeout = Some(timeout);
    // Keep `read_timeout = None` so shared M2B 600s idle watches never break;
    // non-watch RPCs enforce `request_timeout` explicitly via `tokio::time::timeout`.
    kube_config.read_timeout = None;
    kube_config.accept_invalid_certs = effective_insecure_tls;
    kube_config.root_cert = root_certs.clone();
    kube_config.root_cert_file = None;
    kube_config.disable_compression = disable_compression;
    kube_config.proxy_url = match &effective_proxy {
        Some(proxy_str) => {
            let redacted = redact_proxy_url(proxy_str);
            Some(
                proxy_str
                    .parse()
                    .map_err(|e| KubeError::Proxy(format!("invalid proxy URI '{redacted}': {e}")))?,
            )
        }
        None => None,
    };

    // Build matching reqwest::Client
    let mut req_builder = reqwest::Client::builder()
        .connect_timeout(timeout)
        .timeout(timeout)
        .gzip(!disable_compression)
        // Always disable implicit env proxy first, then attach resolved proxy explicitly if active.
        .no_proxy();

    if let Some(ref proxy_str) = effective_proxy {
        let redacted = redact_proxy_url(proxy_str);
        let proxy = reqwest::Proxy::all(proxy_str).map_err(|e| {
            KubeError::Proxy(format!("invalid proxy '{redacted}': {}", e.without_url()))
        })?;
        req_builder = req_builder.proxy(proxy);
    }

    if effective_insecure_tls {
        req_builder = req_builder.tls_danger_accept_invalid_certs(true);
    } else if let Some(ref ders) = root_certs {
        let mut req_certs = Vec::with_capacity(ders.len());
        for der in ders {
            let cert = reqwest::Certificate::from_der(der)
                .map_err(|e| KubeError::Tls(format!("invalid DER CA certificate: {e}")))?;
            req_certs.push(cert);
        }
        req_builder = req_builder.tls_certs_only(req_certs);
    }

    if let Some(ref identity_pem) = resolved_auth.client_identity_pem {
        let identity = reqwest::Identity::from_pem(identity_pem)
            .map_err(|e| KubeError::Auth(format!("invalid client mTLS certificate/key PEM: {e}")))?;
        req_builder = req_builder.identity(identity);
    }

    if !resolved_auth.default_headers.is_empty() {
        req_builder = req_builder.default_headers(resolved_auth.default_headers.clone());
    }

    let http_client = req_builder
        .build()
        .map_err(|e| KubeError::Tls(format!("failed to construct HTTP client: {}", e.without_url())))?;

    // Wrap kube::Client::try_from in spawn_blocking so OIDC refresh or TLS init never blocks Tokio.
    let kube_client = tokio::task::spawn_blocking(move || kube::Client::try_from(kube_config))
        .await
        .map_err(|e| KubeError::Kubeconfig(format!("client builder task panicked: {e}")))?
        .map_err(KubeError::from)?;

    Ok(BuiltClusterClients {
        kube_client,
        http_client,
        default_headers: resolved_auth.default_headers,
        api_base_url,
        default_namespace,
        effective_proxy,
        effective_insecure_tls,
        request_timeout: timeout,
        credential_expiration: resolved_auth.credential_expiration,
    })
}

struct ResolvedAuth {
    default_headers: HeaderMap,
    client_identity_pem: Option<Vec<u8>>,
    credential_expiration: Option<jiff::Timestamp>,
}

struct AuthResolveContext<'a> {
    cluster: &'a Cluster,
    kubeconfig_dir: &'a Path,
    cluster_prefs: &'a ClusterPreferences,
    options: &'a ClientBuildOptions,
    effective_insecure_tls: bool,
    timeout: Duration,
}

async fn resolve_auth_info(
    auth_info: &mut AuthInfo,
    ctx: &AuthResolveContext<'_>,
) -> KubeResult<ResolvedAuth> {
    let mut auth_json = serde_json::to_value(&*auth_info)?;
    let raw: RawAuthInfo = serde_json::from_value(auth_json.clone())?;

    let mut headers = HeaderMap::new();
    let mut credential_expiration = None;

    // 1. Static client mTLS cert/key (may be overridden by exec plugin cert/key below).
    // Normalize single-line base64 onto `auth_json` (or strip empty keys) so `kube-client`'s
    // strict base64 decoder matches `decode_base64_ignoring_ws` + `nonempty_trimmed`.
    let mut client_identity_pem = if let Some((cert_pem, key_pem)) =
        resolve_static_client_identity(&raw)?
    {
        let mut combined = Vec::with_capacity(cert_pem.len() + key_pem.len() + 2);
        combined.extend_from_slice(&cert_pem);
        combined.push(b'\n');
        combined.extend_from_slice(&key_pem);

        if let Some(obj) = auth_json.as_object_mut() {
            obj.insert(
                "client-certificate-data".to_owned(),
                serde_json::Value::String(BASE64_STANDARD.encode(&cert_pem)),
            );
            obj.insert(
                "client-key-data".to_owned(),
                serde_json::Value::String(BASE64_STANDARD.encode(&key_pem)),
            );
            obj.remove("client-certificate");
            obj.remove("client-key");
        }
        Some(combined)
    } else {
        clear_auth_json_keys(
            &mut auth_json,
            &[
                "client-certificate-data",
                "client-key-data",
                "client-certificate",
                "client-key",
            ],
        );
        None
    };

    // 2. HTTP / credential auth resolution in deterministic precedence order:
    //    auth-provider (oidc/gcp) -> exec -> inline token -> tokenFile -> basic auth -> anonymous
    let mut bearer_token: Option<String> = None;
    let mut basic_header: Option<String> = None;

    if let Some(ref provider) = raw.auth_provider {
        match provider.name.as_str() {
            "oidc" => {
                // Normalize `idp-certificate-authority-data` (strip whitespace / remove if empty)
                // and `idp-certificate-authority` on `auth_json` so `kube-client` never fails
                // decoding padded or multi-line base64.
                if let Some(cfg_obj) = auth_provider_config_object_mut(&mut auth_json) {
                    if let Some(raw_ca_data) = provider.config.get("idp-certificate-authority-data") {
                        let compact: String = raw_ca_data
                            .chars()
                            .filter(|c| !c.is_ascii_whitespace())
                            .collect();
                        if compact.is_empty() {
                            cfg_obj.remove("idp-certificate-authority-data");
                        } else {
                            cfg_obj.insert(
                                "idp-certificate-authority-data".to_owned(),
                                serde_json::Value::String(compact),
                            );
                        }
                    }
                    if let Some(raw_ca_path) = provider.config.get("idp-certificate-authority") {
                        let trimmed = raw_ca_path.trim();
                        if trimmed.is_empty() {
                            cfg_obj.remove("idp-certificate-authority");
                        } else {
                            cfg_obj.insert(
                                "idp-certificate-authority".to_owned(),
                                serde_json::Value::String(trimmed.to_owned()),
                            );
                        }
                    }
                }

                let issuer_url = nonempty_trimmed(
                    provider.config.get("idp-issuer-url").map(String::as_str),
                );
                let client_id =
                    nonempty_trimmed(provider.config.get("client-id").map(String::as_str));
                let refresh_token = nonempty_trimmed(
                    provider.config.get("refresh-token").map(String::as_str),
                );
                let client_secret = provider
                    .config
                    .get("client-secret")
                    .map(|s| s.trim().to_owned());
                let extra_scopes = nonempty_trimmed(
                    provider.config.get("extra-scopes").map(String::as_str),
                );
                let can_refresh =
                    issuer_url.is_some() && client_id.is_some() && refresh_token.is_some();

                if let Some(id_token) =
                    nonempty_trimmed(provider.config.get("id-token").map(String::as_str))
                {
                    let exp = jwt_expiration(&id_token);
                    let is_expired_jwt =
                        exp.is_some_and(|e| e.as_second() <= jiff::Timestamp::now().as_second() + 60);

                    if is_expired_jwt
                        && let (Some(issuer), Some(cid), Some(rt)) = (
                            issuer_url.as_deref(),
                            client_id.as_deref(),
                            refresh_token.as_deref(),
                        )
                    {
                        let refreshed = refresh_oidc_id_token(
                            &provider.config,
                            issuer,
                            cid,
                            client_secret.as_deref(),
                            rt,
                            extra_scopes.as_deref(),
                            ctx,
                        )
                        .await?;
                        bearer_token = Some(refreshed.id_token.clone());
                        credential_expiration = refreshed.expiration;
                        apply_oidc_refresh_to_auth_json(
                            &mut auth_json,
                            refreshed,
                            issuer,
                            cid,
                            client_secret.as_deref(),
                            rt,
                        );
                    } else if exp.is_some()
                        && !is_expired_jwt
                        && can_refresh
                        && client_secret.is_some()
                    {
                        // Valid future JWT with full refresh credentials: keep `auth-provider`
                        // intact so `kube_client` uses the cached JWT immediately AND stays
                        // auto-refreshable when it expires.
                        bearer_token = Some(id_token.clone());
                        credential_expiration = exp;
                        if let Some(cfg_obj) = auth_provider_config_object_mut(&mut auth_json) {
                            cfg_obj.insert(
                                "id-token".to_owned(),
                                serde_json::Value::String(id_token),
                            );
                            if let Some(issuer) = issuer_url {
                                cfg_obj.insert(
                                    "idp-issuer-url".to_owned(),
                                    serde_json::Value::String(
                                        issuer.trim_end_matches('/').to_owned(),
                                    ),
                                );
                            }
                            if let Some(cid) = client_id {
                                cfg_obj.insert(
                                    "client-id".to_owned(),
                                    serde_json::Value::String(cid),
                                );
                            }
                            if let Some(sec) = client_secret {
                                cfg_obj.insert(
                                    "client-secret".to_owned(),
                                    serde_json::Value::String(sec),
                                );
                            }
                            if let Some(rt) = refresh_token {
                                cfg_obj.insert(
                                    "refresh-token".to_owned(),
                                    serde_json::Value::String(rt),
                                );
                            }
                        }
                        clear_auth_json_keys(
                            &mut auth_json,
                            &["exec", "token", "tokenFile", "username", "password"],
                        );
                    } else {
                        // Promote static/non-JWT id-token directly so kube-client accepts non-JWT or static tokens.
                        bearer_token = Some(id_token.clone());
                        credential_expiration = exp;
                        set_auth_json_token(&mut auth_json, &id_token);
                        clear_auth_json_keys(
                            &mut auth_json,
                            &["auth-provider", "exec", "tokenFile", "username", "password"],
                        );
                    }
                } else if let Some(access_token) =
                    nonempty_trimmed(provider.config.get("access-token").map(String::as_str))
                {
                    bearer_token = Some(access_token.clone());
                    set_auth_json_token(&mut auth_json, &access_token);
                    clear_auth_json_keys(
                        &mut auth_json,
                        &["auth-provider", "exec", "tokenFile", "username", "password"],
                    );
                } else if let (Some(issuer), Some(cid), Some(rt)) = (
                    issuer_url.as_deref(),
                    client_id.as_deref(),
                    refresh_token.as_deref(),
                ) {
                    let refreshed = refresh_oidc_id_token(
                        &provider.config,
                        issuer,
                        cid,
                        client_secret.as_deref(),
                        rt,
                        extra_scopes.as_deref(),
                        ctx,
                    )
                    .await?;
                    bearer_token = Some(refreshed.id_token.clone());
                    credential_expiration = refreshed.expiration;
                    apply_oidc_refresh_to_auth_json(
                        &mut auth_json,
                        refreshed,
                        issuer,
                        cid,
                        client_secret.as_deref(),
                        rt,
                    );
                } else {
                    return Err(KubeError::Auth(
                        "OIDC auth-provider missing id-token or access-token".to_owned(),
                    ));
                }
            }
            "gcp" => {
                let id_token =
                    nonempty_trimmed(provider.config.get("id-token").map(String::as_str));
                let access_token =
                    nonempty_trimmed(provider.config.get("access-token").map(String::as_str));
                let parsed_expiry =
                    nonempty_trimmed(provider.config.get("expiry").map(String::as_str))
                        .and_then(|s| s.parse::<jiff::Timestamp>().ok());
                let cmd_path =
                    nonempty_trimmed(provider.config.get("cmd-path").map(String::as_str));

                if let Some(tok) = id_token {
                    bearer_token = Some(tok.clone());
                    set_auth_json_token(&mut auth_json, &tok);
                    clear_auth_json_keys(
                        &mut auth_json,
                        &["auth-provider", "exec", "tokenFile", "username", "password"],
                    );
                } else if let Some(tok) = access_token
                    && (cmd_path.is_none()
                        || parsed_expiry.is_some_and(|exp| {
                            jiff::Timestamp::now() + jiff::SignedDuration::from_secs(60) < exp
                        }))
                {
                    bearer_token = Some(tok.clone());
                    credential_expiration = parsed_expiry;
                    if let Some(raw_cmd) = cmd_path {
                        // Cached token is still valid and `cmd-path` is configured: keep
                        // `auth-provider` intact (with normalized values and any empty `id-token`
                        // stripped) so `kube_client` uses the cached token without running
                        // `cmd-path` now AND auto-refreshes before expiry.
                        let resolved_cmd = resolve_command_path(&raw_cmd, ctx.kubeconfig_dir);
                        if let Some(cfg_obj) = auth_provider_config_object_mut(&mut auth_json) {
                            cfg_obj.remove("id-token");
                            cfg_obj.insert(
                                "access-token".to_owned(),
                                serde_json::Value::String(tok),
                            );
                            if let Some(exp) = parsed_expiry {
                                cfg_obj.insert(
                                    "expiry".to_owned(),
                                    serde_json::Value::String(exp.to_string()),
                                );
                            }
                            cfg_obj.insert(
                                "cmd-path".to_owned(),
                                serde_json::Value::String(resolved_cmd),
                            );
                            normalize_gcp_space_delimited_cfg(cfg_obj, "cmd-args");
                            normalize_gcp_space_delimited_cfg(cfg_obj, "cmd-drop-env");
                            normalize_gcp_trimmed_cfg(cfg_obj, "token-key");
                            normalize_gcp_trimmed_cfg(cfg_obj, "expiry-key");
                        }
                        clear_auth_json_keys(
                            &mut auth_json,
                            &["exec", "token", "tokenFile", "username", "password"],
                        );
                    } else {
                        // Static GCP access-token without `cmd-path`.
                        set_auth_json_token(&mut auth_json, &tok);
                        clear_auth_json_keys(
                            &mut auth_json,
                            &["auth-provider", "exec", "tokenFile", "username", "password"],
                        );
                    }
                } else if let Some(raw_cmd) = cmd_path {
                    let gcp_out =
                        execute_gcp_cmd_plugin(&provider.config, &raw_cmd, ctx.kubeconfig_dir)
                            .await?;
                    bearer_token = Some(gcp_out.token.clone());
                    credential_expiration = gcp_out.expiry;

                    if let Some(exp) = gcp_out.expiry
                        && jiff::Timestamp::now() + jiff::SignedDuration::from_secs(60) < exp
                    {
                        // Write refreshed `access-token` and `expiry` back into `auth-provider`
                        // only when `exp > now + 60s` (matching `kube-client 5.3.0`'s `SIXTY_SEC`
                        // threshold) so `kube_client` uses the exact same fresh token without
                        // re-executing `cmd-path`, while staying auto-refreshable later.
                        if let Some(cfg_obj) = auth_provider_config_object_mut(&mut auth_json) {
                            cfg_obj.remove("id-token");
                            cfg_obj.insert(
                                "access-token".to_owned(),
                                serde_json::Value::String(gcp_out.token),
                            );
                            cfg_obj.insert(
                                "expiry".to_owned(),
                                serde_json::Value::String(exp.to_string()),
                            );
                            cfg_obj.insert(
                                "cmd-path".to_owned(),
                                serde_json::Value::String(gcp_out.resolved_cmd_path),
                            );
                            normalize_gcp_space_delimited_cfg(cfg_obj, "cmd-args");
                            normalize_gcp_space_delimited_cfg(cfg_obj, "cmd-drop-env");
                            normalize_gcp_trimmed_cfg(cfg_obj, "token-key");
                            normalize_gcp_trimmed_cfg(cfg_obj, "expiry-key");
                        }
                        clear_auth_json_keys(
                            &mut auth_json,
                            &["exec", "token", "tokenFile", "username", "password"],
                        );
                    } else {
                        // Without `expiry-key`, or when `expiry <= now + 60s` (`kube-client`'s
                        // `SIXTY_SEC` refresh window), `kube-client` would immediately re-execute
                        // `cmd-path` inside `Client::try_from` and on every request; promote
                        // directly so both clients share the single invocation's token.
                        set_auth_json_token(&mut auth_json, &gcp_out.token);
                        clear_auth_json_keys(
                            &mut auth_json,
                            &["auth-provider", "exec", "tokenFile", "username", "password"],
                        );
                    }
                } else {
                    return Err(KubeError::Auth(
                        "GCP auth-provider missing token and cmd-path".to_owned(),
                    ));
                }
            }
            other => {
                return Err(KubeError::Auth(format!(
                    "unsupported auth-provider '{other}'"
                )));
            }
        }
    } else if let Some(ref exec_cfg) = raw.exec {
        let exec_out = execute_exec_plugin(exec_cfg, ctx.cluster, ctx.kubeconfig_dir).await?;
        credential_expiration = exec_out.expiration;

        if let Some((cert_pem, key_pem)) = exec_out.client_cert_and_key_pem {
            let mut combined = Vec::with_capacity(cert_pem.len() + key_pem.len() + 2);
            combined.extend_from_slice(&cert_pem);
            combined.push(b'\n');
            combined.extend_from_slice(&key_pem);
            client_identity_pem = Some(combined);

            if let Some(obj) = auth_json.as_object_mut() {
                obj.insert(
                    "client-certificate-data".to_owned(),
                    serde_json::Value::String(BASE64_STANDARD.encode(&cert_pem)),
                );
                obj.insert(
                    "client-key-data".to_owned(),
                    serde_json::Value::String(BASE64_STANDARD.encode(&key_pem)),
                );
                obj.remove("client-certificate");
                obj.remove("client-key");
            }
        }

        if let Some(tok) = exec_out.token {
            bearer_token = Some(tok.clone());
            set_auth_json_token(&mut auth_json, &tok);
            clear_auth_json_keys(&mut auth_json, &["exec", "tokenFile", "username", "password"]);
        } else {
            // Cert-only exec plugin: strip any stale kubeconfig bearer/basic credentials so
            // `kube_client` and `http_client` never diverge.
            clear_auth_json_keys(
                &mut auth_json,
                &["exec", "token", "tokenFile", "username", "password"],
            );
        }
    } else if let Some(raw_tok) = raw.token.as_deref().filter(|t| !t.is_empty()) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            return Err(KubeError::Auth(
                "kubeconfig user 'token' is empty or whitespace-only".to_owned(),
            ));
        }
        bearer_token = Some(tok.to_owned());
        set_auth_json_token(&mut auth_json, tok);
        clear_auth_json_keys(&mut auth_json, &["tokenFile", "username", "password"]);
    } else if let Some(token_file_path) = nonempty_trimmed(raw.token_file.as_deref()) {
        let raw_contents = fs::read_to_string(&token_file_path).map_err(|e| {
            KubeError::Auth(format!(
                "failed to read tokenFile '{token_file_path}': {e}"
            ))
        })?;
        let trimmed = raw_contents.trim();
        if trimmed.is_empty() {
            return Err(KubeError::Auth(format!(
                "tokenFile '{token_file_path}' is empty"
            )));
        }
        bearer_token = Some(trimmed.to_owned());
        // Promote trimmed token to inline `token` so kube-client never hits InvalidHeaderValue on `\n`.
        set_auth_json_token(&mut auth_json, trimmed);
        clear_auth_json_keys(&mut auth_json, &["tokenFile", "username", "password"]);
    } else if let Some(username) = raw.username.as_deref().filter(|u| !u.is_empty()) {
        // Clear any Go zero-value empty `token: ""` or `tokenFile: ""` so `kube_client`
        // never sends an empty `Bearer ` header instead of Basic auth.
        clear_auth_json_keys(&mut auth_json, &["token", "tokenFile"]);
        let password = raw.password.as_deref().unwrap_or("");
        // Normalize missing `password` to `""` on `auth_json` so `kube::Client` (which requires
        // both `username` and `password` to be `Some`) sends the exact same `Basic {user}:` header
        // as `http_request` and Kubernetes `client-go`.
        if raw.password.is_none()
            && let Some(obj) = auth_json.as_object_mut()
        {
            obj.insert(
                "password".to_owned(),
                serde_json::Value::String(String::new()),
            );
        }
        let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
        basic_header = Some(format!("Basic {encoded}"));
    } else {
        // Strip empty `token`/`tokenFile`/`username` or orphan `password` so `kube_client`
        // matches `http_request` (anonymous / mTLS-only).
        clear_auth_json_keys(
            &mut auth_json,
            &["token", "tokenFile", "username", "password"],
        );
    }

    if let Some(tok) = bearer_token {
        let mut hv = HeaderValue::from_str(&format!("Bearer {tok}")).map_err(|e| {
            KubeError::Auth(format!("invalid Bearer token header value: {e}"))
        })?;
        hv.set_sensitive(true);
        headers.insert(AUTHORIZATION, hv);
    } else if let Some(basic) = basic_header {
        let mut hv = HeaderValue::from_str(&basic).map_err(|e| {
            KubeError::Auth(format!("invalid Basic auth header value: {e}"))
        })?;
        hv.set_sensitive(true);
        headers.insert(AUTHORIZATION, hv);
    }

    // Forward impersonation headers onto reqwest default_headers identically to `kube::Client`,
    // normalizing/stripping empty Go zero-value strings so neither client sends bogus empty headers.
    if let Some(user) = nonempty_trimmed(raw.impersonate.as_deref()) {
        let hv = HeaderValue::from_str(&user).map_err(|e| {
            KubeError::Auth(format!("invalid impersonate-user header value: {e}"))
        })?;
        headers.insert(HeaderName::from_static("impersonate-user"), hv);
        if let Some(obj) = auth_json.as_object_mut() {
            obj.insert("as".to_owned(), serde_json::Value::String(user));
        }
    } else {
        clear_auth_json_keys(&mut auth_json, &["as"]);
    }
    if let Some(uid) = nonempty_trimmed(raw.impersonate_uid.as_deref()) {
        let hv = HeaderValue::from_str(&uid).map_err(|e| {
            KubeError::Auth(format!("invalid impersonate-uid header value: {e}"))
        })?;
        headers.insert(HeaderName::from_static("impersonate-uid"), hv);
        if let Some(obj) = auth_json.as_object_mut() {
            obj.insert("as-uid".to_owned(), serde_json::Value::String(uid));
        }
    } else {
        clear_auth_json_keys(&mut auth_json, &["as-uid"]);
    }
    if let Some(ref groups) = raw.impersonate_groups {
        let normalized_groups: Vec<String> = groups
            .iter()
            .filter_map(|g| nonempty_trimmed(Some(g.as_str())))
            .collect();
        if normalized_groups.is_empty() {
            clear_auth_json_keys(&mut auth_json, &["as-groups"]);
        } else {
            for group in &normalized_groups {
                let hv = HeaderValue::from_str(group).map_err(|e| {
                    KubeError::Auth(format!("invalid impersonate-group header value: {e}"))
                })?;
                headers.append(HeaderName::from_static("impersonate-group"), hv);
            }
            if let Some(obj) = auth_json.as_object_mut() {
                obj.insert(
                    "as-groups".to_owned(),
                    serde_json::Value::Array(
                        normalized_groups
                            .into_iter()
                            .map(serde_json::Value::String)
                            .collect(),
                    ),
                );
            }
        }
    }
    if let Some(ref extra) = raw.impersonate_user_extra {
        for (extra_key, extra_values) in extra {
            let header_name = impersonate_extra_header_name(extra_key)?;
            for val in extra_values {
                let hv = HeaderValue::from_str(val).map_err(|e| {
                    KubeError::Auth(format!(
                        "invalid impersonate-extra header value for key '{extra_key}': {e}"
                    ))
                })?;
                headers.append(header_name.clone(), hv);
            }
        }
    }

    // Reconstruct updated kube::config::AuthInfo cleanly from JSON.
    *auth_info = serde_json::from_value::<AuthInfo>(auth_json)?;

    Ok(ResolvedAuth {
        default_headers: headers,
        client_identity_pem,
        credential_expiration,
    })
}

fn resolve_static_client_identity(raw: &RawAuthInfo) -> KubeResult<Option<(Vec<u8>, Vec<u8>)>> {
    let cert_pem = if let Some(b64) = nonempty_trimmed(raw.client_certificate_data.as_deref()) {
        let decoded = decode_base64_ignoring_ws(&b64).map_err(|e| {
            KubeError::Auth(format!("invalid base64 in client-certificate-data: {e}"))
        })?;
        Some(decoded)
    } else if let Some(path) = nonempty_trimmed(raw.client_certificate.as_deref()) {
        let bytes = fs::read(&path).map_err(|e| {
            KubeError::Auth(format!("failed to read client-certificate '{path}': {e}"))
        })?;
        Some(bytes)
    } else {
        None
    };

    let key_pem = if let Some(b64) = nonempty_trimmed(raw.client_key_data.as_deref()) {
        let decoded = decode_base64_ignoring_ws(&b64).map_err(|e| {
            KubeError::Auth(format!("invalid base64 in client-key-data: {e}"))
        })?;
        Some(decoded)
    } else if let Some(path) = nonempty_trimmed(raw.client_key.as_deref()) {
        let bytes = fs::read(&path)
            .map_err(|e| KubeError::Auth(format!("failed to read client-key '{path}': {e}")))?;
        Some(bytes)
    } else {
        None
    };

    match (cert_pem, key_pem) {
        (Some(cert), Some(key)) => {
            if cert.is_empty() || key.is_empty() {
                return Err(KubeError::Auth(
                    "client certificate or client key PEM is empty".to_owned(),
                ));
            }
            Ok(Some((cert, key)))
        }
        (Some(_), None) => Err(KubeError::Auth(
            "client certificate configured without matching client key".to_owned(),
        )),
        (None, Some(_)) => Err(KubeError::Auth(
            "client key configured without matching client certificate".to_owned(),
        )),
        (None, None) => Ok(None),
    }
}

struct ResolvedExecResult {
    token: Option<String>,
    client_cert_and_key_pem: Option<(Vec<u8>, Vec<u8>)>,
    expiration: Option<jiff::Timestamp>,
}

async fn execute_exec_plugin(
    exec: &ExecConfig,
    cluster: &Cluster,
    kubeconfig_dir: &Path,
) -> KubeResult<ResolvedExecResult> {
    let raw_cmd = nonempty_trimmed(exec.command.as_deref())
        .ok_or_else(|| KubeError::Auth("exec credential config is missing 'command'".to_owned()))?;

    let command_path = {
        let has_sep = raw_cmd.contains('/') || raw_cmd.contains(std::path::MAIN_SEPARATOR);
        let p = Path::new(&raw_cmd);
        if has_sep && p.is_relative() {
            kubeconfig_dir.join(p).to_string_lossy().into_owned()
        } else {
            raw_cmd
        }
    };

    let api_version = nonempty_trimmed(exec.api_version.as_deref())
        .unwrap_or_else(|| "client.authentication.k8s.io/v1".to_owned());

    let exec_info = build_kubernetes_exec_info_json(&api_version, exec.provide_cluster_info, cluster)?;

    let mut cmd = tokio::process::Command::new(&command_path);
    if kubeconfig_dir.is_dir() {
        cmd.current_dir(kubeconfig_dir);
    }
    if let Some(ref args) = exec.args {
        cmd.args(args);
    }
    if let Some(ref env_list) = exec.env {
        for entry in env_list {
            if let Some(name) = entry.get("name").filter(|n| !n.is_empty()) {
                let value = entry.get("value").map(String::as_str).unwrap_or("");
                cmd.env(name, value);
            }
        }
    }
    cmd.env("KUBERNETES_EXEC_INFO", exec_info);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);

    let child = cmd.spawn().map_err(|e| {
        KubeError::Auth(format!(
            "failed to spawn exec credential plugin '{command_path}': {e}"
        ))
    })?;

    let output = tokio::time::timeout(EXEC_PLUGIN_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| {
            KubeError::Auth(format!(
                "exec credential plugin '{command_path}' timed out after {}s",
                EXEC_PLUGIN_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|e| {
            KubeError::Auth(format!(
                "failed waiting for exec credential plugin '{command_path}': {e}"
            ))
        })?;

    if !output.status.success() {
        let stderr_raw = String::from_utf8_lossy(&output.stderr);
        let stderr_msg = truncate_utf8(stderr_raw.trim(), 512);
        return Err(KubeError::Auth(format!(
            "exec credential plugin '{command_path}' exited with status {}: {stderr_msg}",
            output.status
        )));
    }

    let parsed = parse_exec_credential_output(&output.stdout).map_err(|e| {
        KubeError::Auth(format!(
            "exec credential plugin '{command_path}' returned invalid ExecCredential: {e}"
        ))
    })?;

    if let Some(ref ver) = parsed.api_version
        && !ver.is_empty()
        && ver != "client.authentication.k8s.io/v1"
        && ver != "client.authentication.k8s.io/v1beta1"
    {
        return Err(KubeError::Auth(format!(
            "exec credential plugin '{command_path}' returned unsupported apiVersion '{ver}'"
        )));
    }

    if let Some(ref kind) = parsed.kind
        && !kind.is_empty()
        && kind != "ExecCredential"
    {
        return Err(KubeError::Auth(format!(
            "exec credential plugin '{command_path}' returned unexpected kind '{kind}'"
        )));
    }

    let status = parsed.status.ok_or_else(|| {
        KubeError::Auth(format!(
            "exec credential plugin '{command_path}' output missing 'status'"
        ))
    })?;

    let token = match status.token.as_deref() {
        Some(raw_tok) => {
            let trimmed = raw_tok.trim();
            if !raw_tok.is_empty() && trimmed.is_empty() {
                return Err(KubeError::Auth(format!(
                    "exec credential plugin '{command_path}' returned whitespace-only token"
                )));
            }
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        None => None,
    };

    let client_cert_and_key_pem = match (
        nonempty_trimmed(status.client_certificate_data.as_deref()),
        nonempty_trimmed(status.client_key_data.as_deref()),
    ) {
        (Some(cert), Some(key)) => Some((cert.into_bytes(), key.into_bytes())),
        (Some(_), None) | (None, Some(_)) => {
            return Err(KubeError::Auth(format!(
                "exec credential plugin '{command_path}' returned partial client certificate/key"
            )));
        }
        (None, None) => None,
    };

    if token.is_none() && client_cert_and_key_pem.is_none() {
        return Err(KubeError::Auth(format!(
            "exec credential plugin '{command_path}' status missing token and client certificate"
        )));
    }

    let expiration = status
        .expiration_timestamp
        .as_deref()
        .and_then(|ts| ts.trim().parse::<jiff::Timestamp>().ok());

    Ok(ResolvedExecResult {
        token,
        client_cert_and_key_pem,
        expiration,
    })
}

/// Synchronously parse `ExecCredential` JSON or YAML output (`serde_saphyr::Options` is `!Send`).
fn parse_exec_credential_output(stdout: &[u8]) -> Result<ExecCredentialOutput, String> {
    if stdout.is_empty() {
        return Err("empty stdout".to_owned());
    }
    let opts = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 32,
            max_documents: 1,
            max_nodes: 10_000,
            max_events: 20_000,
            max_total_scalar_bytes: 2 * 1024 * 1024,
            max_inclusion_depth: 0,
        },
        with_snippet: false,
    };
    serde_saphyr::from_slice_with_options::<ExecCredentialOutput>(stdout, opts)
        .map_err(|e| e.without_snippet().to_string())
}

fn build_kubernetes_exec_info_json(
    api_version: &str,
    provide_cluster_info: bool,
    cluster: &Cluster,
) -> KubeResult<String> {
    let mut spec = serde_json::Map::new();
    spec.insert("interactive".to_owned(), serde_json::Value::Bool(false));

    if provide_cluster_info {
        let mut cluster_obj = serde_json::Map::new();
        if let Some(srv) = nonempty_trimmed(cluster.server.as_deref()) {
            cluster_obj.insert("server".to_owned(), serde_json::Value::String(srv));
        }
        if let Some(tsn) = nonempty_trimmed(cluster.tls_server_name.as_deref()) {
            cluster_obj.insert(
                "tls-server-name".to_owned(),
                serde_json::Value::String(tsn),
            );
        }
        if let Some(insec) = cluster.insecure_skip_tls_verify {
            cluster_obj.insert(
                "insecure-skip-tls-verify".to_owned(),
                serde_json::Value::Bool(insec),
            );
        }
        if let Some(ca_data) = nonempty_trimmed(cluster.certificate_authority_data.as_deref()) {
            let normalized = decode_base64_ignoring_ws(&ca_data)
                .map(|bytes| BASE64_STANDARD.encode(bytes))
                .unwrap_or(ca_data);
            cluster_obj.insert(
                "certificate-authority-data".to_owned(),
                serde_json::Value::String(normalized),
            );
        } else if let Some(ca_path) = nonempty_trimmed(cluster.certificate_authority.as_deref())
            && let Ok(bytes) = fs::read(&ca_path)
        {
            cluster_obj.insert(
                "certificate-authority-data".to_owned(),
                serde_json::Value::String(BASE64_STANDARD.encode(bytes)),
            );
        }
        if let Some(proxy) = nonempty_trimmed(cluster.proxy_url.as_deref()) {
            cluster_obj.insert("proxy-url".to_owned(), serde_json::Value::String(proxy));
        }
        if let Some(dc) = cluster.disable_compression {
            cluster_obj.insert(
                "disable-compression".to_owned(),
                serde_json::Value::Bool(dc),
            );
        }
        spec.insert("cluster".to_owned(), serde_json::Value::Object(cluster_obj));
    }

    let payload = serde_json::json!({
        "apiVersion": api_version,
        "kind": "ExecCredential",
        "spec": serde_json::Value::Object(spec),
    });

    Ok(serde_json::to_string(&payload)?)
}

fn resolve_root_ca_certs(
    cluster: &Cluster,
    effective_proxy: Option<&str>,
    system_ca_file_override: Option<&Path>,
) -> KubeResult<Option<Vec<Vec<u8>>>> {
    let custom_ca_pem = if let Some(b64) = nonempty_trimmed(cluster.certificate_authority_data.as_deref()) {
        let decoded = decode_base64_ignoring_ws(&b64).map_err(|e| {
            KubeError::Tls(format!("invalid base64 in certificate-authority-data: {e}"))
        })?;
        Some(decoded)
    } else if let Some(path) = nonempty_trimmed(cluster.certificate_authority.as_deref()) {
        let bytes = fs::read(&path).map_err(|e| {
            KubeError::Tls(format!("failed to read certificate-authority '{path}': {e}"))
        })?;
        Some(bytes)
    } else {
        None
    };

    if let Some(pem_bytes) = custom_ca_pem {
        let custom_ders = parse_pem_certificates(&pem_bytes);
        if custom_ders.is_empty() {
            return Err(KubeError::Tls(
                "cluster certificate-authority contains no valid PEM certificates".to_owned(),
            ));
        }
        let validated_custom = validate_der_certs_for_rustls(custom_ders);
        if validated_custom.is_empty() {
            return Err(KubeError::Tls(
                "cluster certificate-authority contains no rustls-parsable certificates".to_owned(),
            ));
        }

        // If an https:// proxy is also configured, merge filtered OS CAs so HTTPS proxy verification works.
        let is_https_proxy = effective_proxy
            .and_then(|p| reqwest::Url::parse(p).ok())
            .is_some_and(|u| u.scheme() == "https");

        if is_https_proxy {
            let os_ders = load_filtered_os_ca_certs(system_ca_file_override)?;
            let mut merged = validated_custom;
            let mut seen: HashSet<Vec<u8>> = merged.iter().cloned().collect();
            for der in os_ders {
                if seen.insert(der.clone()) {
                    merged.push(der);
                }
            }
            return Ok(Some(merged));
        }

        // Otherwise strictly pin to the cluster's custom CA.
        return Ok(Some(validated_custom));
    }

    // No custom cluster CA -> trust filtered OS system CAs (excluding expired DST Root CA X3).
    let os_ders = load_filtered_os_ca_certs(system_ca_file_override)?;
    if system_ca_file_override.is_some() || !os_ders.is_empty() {
        Ok(Some(os_ders))
    } else {
        Ok(None)
    }
}

/// Load OS system CA certificates with `DST Root CA X3` stripped and validated against rustls's
/// strict `RootCertStore::add`.
pub fn load_filtered_os_ca_certs(system_ca_file_override: Option<&Path>) -> KubeResult<Vec<Vec<u8>>> {
    if let Some(override_path) = system_ca_file_override {
        let bytes = fs::read(override_path).map_err(|e| {
            KubeError::Tls(format!(
                "failed to read system CA override file '{}': {e}",
                override_path.display()
            ))
        })?;
        let filtered = filter_out_dst_root_ca_x3(parse_pem_certificates(&bytes));
        return Ok(validate_der_certs_for_rustls(filtered));
    }

    let ssl_cert_file = std::env::var("SSL_CERT_FILE")
        .ok()
        .and_then(|s| nonempty_trimmed(Some(&s)));
    let ssl_cert_dir = std::env::var("SSL_CERT_DIR")
        .ok()
        .and_then(|s| nonempty_trimmed(Some(&s)));
    let cache_key = (ssl_cert_file.clone(), ssl_cert_dir.clone());

    if let Some(cached) = OS_CA_CACHE.lock().get(&cache_key) {
        return Ok(cached.clone());
    }

    let mut raw_ders = Vec::new();
    let mut loaded_bundle = false;

    if let Some(ref cert_file) = ssl_cert_file
        && let Ok(bytes) = fs::read(cert_file)
    {
        raw_ders.extend(parse_pem_certificates(&bytes));
        loaded_bundle = true;
    }

    if !loaded_bundle {
        for &candidate in UNIX_CA_BUNDLE_PATHS {
            if let Ok(bytes) = fs::read(candidate) {
                raw_ders.extend(parse_pem_certificates(&bytes));
                loaded_bundle = true;
                break;
            }
        }
    }

    if let Some(ref cert_dirs) = ssl_cert_dir {
        for dir in std::env::split_paths(cert_dirs) {
            load_pem_certs_from_dir(&dir, &mut raw_ders);
        }
    } else if !loaded_bundle {
        load_pem_certs_from_dir(Path::new("/etc/ssl/certs"), &mut raw_ders);
    }

    let filtered = filter_out_dst_root_ca_x3(raw_ders);
    let validated = validate_der_certs_for_rustls(filtered);
    OS_CA_CACHE.lock().insert(cache_key, validated.clone());
    Ok(validated)
}

fn load_pem_certs_from_dir(dir: &Path, out: &mut Vec<Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ext_ok = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pem") || ext.eq_ignore_ascii_case("crt"));
        if ext_ok
            && fs::metadata(&path).is_ok_and(|m| m.is_file())
            && let Ok(bytes) = fs::read(&path)
        {
            out.extend(parse_pem_certificates(&bytes));
        }
    }
}

/// Fast-path batch validation against `reqwest`/`rustls` `RootCertStore::add`, falling back
/// to per-certificate filtering only if a host ships an unparsable legacy certificate.
fn validate_der_certs_for_rustls(ders: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    if ders.is_empty() {
        return ders;
    }

    let batch_certs: Result<Vec<reqwest::Certificate>, _> = ders
        .iter()
        .map(|d| reqwest::Certificate::from_der(d))
        .collect();

    if let Ok(certs) = batch_certs
        && reqwest::Client::builder()
            .no_proxy()
            .tls_certs_only(certs)
            .build()
            .is_ok()
    {
        return ders;
    }

    // Fallback: filter out only the malformed certificate(s).
    let mut valid = Vec::with_capacity(ders.len());
    for der in ders {
        let ok = reqwest::Certificate::from_der(&der).ok().is_some_and(|cert| {
            reqwest::Client::builder()
                .no_proxy()
                .tls_certs_only([cert])
                .build()
                .is_ok()
        });
        if ok {
            valid.push(der);
        } else {
            tracing::warn!("skipping unparsable CA certificate rejected by rustls RootCertStore");
        }
    }
    valid
}

const JWT_BASE64_ENGINE: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

fn jwt_expiration(token: &str) -> Option<jiff::Timestamp> {
    let mut parts = token.split('.');
    let (Some(_header), Some(payload_b64), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };

    let payload_bytes = JWT_BASE64_ENGINE.decode(payload_b64.as_bytes()).ok()?;

    #[derive(Deserialize)]
    struct JwtClaims {
        exp: Option<serde_json::Number>,
    }

    let claims = serde_json::from_slice::<JwtClaims>(&payload_bytes).ok()?;
    let exp_num = claims.exp?;
    let exp_secs = exp_num
        .as_i64()
        .or_else(|| exp_num.as_f64().map(|f| f as i64))?;
    jiff::Timestamp::from_second(exp_secs).ok()
}

fn resolve_command_path(raw_cmd: &str, kubeconfig_dir: &Path) -> String {
    let has_sep = raw_cmd.contains('/') || raw_cmd.contains(std::path::MAIN_SEPARATOR);
    let p = Path::new(raw_cmd);
    if has_sep && p.is_relative() {
        kubeconfig_dir.join(p).to_string_lossy().into_owned()
    } else {
        raw_cmd.to_owned()
    }
}

fn auth_provider_config_object_mut(
    auth_json: &mut serde_json::Value,
) -> Option<&mut serde_json::Map<String, serde_json::Value>> {
    let provider_obj = auth_json
        .as_object_mut()?
        .get_mut("auth-provider")?
        .as_object_mut()?;
    let cfg_val = provider_obj
        .entry("config".to_owned())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    cfg_val.as_object_mut()
}

fn normalize_gcp_space_delimited_cfg(
    cfg_obj: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
) {
    match cfg_obj.get(key) {
        Some(serde_json::Value::String(raw)) => {
            let tokens: Vec<&str> = raw.split_whitespace().collect();
            if tokens.is_empty() {
                cfg_obj.remove(key);
            } else {
                cfg_obj.insert(
                    key.to_owned(),
                    serde_json::Value::String(tokens.join(" ")),
                );
            }
        }
        Some(serde_json::Value::Null) => {
            cfg_obj.remove(key);
        }
        _ => {}
    }
}

fn normalize_gcp_trimmed_cfg(
    cfg_obj: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
) {
    match cfg_obj.get(key) {
        Some(serde_json::Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                cfg_obj.remove(key);
            } else if trimmed != raw {
                cfg_obj.insert(
                    key.to_owned(),
                    serde_json::Value::String(trimmed.to_owned()),
                );
            }
        }
        Some(serde_json::Value::Null) => {
            cfg_obj.remove(key);
        }
        _ => {}
    }
}

struct ResolvedGcpCmdResult {
    token: String,
    expiry: Option<jiff::Timestamp>,
    resolved_cmd_path: String,
}

async fn execute_gcp_cmd_plugin(
    provider_config: &HashMap<String, String>,
    raw_cmd_path: &str,
    kubeconfig_dir: &Path,
) -> KubeResult<ResolvedGcpCmdResult> {
    let command_path = resolve_command_path(raw_cmd_path, kubeconfig_dir);

    let mut cmd = tokio::process::Command::new(&command_path);
    if kubeconfig_dir.is_dir() {
        cmd.current_dir(kubeconfig_dir);
    }
    if let Some(drop_env) = provider_config.get("cmd-drop-env") {
        for env_name in drop_env.split_whitespace() {
            cmd.env_remove(env_name);
        }
    }
    if let Some(cmd_args) = provider_config.get("cmd-args") {
        let args: Vec<&str> = cmd_args.split_whitespace().collect();
        if !args.is_empty() {
            cmd.args(args);
        }
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);

    let child = cmd.spawn().map_err(|e| {
        KubeError::Auth(format!(
            "failed to spawn GCP auth-provider command '{command_path}': {e}"
        ))
    })?;

    let output = tokio::time::timeout(EXEC_PLUGIN_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| {
            KubeError::Auth(format!(
                "GCP auth-provider command '{command_path}' timed out after {}s",
                EXEC_PLUGIN_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|e| {
            KubeError::Auth(format!(
                "failed waiting for GCP auth-provider command '{command_path}': {e}"
            ))
        })?;

    if !output.status.success() {
        let stderr_raw = String::from_utf8_lossy(&output.stderr);
        let stderr_msg = truncate_utf8(stderr_raw.trim(), 512);
        return Err(KubeError::Auth(format!(
            "GCP auth-provider command '{command_path}' exited with status {}: {stderr_msg}",
            output.status
        )));
    }

    let token_key = nonempty_trimmed(provider_config.get("token-key").map(String::as_str));
    let expiry_key = nonempty_trimmed(provider_config.get("expiry-key").map(String::as_str));

    if let Some(tk) = token_key {
        let json_output: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|e| {
            KubeError::Auth(format!(
                "failed to parse JSON from GCP auth-provider command '{command_path}': {e}"
            ))
        })?;
        let token = extract_gcp_jsonpath_string(&json_output, "token-key", &tk)?;
        let expiry = if let Some(ek) = expiry_key {
            let expiry_str = extract_gcp_jsonpath_string(&json_output, "expiry-key", &ek)?;
            let ts = expiry_str.parse::<jiff::Timestamp>().map_err(|e| {
                KubeError::Auth(format!(
                    "malformed expiry timestamp from GCP auth-provider command '{command_path}': {e}"
                ))
            })?;
            Some(ts)
        } else {
            None
        };
        Ok(ResolvedGcpCmdResult {
            token,
            expiry,
            resolved_cmd_path: command_path,
        })
    } else {
        let raw_token = std::str::from_utf8(&output.stdout).map_err(|e| {
            KubeError::Auth(format!(
                "GCP auth-provider command '{command_path}' output is not valid UTF-8: {e}"
            ))
        })?;
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err(KubeError::Auth(format!(
                "GCP auth-provider command '{command_path}' returned an empty token"
            )));
        }
        Ok(ResolvedGcpCmdResult {
            token: trimmed.to_owned(),
            expiry: None,
            resolved_cmd_path: command_path,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum JsonPathSegment {
    Key(String),
    Index(usize),
}

fn parse_gcp_jsonpath_segments(raw_path: &str) -> Result<Vec<JsonPathSegment>, String> {
    let mut s = raw_path.trim();
    while let Some(inner) = s
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .or_else(|| s.strip_prefix('{').and_then(|v| v.strip_suffix('}')))
    {
        s = inner.trim();
    }
    if let Some(rest) = s.strip_prefix('$') {
        s = rest;
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut segments = Vec::new();

    while i < bytes.len() {
        if bytes[i] == b'.' {
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            i += 1;
            if i >= bytes.len() {
                return Err("unterminated '[' in JSONPath".to_owned());
            }
            if bytes[i] == b'\'' || bytes[i] == b'"' {
                let quote = bytes[i];
                i += 1;
                let mut key_bytes = Vec::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        key_bytes.push(bytes[i]);
                        i += 1;
                        continue;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        closed = true;
                        break;
                    }
                    key_bytes.push(bytes[i]);
                    i += 1;
                }
                if !closed || i >= bytes.len() || bytes[i] != b']' {
                    return Err("unterminated quoted key in JSONPath".to_owned());
                }
                i += 1;
                let key = String::from_utf8(key_bytes)
                    .map_err(|_| "invalid UTF-8 in quoted key in JSONPath".to_owned())?;
                segments.push(JsonPathSegment::Key(key));
            } else {
                let start = i;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i >= bytes.len() || bytes[i] != b']' {
                    return Err("unterminated '[' index in JSONPath".to_owned());
                }
                let idx_str = &s[start..i];
                i += 1;
                let idx = idx_str
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid array index '{idx_str}' in JSONPath"))?;
                segments.push(JsonPathSegment::Index(idx));
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                i += 1;
            }
            let key = s[start..i].trim();
            if !key.is_empty() {
                segments.push(JsonPathSegment::Key(key.to_owned()));
            }
        }
    }

    if segments.is_empty() {
        return Err("empty JSONPath expression".to_owned());
    }
    Ok(segments)
}

fn extract_gcp_jsonpath_string(
    json: &serde_json::Value,
    field_name: &str,
    raw_path: &str,
) -> KubeResult<String> {
    let segments = parse_gcp_jsonpath_segments(raw_path).map_err(|e| {
        KubeError::Auth(format!(
            "invalid GCP auth-provider {field_name} JSONPath '{raw_path}': {e}"
        ))
    })?;

    let mut cur = json;
    for seg in &segments {
        match seg {
            JsonPathSegment::Key(k) => {
                cur = cur.get(k).ok_or_else(|| {
                    KubeError::Auth(format!(
                        "GCP auth-provider {field_name} path '{raw_path}' not found in command output"
                    ))
                })?;
            }
            JsonPathSegment::Index(idx) => {
                cur = cur.get(*idx).ok_or_else(|| {
                    KubeError::Auth(format!(
                        "GCP auth-provider {field_name} index [{idx}] out of bounds in command output"
                    ))
                })?;
            }
        }
    }

    let val = cur.as_str().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
        KubeError::Auth(format!(
            "GCP auth-provider {field_name} path '{raw_path}' did not resolve to a non-empty string"
        ))
    })?;
    Ok(val.to_owned())
}

struct OidcRefreshResult {
    id_token: String,
    refresh_token: Option<String>,
    expiration: Option<jiff::Timestamp>,
}

fn apply_oidc_refresh_to_auth_json(
    auth_json: &mut serde_json::Value,
    refreshed: OidcRefreshResult,
    issuer: &str,
    client_id: &str,
    client_secret: Option<&str>,
    original_refresh_token: &str,
) {
    let kube_accepts_jwt = refreshed
        .expiration
        .is_some_and(|e| jiff::Timestamp::now() + jiff::SignedDuration::from_secs(10) < e);
    if kube_accepts_jwt {
        if let Some(cfg_obj) = auth_provider_config_object_mut(auth_json) {
            cfg_obj.insert(
                "id-token".to_owned(),
                serde_json::Value::String(refreshed.id_token),
            );
            cfg_obj.insert(
                "idp-issuer-url".to_owned(),
                serde_json::Value::String(issuer.trim_end_matches('/').to_owned()),
            );
            cfg_obj.insert(
                "client-id".to_owned(),
                serde_json::Value::String(client_id.to_owned()),
            );
            if let Some(sec) = client_secret {
                cfg_obj.insert(
                    "client-secret".to_owned(),
                    serde_json::Value::String(sec.to_owned()),
                );
            }
            let effective_rt = refreshed
                .refresh_token
                .unwrap_or_else(|| original_refresh_token.to_owned());
            cfg_obj.insert(
                "refresh-token".to_owned(),
                serde_json::Value::String(effective_rt),
            );
        }
        clear_auth_json_keys(
            auth_json,
            &["exec", "token", "tokenFile", "username", "password"],
        );
    } else {
        set_auth_json_token(auth_json, &refreshed.id_token);
        clear_auth_json_keys(
            auth_json,
            &["auth-provider", "exec", "tokenFile", "username", "password"],
        );
    }
}

async fn refresh_oidc_id_token(
    provider_config: &HashMap<String, String>,
    issuer_url: &str,
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
    extra_scopes: Option<&str>,
    ctx: &AuthResolveContext<'_>,
) -> KubeResult<OidcRefreshResult> {
    let parsed_issuer = reqwest::Url::parse(issuer_url).map_err(|e| {
        KubeError::Auth(format!("invalid OIDC idp-issuer-url: {e}"))
    })?;
    if !matches!(parsed_issuer.scheme(), "https" | "http")
        || parsed_issuer.host_str().is_none_or(str::is_empty)
    {
        return Err(KubeError::Auth(
            "invalid OIDC idp-issuer-url: must be an http/https URL with host".to_owned(),
        ));
    }

    let oidc_client = build_oidc_http_client(provider_config, issuer_url, ctx)?;

    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        issuer_url.trim_end_matches('/')
    );
    let discovery_resp = oidc_client
        .get(&discovery_url)
        .send()
        .await
        .map_err(|e| {
            KubeError::Auth(format!(
                "OIDC discovery request failed: {}",
                e.without_url()
            ))
        })?;
    if !discovery_resp.status().is_success() {
        return Err(KubeError::Auth(format!(
            "OIDC discovery endpoint returned HTTP {}",
            discovery_resp.status().as_u16()
        )));
    }

    #[derive(Deserialize)]
    struct OidcMetadata {
        token_endpoint: Option<String>,
    }

    let metadata = discovery_resp.json::<OidcMetadata>().await.map_err(|e| {
        KubeError::Auth(format!(
            "invalid OIDC discovery metadata JSON: {}",
            e.without_url()
        ))
    })?;
    let token_endpoint = nonempty_trimmed(metadata.token_endpoint.as_deref()).ok_or_else(|| {
        KubeError::Auth("OIDC discovery metadata missing token_endpoint".to_owned())
    })?;

    let scope_value = extra_scopes.map(|raw| {
        let mut scopes = vec!["openid".to_owned()];
        for part in raw.split([',', ' ']) {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !scopes.iter().any(|s| s == trimmed) {
                scopes.push(trimmed.to_owned());
            }
        }
        scopes.join(" ")
    });

    #[derive(Clone, Copy)]
    enum OidcAuthStyle {
        Header,
        Params,
    }

    let styles = if client_secret.is_some() {
        [OidcAuthStyle::Header, OidcAuthStyle::Params]
    } else {
        [OidcAuthStyle::Params, OidcAuthStyle::Header]
    };

    let mut last_status: Option<u16> = None;
    let mut ok_body: Option<Vec<u8>> = None;

    for style in styles {
        let mut params: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ];
        if let Some(ref scope) = scope_value {
            params.push(("scope", scope.as_str()));
        }

        let mut req = oidc_client
            .post(&token_endpoint)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");

        match style {
            OidcAuthStyle::Header => {
                let sec = client_secret.unwrap_or("");
                let encoded_creds = BASE64_STANDARD.encode(format!("{client_id}:{sec}"));
                let mut hv = HeaderValue::from_str(&format!("Basic {encoded_creds}")).map_err(
                    |e| KubeError::Auth(format!("invalid OIDC Basic auth header: {e}")),
                )?;
                hv.set_sensitive(true);
                req = req.header(AUTHORIZATION, hv);
            }
            OidcAuthStyle::Params => {
                params.push(("client_id", client_id));
                if let Some(sec) = client_secret {
                    params.push(("client_secret", sec));
                }
            }
        }

        let form_body = url_form_encode(&params);
        let resp = req.body(form_body).send().await.map_err(|e| {
            KubeError::Auth(format!(
                "OIDC token refresh request failed: {}",
                e.without_url()
            ))
        })?;

        if resp.status().is_success() {
            let bytes = resp.bytes().await.map_err(|e| {
                KubeError::Auth(format!(
                    "failed reading OIDC token refresh response: {}",
                    e.without_url()
                ))
            })?;
            ok_body = Some(bytes.to_vec());
            break;
        }
        last_status = Some(resp.status().as_u16());
    }

    let body_bytes = ok_body.ok_or_else(|| {
        let code = last_status.unwrap_or(0);
        KubeError::Auth(format!(
            "OIDC token refresh failed with HTTP status {code}"
        ))
    })?;

    #[derive(Deserialize)]
    struct OidcTokenResponse {
        id_token: Option<String>,
        refresh_token: Option<String>,
    }

    let token_resp: OidcTokenResponse = serde_json::from_slice(&body_bytes).map_err(|e| {
        KubeError::Auth(format!("invalid OIDC token refresh JSON response: {e}"))
    })?;
    let fresh_id_token = nonempty_trimmed(token_resp.id_token.as_deref()).ok_or_else(|| {
        KubeError::Auth("OIDC token refresh response missing id_token".to_owned())
    })?;
    let rotated_refresh_token = nonempty_trimmed(token_resp.refresh_token.as_deref());
    let expiration = jwt_expiration(&fresh_id_token);

    Ok(OidcRefreshResult {
        id_token: fresh_id_token,
        refresh_token: rotated_refresh_token,
        expiration,
    })
}

fn build_oidc_http_client(
    provider_config: &HashMap<String, String>,
    issuer_url: &str,
    ctx: &AuthResolveContext<'_>,
) -> KubeResult<reqwest::Client> {
    let oidc_proxy = resolve_effective_proxy(
        issuer_url,
        ctx.cluster.proxy_url.as_deref(),
        ctx.cluster_prefs,
        ctx.options,
    )?;

    let mut builder = reqwest::Client::builder()
        .connect_timeout(ctx.timeout)
        .timeout(ctx.timeout)
        .no_proxy();

    if let Some(ref proxy_str) = oidc_proxy {
        let redacted = redact_proxy_url(proxy_str);
        let proxy = reqwest::Proxy::all(proxy_str).map_err(|e| {
            KubeError::Proxy(format!("invalid proxy '{redacted}': {}", e.without_url()))
        })?;
        builder = builder.proxy(proxy);
    }

    if ctx.effective_insecure_tls {
        builder = builder.tls_danger_accept_invalid_certs(true);
    } else {
        let idp_ca_pem = if let Some(b64) = nonempty_trimmed(
            provider_config
                .get("idp-certificate-authority-data")
                .map(String::as_str),
        ) {
            let decoded = decode_base64_ignoring_ws(&b64).map_err(|e| {
                KubeError::Tls(format!(
                    "invalid base64 in OIDC idp-certificate-authority-data: {e}"
                ))
            })?;
            Some(decoded)
        } else if let Some(path) = nonempty_trimmed(
            provider_config
                .get("idp-certificate-authority")
                .map(String::as_str),
        ) {
            let bytes = fs::read(&path).map_err(|e| {
                KubeError::Tls(format!(
                    "failed to read OIDC idp-certificate-authority '{path}': {e}"
                ))
            })?;
            Some(bytes)
        } else {
            None
        };

        let root_ders = if let Some(pem_bytes) = idp_ca_pem {
            let custom_ders = parse_pem_certificates(&pem_bytes);
            if custom_ders.is_empty() {
                return Err(KubeError::Tls(
                    "OIDC idp-certificate-authority contains no valid PEM certificates".to_owned(),
                ));
            }
            let validated = validate_der_certs_for_rustls(custom_ders);
            if validated.is_empty() {
                return Err(KubeError::Tls(
                    "OIDC idp-certificate-authority contains no rustls-parsable certificates"
                        .to_owned(),
                ));
            }

            let is_https_proxy = oidc_proxy
                .as_deref()
                .and_then(|p| reqwest::Url::parse(p).ok())
                .is_some_and(|u| u.scheme() == "https");
            if is_https_proxy {
                let os_ders =
                    load_filtered_os_ca_certs(ctx.options.system_ca_file_override.as_deref())?;
                let mut merged = validated;
                let mut seen: HashSet<Vec<u8>> = merged.iter().cloned().collect();
                for der in os_ders {
                    if seen.insert(der.clone()) {
                        merged.push(der);
                    }
                }
                Some(merged)
            } else {
                Some(validated)
            }
        } else {
            let os_ders =
                load_filtered_os_ca_certs(ctx.options.system_ca_file_override.as_deref())?;
            if ctx.options.system_ca_file_override.is_some() || !os_ders.is_empty() {
                Some(os_ders)
            } else {
                None
            }
        };

        if let Some(ref ders) = root_ders {
            let mut req_certs = Vec::with_capacity(ders.len());
            for der in ders {
                let cert = reqwest::Certificate::from_der(der).map_err(|e| {
                    KubeError::Tls(format!("invalid OIDC DER CA certificate: {e}"))
                })?;
                req_certs.push(cert);
            }
            builder = builder.tls_certs_only(req_certs);
        }
    }

    builder.build().map_err(|e| {
        KubeError::Tls(format!(
            "failed to construct OIDC HTTP client: {}",
            e.without_url()
        ))
    })
}

fn url_form_encode(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        push_form_urlencoded(&mut out, k);
        out.push('=');
        push_form_urlencoded(&mut out, v);
    }
    out
}

fn push_form_urlencoded(out: &mut String, input: &str) {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(HEX_UPPER[(b >> 4) as usize] as char);
                out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
            }
        }
    }
}

fn set_auth_json_token(auth_json: &mut serde_json::Value, token: &str) {
    if let Some(obj) = auth_json.as_object_mut() {
        obj.insert(
            "token".to_owned(),
            serde_json::Value::String(token.to_owned()),
        );
    }
}

fn clear_auth_json_keys(auth_json: &mut serde_json::Value, keys: &[&str]) {
    if let Some(obj) = auth_json.as_object_mut() {
        for key in keys {
            obj.remove(*key);
        }
    }
}

fn decode_base64_ignoring_ws(raw: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64_STANDARD.decode(cleaned.as_bytes())
}

/// Encode an `as-user-extra` key into `impersonate-extra-<percent-encoded>` matching
/// Kubernetes `client-go` and `kube-client 5.3.0` (`impersonate_extra_header_name`).
fn impersonate_extra_header_name(key: &str) -> KubeResult<HeaderName> {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let mut name = String::with_capacity("impersonate-extra-".len() + key.len());
    name.push_str("impersonate-extra-");
    for &b in key.as_bytes() {
        let is_unencoded = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        if is_unencoded {
            name.push((b as char).to_ascii_lowercase());
        } else {
            name.push('%');
            name.push(HEX_LOWER[(b >> 4) as usize] as char);
            name.push(HEX_LOWER[(b & 0x0f) as usize] as char);
        }
    }
    HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
        KubeError::Auth(format!(
            "invalid impersonate-extra header name for key '{key}': {e}"
        ))
    })
}

/// Redact embedded userinfo credentials (`user:pass@`) from a proxy URL string,
/// handling valid URLs, missing-scheme strings, single-colon non-special schemes,
/// and malformed passwords containing unencoded `/`, `?`, `#`, `@`, or spaces.
pub(crate) fn redact_proxy_url(raw: &str) -> String {
    if let Some(scheme_pos) = raw.find("://")
        && !raw[..scheme_pos].contains(['@', ':'])
    {
        let after_scheme = &raw[scheme_pos + 3..];
        if let Some(at_pos) = after_scheme.rfind('@') {
            return format!(
                "{}://redacted@{}",
                &raw[..scheme_pos],
                &after_scheme[at_pos + 1..]
            );
        }
    } else if let Some(at_pos) = raw.rfind('@') {
        return format!("redacted@{}", &raw[at_pos + 1..]);
    }

    if let Ok(mut parsed) = reqwest::Url::parse(raw)
        && !parsed.cannot_be_a_base()
        && (!parsed.username().is_empty() || parsed.password().is_some())
    {
        let _ = parsed.set_username("redacted");
        let _ = parsed.set_password(None);
        return parsed.to_string();
    }

    raw.to_owned()
}

fn nonempty_trimmed(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_proxy_matching_handles_wildcards_cidrs_ips_ports_and_suffixes() {
        let local = reqwest::Url::parse("https://127.0.0.1:6443").unwrap();
        assert!(matches_no_proxy(&local, "*"));
        assert!(matches_no_proxy(&local, "localhost,,127.0.0.0/8,"));
        assert!(matches_no_proxy(&local, "127.0.0.1:6443"));
        assert!(!matches_no_proxy(&local, "127.0.0.1:8443"));
        assert!(!matches_no_proxy(&local, "10.0.0.0/8"));

        let ipv6 = reqwest::Url::parse("https://[::1]:6443").unwrap();
        assert!(matches_no_proxy(&ipv6, "::1/128"));
        assert!(matches_no_proxy(&ipv6, "[::1]:6443"));
        assert!(!matches_no_proxy(&ipv6, "[::1]:8443"));

        let api = reqwest::Url::parse("https://api.prod.example.com:6443").unwrap();
        assert!(matches_no_proxy(&api, ".example.com"));
        assert!(matches_no_proxy(&api, "*.example.com"));
        assert!(matches_no_proxy(&api, "example.com"));
        assert!(matches_no_proxy(&api, "prod.example.com:6443"));
        assert!(!matches_no_proxy(&api, "prod.example.com:8443"));

        let sneaky = reqwest::Url::parse("https://notexample.com:6443").unwrap();
        assert!(!matches_no_proxy(&sneaky, "example.com"));
        assert!(!matches_no_proxy(&sneaky, ".example.com"));

        // Malformed bracketed IPv6 ports & trailing garbage must NOT match!
        assert!(!matches_no_proxy(&ipv6, "[::1]:notaport"));
        assert!(!matches_no_proxy(&ipv6, "[::1]:99999"));
        assert!(!matches_no_proxy(&ipv6, "[::1]:"));
        assert!(!matches_no_proxy(&ipv6, "[::1]garbage"));
        assert!(!matches_no_proxy(&ipv6, "[::1"));
        assert!(matches_no_proxy(&ipv6, "[::1]"));

        // Trailing-dot FQDN equivalence (both URL and rule sides)
        let fqdn_dot = reqwest::Url::parse("https://api.example.com.:6443").unwrap();
        assert!(matches_no_proxy(&fqdn_dot, "api.example.com"));
        assert!(matches_no_proxy(&fqdn_dot, ".example.com"));
        let fqdn_plain = reqwest::Url::parse("https://api.example.com:6443").unwrap();
        assert!(matches_no_proxy(&fqdn_plain, "api.example.com."));
        assert!(matches_no_proxy(&fqdn_plain, ".example.com."));
        assert!(!matches_no_proxy(&fqdn_plain, "."));
        assert!(!matches_no_proxy(&fqdn_plain, "*."));
        // Leading '+' sign in ports and CIDR prefixes must NOT match (RFC 3986 DIGIT+ only).
        assert!(!matches_no_proxy(&ipv6, "[::1]:+6443"));
        assert!(!matches_no_proxy(&local, "127.0.0.1:+6443"));
        assert!(!matches_no_proxy(&local, "127.0.0.0/+8"));
    }

    #[test]
    fn redact_proxy_url_strips_credentials_for_valid_and_malformed_urls() {
        let cases = [
            ("http://alice:SuperSecret123@proxy.corp:8080", "proxy.corp:8080"),
            ("http://alice:SuperSecret123@bad proxy", "bad proxy"),
            ("http://alice:p@ssSuperSecret123@bad proxy/path", "bad proxy/path"),
            ("alice:SuperSecret123@proxy.corp:8080", "proxy.corp:8080"),
            ("socks5:alice:SuperSecret123@proxy.corp:1080", "proxy.corp:1080"),
            ("http://alice:p/SuperSecret123@proxy.corp:8080", "proxy.corp:8080"),
            ("http://alice:p?SuperSecret123@proxy.corp:8080", "proxy.corp:8080"),
            ("http://alice:p#SuperSecret123@proxy.corp:8080", "proxy.corp:8080"),
            ("http://alice:p@xx/SuperSecret123@proxy.corp:8080", "proxy.corp:8080"),
            ("socks5h://alice:SuperSecret123@127.0.0.1:1080", "127.0.0.1:1080"),
        ];
        for (input, expected_host) in cases {
            let out = redact_proxy_url(input);
            assert!(
                !out.contains("alice") && !out.contains("SuperSecret123"),
                "leaked credentials for {input:?}: {out:?}"
            );
            assert!(
                out.contains(expected_host),
                "expected host {expected_host:?} in {out:?}"
            );
        }

        let plain = redact_proxy_url("http://proxy.corp:8080");
        assert!(plain.contains("proxy.corp:8080"));
    }

    #[test]
    fn resolve_effective_proxy_enforces_strict_rfc3986_uri_and_redacts_errors() {
        let opts = ClientBuildOptions {
            no_proxy_override: Some(String::new()),
            ..Default::default()
        };

        let invalid_cases = [
            "http://alice:pass word@proxy.corp:8080",
            "http://alice:pass\nword@proxy.corp:8080",
            "http://alice:pass\rword@proxy.corp:8080",
            "http://alice:pass\tword@proxy.corp:8080",
            "http://proxy.corp:8080/bad path",
            "http://alice:SuperSecret@proxy.corp:8080/<bad>",
        ];
        for bad in invalid_cases {
            let prefs = ClusterPreferences {
                https_proxy: Some(bad.to_owned()),
                ..Default::default()
            };
            let err = resolve_effective_proxy("https://127.0.0.1:6443", None, &prefs, &opts)
                .expect_err("expected strict RFC 3986 rejection");
            let msg = err.to_string();
            assert!(
                !msg.contains("alice") && !msg.contains("pass") && !msg.contains("SuperSecret"),
                "proxy validation error leaked credentials for {bad:?}: {msg}"
            );
        }

        let valid_cases = [
            "http://alice:pass%20word@proxy.corp:8080",
            "https://proxy.corp:8443",
            "socks5://proxy.corp:1080",
            "socks5h://alice:secret@127.0.0.1:1080",
            "  http://[::1]:8080  ",
        ];
        for good in valid_cases {
            let prefs = ClusterPreferences {
                https_proxy: Some(good.to_owned()),
                ..Default::default()
            };
            let resolved = resolve_effective_proxy("https://127.0.0.1:6443", None, &prefs, &opts)
                .expect("expected valid proxy URI to pass");
            assert_eq!(resolved.as_deref(), Some(good.trim()));
        }

        // RFC 3986 §3.1: uppercase and mixed-case schemes normalize to lowercase while preserving
        // credentials, host, port, and path verbatim.
        let scheme_cases = [
            (
                "SOCKS5://alice:Secret@proxy.corp:1080",
                "socks5://alice:Secret@proxy.corp:1080",
            ),
            (
                "SOCKS5H://alice:Secret@proxy.corp:1080",
                "socks5h://alice:Secret@proxy.corp:1080",
            ),
            (
                "Socks5://alice:Secret@proxy.corp:1080",
                "socks5://alice:Secret@proxy.corp:1080",
            ),
            (
                "Socks5H://[::1]:1080",
                "socks5h://[::1]:1080",
            ),
            (
                "HTTP://alice:Secret@proxy.corp:8080",
                "http://alice:Secret@proxy.corp:8080",
            ),
            (
                "HTTPS://alice:Secret@proxy.corp:8443",
                "https://alice:Secret@proxy.corp:8443",
            ),
        ];
        for (input, expected) in scheme_cases {
            let prefs = ClusterPreferences {
                https_proxy: Some(input.to_owned()),
                ..Default::default()
            };
            let resolved = resolve_effective_proxy("https://127.0.0.1:6443", None, &prefs, &opts)
                .expect("expected case-insensitive scheme to normalize cleanly");
            assert_eq!(resolved.as_deref(), Some(expected));
        }

        // Missing scheme delimiter with `://` embedded later in the path must be rejected without
        // leaking credentials or rewriting the host.
        let sneaky_prefs = ClusterPreferences {
            https_proxy: Some("http:alice:SuperSecret@proxy.corp:8080/a://b".to_owned()),
            ..Default::default()
        };
        let sneaky_err =
            resolve_effective_proxy("https://127.0.0.1:6443", None, &sneaky_prefs, &opts)
                .expect_err("non-hierarchical http: URL with later :// must be rejected");
        let sneaky_msg = sneaky_err.to_string();
        assert!(
            !sneaky_msg.contains("alice") && !sneaky_msg.contains("SuperSecret"),
            "non-hierarchical proxy error leaked credentials: {sneaky_msg}"
        );
    }

    #[test]
    fn impersonate_extra_header_name_matches_kube_client_encoding() {
        assert_eq!(
            impersonate_extra_header_name("FOO-bar.baz_123")
                .unwrap()
                .as_str(),
            "impersonate-extra-foo-bar.baz_123"
        );
        assert_eq!(
            impersonate_extra_header_name("foo%2f").unwrap().as_str(),
            "impersonate-extra-foo%252f"
        );
        assert_eq!(
            impersonate_extra_header_name("foo.com/bar")
                .unwrap()
                .as_str(),
            "impersonate-extra-foo.com%2fbar"
        );
    }

    #[test]
    fn der_parser_handles_malformed_input_without_panicking() {
        assert!(extract_subject_common_names(&[]).is_empty());
        assert!(extract_subject_common_names(&[0x30, 0x82, 0xff, 0xff]).is_empty());
        assert!(!is_dst_root_ca_x3(&[0x30, 0x03, 0x02, 0x01, 0x01]));
    }

    #[test]
    fn host_os_ca_bundle_loads_and_excludes_dst_root_ca_x3() {
        let certs = load_filtered_os_ca_certs(None).expect("load OS CA bundle");
        assert!(!certs.is_empty(), "expected host OS CA bundle to contain root CAs");
        assert!(
            certs.iter().all(|der| !is_dst_root_ca_x3(der)),
            "DST Root CA X3 must never remain in filtered OS CA bundle"
        );
    }

    #[test]
    fn exec_info_json_omits_empty_tls_server_name_and_trims_padded() {
        let mut empty_cluster = Cluster {
            server: Some("  https://127.0.0.1:6443  ".to_owned()),
            tls_server_name: Some(String::new()),
            proxy_url: Some("   ".to_owned()),
            ..Default::default()
        };
        let empty_json: serde_json::Value = serde_json::from_str(
            &build_kubernetes_exec_info_json("client.authentication.k8s.io/v1", true, &empty_cluster)
                .expect("build exec info for empty tls-server-name"),
        )
        .unwrap();
        assert_eq!(empty_json["spec"]["cluster"]["server"], "https://127.0.0.1:6443");
        assert!(empty_json["spec"]["cluster"].get("tls-server-name").is_none());
        assert!(empty_json["spec"]["cluster"].get("proxy-url").is_none());

        empty_cluster.tls_server_name = Some("   \t\n ".to_owned());
        let ws_json: serde_json::Value = serde_json::from_str(
            &build_kubernetes_exec_info_json("client.authentication.k8s.io/v1", true, &empty_cluster)
                .expect("build exec info for whitespace tls-server-name"),
        )
        .unwrap();
        assert!(ws_json["spec"]["cluster"].get("tls-server-name").is_none());

        empty_cluster.tls_server_name = Some("  localhost  ".to_owned());
        let padded_json: serde_json::Value = serde_json::from_str(
            &build_kubernetes_exec_info_json("client.authentication.k8s.io/v1", true, &empty_cluster)
                .expect("build exec info for padded tls-server-name"),
        )
        .unwrap();
        assert_eq!(padded_json["spec"]["cluster"]["tls-server-name"], "localhost");
    }

    #[test]
    fn gcp_jsonpath_extractor_supports_client_go_formats() {
        let payload = serde_json::json!({
            "credential": {
                "access_token": "tok-123",
                "token-expiry": "2099-01-01T00:00:00Z",
                "clé": "utf8-tok-é",
                "日本語": "jp-tok",
                "a'clé": "escaped-utf8-tok",
                "nested": [{ "val": "arr-tok" }]
            }
        });
        assert_eq!(
            extract_gcp_jsonpath_string(&payload, "token-key", "{.credential.access_token}")
                .unwrap(),
            "tok-123"
        );
        assert_eq!(
            extract_gcp_jsonpath_string(&payload, "token-key", "$.credential.access_token")
                .unwrap(),
            "tok-123"
        );
        assert_eq!(
            extract_gcp_jsonpath_string(&payload, "token-key", "credential.access_token").unwrap(),
            "tok-123"
        );
        assert_eq!(
            extract_gcp_jsonpath_string(
                &payload,
                "expiry-key",
                "{.credential['token-expiry']}"
            )
            .unwrap(),
            "2099-01-01T00:00:00Z"
        );
        assert_eq!(
            extract_gcp_jsonpath_string(&payload, "token-key", "{.credential['clé']}").unwrap(),
            "utf8-tok-é"
        );
        assert_eq!(
            extract_gcp_jsonpath_string(&payload, "token-key", "{.credential[\"日本語\"]}")
                .unwrap(),
            "jp-tok"
        );
        assert_eq!(
            extract_gcp_jsonpath_string(&payload, "token-key", r"{.credential['a\'clé']}")
                .unwrap(),
            "escaped-utf8-tok"
        );
        assert_eq!(
            extract_gcp_jsonpath_string(&payload, "token-key", "{.credential.nested[0].val}")
                .unwrap(),
            "arr-tok"
        );
        assert!(extract_gcp_jsonpath_string(&payload, "token-key", "{.missing.key}").is_err());
    }

    #[test]
    fn oidc_refresh_writeback_and_gcp_cfg_normalization_clean_trailing_slash_and_ws_args() {
        let future_exp = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(3600);
        let mut auth_json = serde_json::json!({
            "auth-provider": {
                "name": "oidc",
                "config": {
                    "id-token": "old",
                    "idp-issuer-url": "https://idp.example.com/realms/k8s///",
                    "client-id": "cid",
                    "client-secret": "csec",
                    "refresh-token": "rt-1"
                }
            },
            "exec": { "apiVersion": "client.authentication.k8s.io/v1", "command": "nope" },
            "token": "stale"
        });
        apply_oidc_refresh_to_auth_json(
            &mut auth_json,
            OidcRefreshResult {
                id_token: "fresh-jwt".to_owned(),
                refresh_token: Some("rt-2".to_owned()),
                expiration: Some(future_exp),
            },
            "https://idp.example.com/realms/k8s///",
            "cid",
            Some("csec"),
            "rt-1",
        );
        assert_eq!(
            auth_json["auth-provider"]["config"]["idp-issuer-url"],
            "https://idp.example.com/realms/k8s"
        );
        assert_eq!(auth_json["auth-provider"]["config"]["refresh-token"], "rt-2");
        assert!(auth_json.get("exec").is_none());
        assert!(auth_json.get("token").is_none());

        let mut gcp_cfg = serde_json::Map::new();
        gcp_cfg.insert("cmd-args".to_owned(), serde_json::json!("   \t  "));
        gcp_cfg.insert(
            "cmd-drop-env".to_owned(),
            serde_json::json!("  FOO   BAR\tBAZ "),
        );
        normalize_gcp_space_delimited_cfg(&mut gcp_cfg, "cmd-args");
        normalize_gcp_space_delimited_cfg(&mut gcp_cfg, "cmd-drop-env");
        assert!(gcp_cfg.get("cmd-args").is_none());
        assert_eq!(gcp_cfg["cmd-drop-env"], "FOO BAR BAZ");
    }

    #[tokio::test]
    async fn resolve_auth_info_fresh_oidc_strips_trailing_slash_and_fresh_gcp_strips_ws_cmd_args() {
        let future_exp = jiff::Timestamp::now().as_second() + 3600;
        let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let pay = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!(r#"{{"sub":"u","exp":{future_exp}}}"#));
        let fresh_jwt = format!("{hdr}.{pay}.sig");

        let cluster = Cluster {
            server: Some("https://127.0.0.1:6443".to_owned()),
            ..Default::default()
        };
        let prefs = ClusterPreferences::default();
        let opts = ClientBuildOptions::default();
        let ctx = AuthResolveContext {
            cluster: &cluster,
            kubeconfig_dir: Path::new("/tmp"),
            cluster_prefs: &prefs,
            options: &opts,
            effective_insecure_tls: false,
            timeout: Duration::from_secs(5),
        };

        // 1. Fresh OIDC JWT path (lines 994-1037) MUST normalize trailing `/` on `idp-issuer-url`.
        let mut oidc_auth: AuthInfo = serde_json::from_value(serde_json::json!({
            "auth-provider": {
                "name": "oidc",
                "config": {
                    "id-token": fresh_jwt,
                    "idp-issuer-url": "https://idp.example.com/realms/k8s/",
                    "client-id": "cid",
                    "client-secret": "csec",
                    "refresh-token": "rt-1"
                }
            }
        }))
        .unwrap();
        let _ = resolve_auth_info(&mut oidc_auth, &ctx)
            .await
            .expect("resolve fresh OIDC auth");
        let oidc_val = serde_json::to_value(&oidc_auth).unwrap();
        assert_eq!(
            oidc_val["auth-provider"]["config"]["idp-issuer-url"],
            "https://idp.example.com/realms/k8s"
        );

        // 2. Fresh GCP cached access-token + `cmd-path` path MUST strip whitespace-only `cmd-args`.
        let mut gcp_auth: AuthInfo = serde_json::from_value(serde_json::json!({
            "auth-provider": {
                "name": "gcp",
                "config": {
                    "access-token": "cached-tok",
                    "expiry": "2099-01-01T00:00:00Z",
                    "cmd-path": "gcloud",
                    "cmd-args": "   "
                }
            }
        }))
        .unwrap();
        let _ = resolve_auth_info(&mut gcp_auth, &ctx)
            .await
            .expect("resolve fresh GCP auth");
        let gcp_val = serde_json::to_value(&gcp_auth).unwrap();
        assert!(gcp_val["auth-provider"]["config"].get("cmd-args").is_none());
    }

    #[test]
    fn url_form_encode_percent_encodes_special_chars() {
        let encoded = url_form_encode(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "rt+a/b=c d&e"),
        ]);
        assert_eq!(
            encoded,
            "grant_type=refresh_token&refresh_token=rt%2Ba%2Fb%3Dc+d%26e"
        );
    }
}
