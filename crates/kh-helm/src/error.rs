//! Error types and credential redaction utilities for `kh-helm`.
//!
//! # Three-Pillar Redaction Architecture
//!
//! Credential scrubbing in `kh-helm` is split into three distinct, composable pillars with
//! strictly `O(N)` runtime and `O(1)` auxiliary space in the free-text URL scanner:
//!
//! 1. **Pillar 1 — Exact Standalone Single-URL & Proxy Field Redaction/Extraction**
//!    ([`redact_single_url`], [`redact_proxy_url`], [`extract_single_url_secrets`],
//!    [`extract_proxy_userinfo_secrets`]):
//!    Parses standalone configuration/spec fields (`HelmConfig::https_proxy`,
//!    `HelmConfig::public_repos_url`, `HelmRepoSpec::url`, CLI URL arguments, and
//!    `repositories.yaml` entries via `best_effort_repo_secrets`) without stopping on interior
//!    whitespace, quotes, brackets, or prose punctuation. Every extracted credential is fed into
//!    `extra_secrets`, making Pillar 1 + `extra_secrets` the **authoritative channel** that
//!    guarantees zero leaks across all `kh-helm` public APIs and live `helm` operations
//!    regardless of what characters appear in a password.
//! 2. **Pillar 2 — Concise Deterministic Free-Text URL Scanner**
//!    ([`redact_url_userinfo`], [`extract_url_userinfo_secrets`]):
//!    Scans free-text diagnostics in strictly `O(N)` time and `O(1)` auxiliary space using a
//!    bounded RFC 3986 + Go `%q` grammar:
//!    - **Case A (Go `%q` double-quoted URLs `"scheme://..."`, `\"scheme://...\"`, and
//!      `\\\"scheme://...\\\"`)**: Scans to the first whitespace, matching unescaped closing quote
//!      delimiter, `/`/`?`/`#` path/query/fragment delimiter, or nested `://`, covering 100% of
//!      live `helm` HTTP 302 redirect URLs (`Get "<URL>": ...`, `parse "<URL>": ...`,
//!      `failed to parse Location header "<URL>": ...`) without bleeding across JSON objects,
//!      JSON arrays, CJK JSON keys, or HTML attributes.
//!    - **Case B (All other free-text URLs — unquoted, `'...'`, `(...)`, `<...>`, `[...]`)**:
//!      Stops the authority scan strictly at whitespace, nested `://`, `/`/`?`/`#`, or structural
//!      enclosing/prose delimiters (`"`, `'`, `<`, `>`, `(`, `)`, `,`, `;`, `{`, `}`, fullwidth
//!      CJK punctuation, `]` outside an IPv6 `[...]` literal, and `[` not starting the host).
//!      Case B does **not** heuristically guess across structural prose delimiters when
//!      `extra_secrets` is empty; arbitrary-punctuation passwords outside Go `%q` quotes are
//!      redacted authoritatively via Pillar 1 + `extra_secrets`.
//! 3. **Pillar 3 — Interval-Union Three-Tier Redaction Engine**
//!    ([`redact_secrets`], [`redact_urls_and_secrets`], [`redact_literal_secrets`],
//!    [`redact_cli_args`]):
//!    Combines a 3-state shell-word `--password`/`--kube-token` inline flag scanner (with exact
//!    7-codepoint Unicode vertical whitespace boundaries), Pillar 2 URL spans, and longest-first
//!    `extra_secrets` literal matching with per-secret `[REDACTED]` marker protection in a single
//!    merged interval-union pass. Release stdout (`releases.rs`) applies section-aware scrubbing
//!    so chart `NOTES.txt` survives verbatim across LF and CRLF line endings.

use std::path::PathBuf;
use std::time::Duration;

/// Sentinel replacement inserted whenever sensitive credentials are redacted.
pub(crate) const REDACTED: &str = "[REDACTED]";

/// Errors returned by [`crate::HelmService`] and Helm archive/manifest helpers.
#[derive(Debug, thiserror::Error)]
pub enum HelmError {
    /// The configured or discovered `helm` binary could not be found on the system.
    #[error("helm binary not found: {}", binary.display())]
    BinaryNotFound {
        /// Binary path or name that failed to spawn.
        binary: PathBuf,
    },

    /// A `helm` subprocess exited with a non-zero exit status (arguments and stderr are redacted).
    #[error(
        "helm command `{program}` failed (exit code: {code}): {stderr}",
        code = exit_code.map_or_else(|| "signal".to_string(), |c| c.to_string())
    )]
    CommandFailed {
        /// Executable name or path.
        program: String,
        /// Redacted CLI arguments passed to the subprocess.
        args: Vec<String>,
        /// Process exit code, or `None` if terminated by signal.
        exit_code: Option<i32>,
        /// Redacted stderr output captured from the subprocess.
        stderr: String,
    },

    /// A `helm` subprocess exceeded its configured execution timeout.
    #[error("helm command `{command}` timed out after {timeout:?}")]
    Timeout {
        /// Redacted command summary.
        command: String,
        /// Configured timeout duration.
        timeout: Duration,
    },

    /// A `helm` subprocess exceeded the configured maximum captured output byte limit.
    #[error("helm command output exceeded limit of {limit} bytes")]
    OutputTooLarge {
        /// Configured byte limit.
        limit: usize,
    },

    /// A required Helm environment variable (such as `HELM_REPOSITORY_CONFIG`) was missing or empty.
    #[error("required Helm environment variable `{0}` is not set")]
    MissingEnvVar(&'static str),

    /// Caller-supplied input failed validation (argument injection, invalid path/URL/namespace, etc.).
    #[error("invalid Helm input: {0}")]
    InvalidInput(String),

    /// Release name failed Kubernetes DNS-1123 subdomain / length validation.
    #[error("invalid Helm release name `{name}`: {reason}")]
    InvalidReleaseName {
        /// Rejected release name.
        name: String,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Filesystem or process I/O error associated with a path.
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// Path associated with the I/O failure.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse YAML (`repositories.yaml`, `<repo>-index.yaml`, or `Chart.yaml`).
    #[error("failed to parse Helm YAML: {0}")]
    YamlParse(String),

    /// Failed to parse JSON (`helm ls`, `helm history`, or Artifact Hub response).
    #[error("failed to parse Helm JSON: {0}")]
    JsonParse(String),

    /// Failed to parse a release's rendered Kubernetes manifest YAML.
    #[error("failed to parse Helm release manifest: {0}")]
    ManifestParse(String),

    /// HTTP error while fetching public Helm repositories from Artifact Hub.
    #[error("HTTP error: {0}")]
    Http(String),

    /// Requested chart or repository could not be found.
    #[error("chart `{chart}` not found{repo_part}: {detail}", repo_part = repo.as_deref().map_or_else(String::new, |r| format!(" in repository `{r}`")))]
    ChartNotFound {
        /// Optional repository name searched.
        repo: Option<String>,
        /// Requested chart (or release) name.
        chart: String,
        /// Additional diagnostic detail.
        detail: String,
    },

    /// Chart `.tgz`/`.tar` archive is malformed or missing required `Chart.yaml` metadata.
    #[error("invalid Helm chart archive: {0}")]
    InvalidArchive(String),

    /// Chart archive contains a path traversal or disallowed entry type (symlink, hardlink, device, FIFO).
    #[error("unsafe Helm chart archive entry `{path}`: {reason}")]
    UnsafeArchiveEntry {
        /// Raw entry path from the archive.
        path: String,
        /// Security reason the entry was rejected.
        reason: String,
    },

    /// Chart archive exceeded compressed size, uncompressed size, entry count, or per-entry byte limits.
    #[error("Helm chart archive limit exceeded: {0}")]
    ArchiveLimitExceeded(String),
}

/// Splits an RFC 3986 §3.1 leading scheme prefix (`^[A-Za-z][A-Za-z0-9+.-]*://`) from `s`.
///
/// Returns `Some((scheme, after_scheme))` if and only if `s` begins with a valid URI scheme
/// immediately followed by `"://"`. Rejects schemeless strings whose path, query, fragment,
/// or password happens to contain `"://"` (such as `alice:QuerySep99@proxy:8080/p?u=http://x`
/// or `alice:PwSepSecret99://foo@proxy:8080`).
pub(crate) fn split_scheme_prefix(s: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = s.split_once("://")?;
    let bytes = scheme.as_bytes();
    if !bytes.is_empty()
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        Some((scheme, rest))
    } else {
        None
    }
}

/// Returns `true` iff `s` begins with an RFC 3986 §3.1 scheme prefix followed by `"://"`.
pub(crate) fn has_scheme_prefix(s: &str) -> bool {
    split_scheme_prefix(s).is_some()
}

/// Validates a numeric TCP port string (`1..=65535`).
fn is_valid_port_str(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Validates bracketed IPv6 literal content (without outer `[` and `]`) for URL host recognition.
fn is_valid_ipv6_host_literal(ipv6_host: &str) -> bool {
    if ipv6_host.is_empty() || ipv6_host.contains('[') || ipv6_host.contains(']') {
        return false;
    }
    let addr_part = if let Some((addr, zone_raw)) = ipv6_host.split_once('%') {
        let zone = zone_raw.strip_prefix("25").unwrap_or(zone_raw);
        if zone.is_empty()
            || !zone.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'%')
            })
        {
            return false;
        }
        addr
    } else {
        ipv6_host
    };
    addr_part.parse::<std::net::Ipv6Addr>().is_ok()
}

/// Returns `true` for characters permitted in host/diagnostic/malformed-port segments.
fn is_host_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, '-' | '.' | '_' | ':' | '[' | ']' | '%' | '~')
        || (!c.is_ascii() && c.is_alphanumeric())
}

/// Parses a valid `host[:port]` (requiring a non-empty numeric port `1..=65535` when `:` is
/// present, and accepting RFC 3986 §3.2.2 `%XX` percent-encoded octets and `'~'` in non-IPv6
/// `reg-name`) into `(host_without_brackets, is_ipv6, has_port)`.
///
/// RFC 3986 §3.2.3 empty ports (`host:`, `[::1]:`) and out-of-range/zero numeric ports
/// (`:99999`, `:0`) are intentionally rejected here so pre-`@` Pillar 1 slash-in-password URLs
/// (`http://alice:/Secret99@proxy:8080`) still trigger the fallback host scan. Post-`@` callers
/// pair this with [`is_host_with_any_url_port`] and [`is_host_with_malformed_port`].
fn parse_host_port(s: &str) -> Option<(&str, bool, bool)> {
    if s.is_empty() {
        return None;
    }
    if let Some(inner) = s.strip_prefix('[') {
        let (ipv6_host, after_bracket) = inner.split_once(']')?;
        if !is_valid_ipv6_host_literal(ipv6_host) {
            return None;
        }
        if after_bracket.is_empty() {
            return Some((ipv6_host, true, false));
        }
        let port = after_bracket.strip_prefix(':')?;
        if !is_valid_port_str(port) {
            return None;
        }
        return Some((ipv6_host, true, true));
    }

    if s.contains('[') || s.contains(']') {
        return None;
    }

    let (host, has_port) = if let Some((h, port)) = s.split_once(':') {
        if !is_valid_port_str(port) {
            return None;
        }
        (h, true)
    } else {
        (s, false)
    };

    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return None;
    }
    let mut has_alnum = false;
    let mut chars = host.chars();
    while let Some(c) = chars.next() {
        if c.is_ascii_alphanumeric() || (!c.is_ascii() && c.is_alphanumeric()) {
            has_alnum = true;
        } else if c == '%' {
            let h1 = chars.next();
            let h2 = chars.next();
            if !h1.is_some_and(|ch| ch.is_ascii_hexdigit())
                || !h2.is_some_and(|ch| ch.is_ascii_hexdigit())
            {
                return None;
            }
            has_alnum = true;
        } else if !matches!(c, '-' | '.' | '_' | '~') {
            return None;
        }
    }
    if !has_alnum {
        return None;
    }
    Some((host, false, has_port))
}

fn is_valid_host_port(s: &str) -> bool {
    parse_host_port(s).is_some()
}

/// If `s` has the form `<valid_host>:<rest>` where `<valid_host>` is a valid bracketed IPv6
/// literal or non-IPv6 host without a port, returns `Some(rest)`. Strictly `O(s.len())`.
fn split_valid_host_colon_rest(s: &str) -> Option<&str> {
    if s.starts_with('[') {
        let close_b = s.find(']')?;
        let ipv6_part = &s[..close_b + 1];
        if !parse_host_port(ipv6_part).is_some_and(|(_, is_ipv6, has_port)| is_ipv6 && !has_port) {
            return None;
        }
        s[close_b + 1..].strip_prefix(':')
    } else {
        let (host, rest) = s.split_once(':')?;
        if !parse_host_port(host).is_some_and(|(_, _, has_port)| !has_port) {
            return None;
        }
        Some(rest)
    }
}

/// Returns `true` iff `s` is a valid host followed by:
/// - an RFC 3986 §3.2.3 empty port (`host:`, `[::1]:`),
/// - an all-ASCII-digit port (`:99999`, `:0`, `:8080`), or
/// - a numeric port followed by a colon-delimited diagnostic suffix (`127.0.0.1:8080:err`,
///   `[::1]:8080:err`, `127.0.0.1:8080:`).
fn is_host_with_any_url_port(s: &str) -> bool {
    let Some(rest) = split_valid_host_colon_rest(s) else {
        return false;
    };
    if rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some((port, suffix)) = rest.split_once(':') {
        return !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && suffix.chars().all(is_host_char);
    }
    false
}

/// Returns `true` iff `s` has the form `<valid_host>:<non_empty_host_chars>` (e.g. Go `net/url`
/// malformed redirect ports such as `nonexistent.invalid:abc` or `[::1]:abc`).
fn is_host_with_malformed_port(s: &str) -> bool {
    let Some(rest) = split_valid_host_colon_rest(s) else {
        return false;
    };
    !rest.is_empty() && rest.chars().all(is_host_char)
}

/// Computes the `(start, end)` byte span of the secret portion within `userinfo = &authority[..at_pos]`,
/// shifted by `base_offset`. Returns `None` when `userinfo` is empty (`https://@host`).
fn userinfo_secret_span(
    authority: &str,
    at_pos: usize,
    base_offset: usize,
) -> Option<(usize, usize)> {
    let userinfo = &authority[..at_pos];
    if userinfo.is_empty() {
        return None;
    }
    let secret_start = match userinfo.find(':') {
        Some(colon_pos) => colon_pos + 1,
        None => 0,
    };
    Some((base_offset + secret_start, base_offset + at_pos))
}

fn extract_secrets_from_spans(input: &str, spans: &[(usize, usize)]) -> Vec<String> {
    let mut secrets = Vec::new();
    for &(start, end) in spans {
        let secret = &input[start..end];
        if !secret.is_empty() && secret != REDACTED {
            secrets.push(secret.to_string());
        }
    }
    secrets
}

/// Merges overlapping byte spans (preserving non-contained zero-length spans) and replaces
/// each merged span in `text` with `[REDACTED]` in a single `O(N)` pass.
pub(crate) fn merge_and_apply_spans(text: &str, mut spans: Vec<(usize, usize)>) -> String {
    if spans.is_empty() {
        return text.to_string();
    }
    // Ascending start, longest end first on tie.
    spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        if let Some(last) = merged.last_mut() {
            if start < last.1 {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
            if start == last.1 && (start == end || last.0 == last.1) {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        merged.push((start, end));
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end) in merged {
        out.push_str(&text[cursor..start]);
        out.push_str(REDACTED);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

// ---------------------------------------------------------------------------
// Pillar 1 — Single-URL & Single-Proxy Configuration Field Redaction
// ---------------------------------------------------------------------------

/// Scans `after_scheme[start_offset..]` in `O(N)` time by splitting into `/`/`?`/`#`-delimited
/// segments and checking only the last `@` inside each segment. Returns `Some((at_pos, host_end))`
/// relative to `after_scheme` for the first segment whose post-`@` slice is a valid `host[:port]`
/// (including RFC 3986 empty/out-of-range ports and Go malformed redirect ports such as `:abc`).
fn find_fallback_at_with_valid_host(
    after_scheme: &str,
    start_offset: usize,
) -> Option<(usize, usize)> {
    let tail = &after_scheme[start_offset..];
    let mut seg_start = 0usize;
    while seg_start < tail.len() {
        let seg_rel_end = tail[seg_start..]
            .find(['/', '?', '#'])
            .unwrap_or(tail.len() - seg_start);
        let seg = &tail[seg_start..seg_start + seg_rel_end];
        if let Some(rel_at) = seg.rfind('@') {
            let host_cand = &seg[rel_at + 1..];
            if is_valid_host_port(host_cand)
                || is_host_with_any_url_port(host_cand)
                || is_host_with_malformed_port(host_cand)
            {
                let at_pos = start_offset + seg_start + rel_at;
                let host_end = start_offset + seg_start + seg_rel_end;
                return Some((at_pos, host_end));
            }
        }
        seg_start = seg_start.saturating_add(seg_rel_end).saturating_add(1);
    }
    None
}

/// Finds secret spans for a single standalone URL/proxy body `after_scheme` (at `base_offset`),
/// without stopping on interior whitespace or backslashes, and scans any trailing path/query/
/// fragment with the prose URL scanner for nested credentialed URLs.
fn find_single_authority_secret_spans(
    after_scheme: &str,
    base_offset: usize,
    spans: &mut Vec<(usize, usize)>,
) {
    let first_delim = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let prefix = &after_scheme[..first_delim];

    let (chosen_at, auth_end) = if let Some(at_pos) = prefix.rfind('@') {
        let host_part = &prefix[at_pos + 1..];
        if is_valid_host_port(host_part) || is_host_with_any_url_port(host_part) {
            (Some(at_pos), first_delim)
        } else if first_delim < after_scheme.len()
            && let Some((fallback_at, fallback_end)) =
                find_fallback_at_with_valid_host(after_scheme, first_delim + 1)
        {
            (Some(fallback_at), fallback_end)
        } else {
            // Fail-safe: redact even if host has an invalid port (`alice:pw@host:99999/repo`).
            (Some(at_pos), first_delim)
        }
    } else if !is_valid_host_port(prefix)
        && first_delim < after_scheme.len()
        && let Some((fallback_at, fallback_end)) =
            find_fallback_at_with_valid_host(after_scheme, first_delim + 1)
    {
        // Recovers malformed `/`, `?`, `#`, or `://` inside passwords (e.g. `alice:Pw://foo@proxy:8080`).
        (Some(fallback_at), fallback_end)
    } else {
        (None, first_delim)
    };

    if let Some(at_pos) = chosen_at
        && let Some(span) = userinfo_secret_span(after_scheme, at_pos, base_offset)
    {
        spans.push(span);
    }

    if auth_end < after_scheme.len() {
        let remainder = &after_scheme[auth_end..];
        if remainder.contains("://") {
            for (s, e) in find_url_userinfo_secret_spans(remainder) {
                spans.push((base_offset + auth_end + s, base_offset + auth_end + e));
            }
        }
    }
}

fn find_single_url_secret_spans(url: &str) -> Vec<(usize, usize)> {
    let leading_ws = url.len() - url.trim_start().len();
    let trimmed = url[leading_ws..].trim_end();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Some((scheme, after_scheme)) = split_scheme_prefix(trimmed) {
        let base_offset = leading_ws + scheme.len() + 3;
        let mut spans = Vec::new();
        find_single_authority_secret_spans(after_scheme, base_offset, &mut spans);
        spans
    } else {
        find_url_userinfo_secret_spans(url)
    }
}

fn find_proxy_url_secret_spans(proxy: &str) -> Vec<(usize, usize)> {
    let leading_ws = proxy.len() - proxy.trim_start().len();
    let trimmed = proxy[leading_ws..].trim_end();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let (after_scheme, base_offset) = match split_scheme_prefix(trimmed) {
        Some((scheme, rest)) => (rest, leading_ws + scheme.len() + 3),
        None => (trimmed, leading_ws),
    };
    let mut spans = Vec::new();
    find_single_authority_secret_spans(after_scheme, base_offset, &mut spans);
    spans
}

/// Redacts embedded userinfo credentials from a standalone URL configuration/spec field.
#[must_use]
pub(crate) fn redact_single_url(url: &str) -> String {
    let spans = find_single_url_secret_spans(url);
    merge_and_apply_spans(url, spans)
}

/// Extracts embedded userinfo passwords or tokens from a standalone URL configuration/spec field.
#[must_use]
pub(crate) fn extract_single_url_secrets(url: &str) -> Vec<String> {
    let spans = find_single_url_secret_spans(url);
    extract_secrets_from_spans(url, &spans)
}

/// Redacts embedded userinfo credentials from a proxy configuration string.
///
/// Handles both schemed proxy URLs (`http://user:pass@proxy:8080`, `https://...`,
/// `socks5://...`) and schemeless Go `net/http` / `httpproxy` proxy strings
/// (`user:pass@host:port`, `token@host:port`), preserving surrounding whitespace verbatim.
/// Non-credential schemeless proxies such as `proxy.local:8080` or `127.0.0.1:3128` are
/// returned unchanged.
#[must_use]
pub fn redact_proxy_url(proxy: &str) -> String {
    let spans = find_proxy_url_secret_spans(proxy);
    merge_and_apply_spans(proxy, spans)
}

/// Extracts embedded userinfo passwords or tokens from a proxy configuration string,
/// supporting both schemed proxy URLs and schemeless `user:pass@host:port` / `token@host:port` forms.
#[must_use]
pub(crate) fn extract_proxy_userinfo_secrets(proxy: &str) -> Vec<String> {
    let spans = find_proxy_url_secret_spans(proxy);
    extract_secrets_from_spans(proxy, &spans)
}

// ---------------------------------------------------------------------------
// Pillar 2 — Concise Deterministic Free-Text URL Scanner (RFC 3986 + Go `%q`)
// ---------------------------------------------------------------------------

/// Counts consecutive ASCII backslashes immediately preceding `pos` in `bytes`.
fn count_preceding_backslashes(bytes: &[u8], pos: usize) -> usize {
    let mut count = 0usize;
    let mut idx = pos;
    while idx > 0 && bytes[idx - 1] == b'\\' {
        count += 1;
        idx -= 1;
    }
    count
}

/// Finds the starting byte offset of the longest valid RFC 3986 §3.1 scheme
/// (`[A-Za-z][A-Za-z0-9+.-]*`) immediately ending at `sep_start` (`"://"`).
///
/// Since `'/'` is not a valid scheme character, this backward scan never crosses a preceding
/// `"://"`, guaranteeing strictly `O(N)` aggregate work across the full input.
fn find_scheme_start(bytes: &[u8], sep_start: usize) -> Option<usize> {
    let mut scheme_start = sep_start;
    while scheme_start > 0 {
        let b = bytes[scheme_start - 1];
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
            scheme_start -= 1;
        } else {
            break;
        }
    }
    while scheme_start < sep_start && !bytes[scheme_start].is_ascii_alphabetic() {
        scheme_start += 1;
    }
    (scheme_start < sep_start).then_some(scheme_start)
}

/// Detects a Case A double-quote opener immediately preceding `scheme_start`:
/// - `Some(0)`: unescaped Go `%q` / JSON quote (`"`, `\\"`, `\\\\"`; `bs % 2 == 0`)
/// - `Some(1)`: single-escaped JSON-in-JSON quote (`\"`, `\\\\\"`; `bs % 4 == 1`)
/// - `Some(3)`: double-escaped JSON quote (`\\\"`, `\\\\\\\\\\\"`; `bs % 8 == 3`)
/// - `None`: not immediately preceded by an opening double quote (or already consumed as a closer)
fn detect_double_quote_opener(
    bytes: &[u8],
    scheme_start: usize,
    last_consumed_close_quote: Option<usize>,
) -> Option<u8> {
    if scheme_start == 0 || bytes[scheme_start - 1] != b'"' {
        return None;
    }
    let quote_pos = scheme_start - 1;
    if last_consumed_close_quote == Some(quote_pos) {
        return None;
    }
    let bs = count_preceding_backslashes(bytes, quote_pos);
    if bs.is_multiple_of(2) {
        Some(0)
    } else if bs % 4 == 1 {
        Some(1)
    } else if bs % 8 == 3 {
        Some(3)
    } else {
        None
    }
}

/// Scans Case A (Go `%q` double-quoted URL `"scheme://..."`, `\"scheme://...\"`, or
/// `\\\"scheme://...\\\"`) starting immediately after `"://"`.
///
/// Stops at the first of:
/// 1. Any whitespace (`char::is_whitespace`, covering ASCII spaces/tabs and all 7 vertical ws),
/// 2. Matching unescaped closing quote delimiter (or an outer enclosing quote closer for
///    escaped JSON quotes),
/// 3. Path / query / fragment delimiter (`'/'`, `'?'`, `'#'`), or
/// 4. Nested `"://"`.
///
/// Returns `(auth_end, stopped_at_suffix, next_cursor_rel, consumed_close_quote_rel)`.
fn scan_quoted_url_authority(rest: &str, bs_mod: u8) -> (usize, bool, usize, Option<usize>) {
    let mut bs_run = 0usize;
    for (idx, ch) in rest.char_indices() {
        if ch == '\\' {
            bs_run += 1;
            continue;
        }
        if ch == '"' {
            let close_end = match bs_mod {
                0 if bs_run.is_multiple_of(2) => Some(idx),
                1 if bs_run % 4 == 1 => Some(idx - 1),
                1 if bs_run.is_multiple_of(2) => Some(idx),
                3 if bs_run % 8 == 3 => Some(idx - 3),
                3 if bs_run % 4 == 1 => Some(idx - 1),
                3 if bs_run.is_multiple_of(2) => Some(idx),
                _ => None,
            };
            if let Some(auth_end) = close_end {
                return (auth_end, false, idx + 1, Some(idx));
            }
            bs_run = 0;
            continue;
        }
        bs_run = 0;
        if ch.is_whitespace() {
            return (idx, false, idx, None);
        }
        if matches!(ch, '/' | '?' | '#') {
            return (idx, true, idx, None);
        }
        if ch == ':' && rest[idx..].starts_with("://") {
            return (idx, false, idx, None);
        }
    }
    (rest.len(), false, rest.len(), None)
}

/// Returns `true` for fullwidth CJK / typographic punctuation that structurally terminates
/// a Case B free-text URL authority without rejecting valid UTF-8 IDN domain letters.
fn is_fullwidth_prose_delimiter(c: char) -> bool {
    matches!(
        c,
        '，' | '；' | '：' | '。' | '！' | '？' | '（' | '）' | '【' | '】' | '《' | '》' | '“' | '”' | '‘' | '’'
    )
}

/// Returns `true` iff `host` is a valid URL host/port candidate for Case B free-text URLs.
fn is_case_b_valid_host(host: &str) -> bool {
    is_valid_host_port(host) || is_host_with_any_url_port(host) || is_host_with_malformed_port(host)
}

/// Scans Case B (all non-Go-`%q` free-text URLs: unquoted, `'...'`, `(...)`, `<...>`, `[...]`)
/// starting immediately after `"://"`.
///
/// Tracks a single `in_ipv6: bool` flag (set `true` only on `'['` at `idx == 0` or immediately
/// after `'@'`, cleared on the matching `']'`), stopping at the first of:
/// 1. Any whitespace (`char::is_whitespace`),
/// 2. Nested `"://"`,
/// 3. Path / query / fragment delimiter (`'/'`, `'?'`, `'#'`), or
/// 4. Structural enclosing / prose delimiter (`"`, `'`, `<`, `>`, `(`, `)`, `,`, `;`, `{`, `}`,
///    fullwidth CJK punctuation, `']'` when `!in_ipv6`, or `'['` not starting the host).
///
/// Returns `(auth_end, stopped_at_suffix)`.
fn scan_free_text_url_authority(rest: &str) -> (usize, bool) {
    let mut in_ipv6 = false;
    let mut prev_was_at = false;
    for (idx, ch) in rest.char_indices() {
        if ch == '[' {
            if !in_ipv6 && (idx == 0 || prev_was_at) {
                in_ipv6 = true;
                prev_was_at = false;
                continue;
            }
            return (idx, false);
        }
        if ch == ']' {
            if in_ipv6 {
                in_ipv6 = false;
                prev_was_at = false;
                continue;
            }
            return (idx, false);
        }
        if ch.is_whitespace() {
            return (idx, false);
        }
        if matches!(ch, '/' | '?' | '#') {
            return (idx, true);
        }
        if ch == ':' && rest[idx..].starts_with("://") {
            return (idx, false);
        }
        if matches!(
            ch,
            '"' | '\'' | '<' | '>' | '(' | ')' | ',' | ';' | '{' | '}'
        ) || is_fullwidth_prose_delimiter(ch)
        {
            return (idx, false);
        }
        prev_was_at = ch == '@';
    }
    (rest.len(), false)
}

/// Finds all embedded URL userinfo secret byte spans in free-text `input` in strictly `O(N)`
/// time and `O(1)` auxiliary space.
fn find_url_userinfo_secret_spans(input: &str) -> Vec<(usize, usize)> {
    if !input.contains("://") {
        return Vec::new();
    }

    let bytes = input.as_bytes();
    let mut spans = Vec::new();
    let mut cursor = 0usize;
    let mut last_consumed_close_quote: Option<usize> = None;

    while let Some(rel_sep) = input[cursor..].find("://") {
        let sep_start = cursor + rel_sep;
        let sep_end = sep_start + 3;

        let Some(scheme_start) = find_scheme_start(bytes, sep_start) else {
            cursor = sep_end;
            continue;
        };

        let rest = &input[sep_end..];

        if let Some(bs_mod) =
            detect_double_quote_opener(bytes, scheme_start, last_consumed_close_quote)
        {
            let (auth_end, stopped_at_suffix, next_cursor_rel, close_quote_rel) =
                scan_quoted_url_authority(rest, bs_mod);
            let authority = &rest[..auth_end];
            if let Some(at_pos) = authority.rfind('@')
                && at_pos > 0
            {
                let host_part = &authority[at_pos + 1..];
                if (!host_part.is_empty() || stopped_at_suffix)
                    && let Some(span) = userinfo_secret_span(authority, at_pos, sep_end)
                {
                    spans.push(span);
                }
            }
            if let Some(rel_q) = close_quote_rel {
                last_consumed_close_quote = Some(sep_end + rel_q);
            }
            cursor = sep_end + next_cursor_rel;
        } else {
            let (auth_end, stopped_at_suffix) = scan_free_text_url_authority(rest);
            let authority = &rest[..auth_end];
            if let Some(at_pos) = authority.rfind('@')
                && at_pos > 0
            {
                let raw_host = &authority[at_pos + 1..];
                let host_ok = is_case_b_valid_host(raw_host)
                    || (!stopped_at_suffix
                        && is_case_b_valid_host(raw_host.trim_end_matches(['.', '!'])));
                if host_ok
                    && let Some(span) = userinfo_secret_span(authority, at_pos, sep_end)
                {
                    spans.push(span);
                }
            }
            cursor = sep_end + auth_end;
        }
    }

    spans
}

/// Redacts embedded userinfo credentials from URLs in free-text `input` using a concise,
/// deterministic `O(N)` time / `O(1)` auxiliary-space RFC 3986 + Go `%q` grammar.
///
/// # Deterministic Grammar & Ambiguity Contract
///
/// Scans left-to-right for `"://"` preceded by a valid RFC 3986 §3.1 scheme
/// (`[A-Za-z][A-Za-z0-9+.-]*`):
///
/// - **Case A — Go `%q` / JSON Double-Quoted URLs (`"scheme://..."`, `\"scheme://...\"`,
///   `\\\"scheme://...\\\"`)**:
///   Scans the authority until the first whitespace character, matching unescaped closing quote
///   delimiter (respecting `\\` and escaped inner quotes), path/query/fragment delimiter
///   (`'/'`, `'?'`, `'#'`), or nested `"://"`. If the authority contains `userinfo@host` with
///   non-empty `userinfo` and either a non-empty host or an empty host immediately before
///   `'/'`/`'?'`/`'#'`, redacts the password (preserving `username:` when `:` is present) or
///   the entire bare token. This covers 100% of live `helm` HTTP 302 redirect URLs (`Get "<URL>"`,
///   `parse "<URL>"`, `failed to parse Location header "<URL>"`) while never bleeding across
///   JSON objects/arrays, CJK JSON keys, HTML attributes, or quoted prose sentences.
/// - **Case B — All Other Free-Text URLs (unquoted, `'...'`, `(...)`, `<...>`, `[...]`)**:
///   Scans the authority while tracking a single IPv6 `[...]` bracket flag, stopping strictly at
///   whitespace, nested `"://"`, `'/'`/`'?'`/`'#'`, or structural enclosing/prose delimiters
///   (`"`, `'`, `<`, `>`, `(`, `)`, `,`, `;`, `{`, `}`, fullwidth CJK punctuation, `']'` outside
///   an IPv6 literal, and `'['` not starting the host). Redacts `userinfo` before the final `@`
///   when the trailing host (after optional trailing sentence `.` / `!` stripping when not
///   followed by `/`/`?`/`#`) is a valid RFC 3986 host/IPv4/IPv6 with an optional, empty,
///   numeric, diagnostic, or malformed Go `:port`.
/// - **Ambiguity Boundary (Authoritative `extra_secrets` Channel)**:
///   Free-text `redact_url_userinfo` intentionally does **not** heuristically guess across
///   structural prose delimiters (`,`, `;`, `)`, `'`, `"`, `<`, `>`, spaces) outside Go `%q`
///   double quotes when called standalone (`extra_secrets = &[]`), guaranteeing zero corruption
///   of JSON, CSV, HTML, Helm `--set`, balanced parenthesized prose, Wikipedia URLs, and CJK
///   text. Passwords containing arbitrary prose punctuation are redacted authoritatively via
///   [`redact_secrets`] / `extra_secrets`, which `kh-helm` automatically populates from
///   [`crate::HelmConfig`], [`crate::HelmRepoSpec`], CLI arguments, and `repositories.yaml`
///   using the Pillar 1 standalone URL/proxy extractors.
///
/// # Examples
///
/// ```
/// use kh_helm::redact_url_userinfo;
///
/// assert_eq!(
///     redact_url_userinfo("https://alice:s3cr3t@charts.example.com/repo"),
///     "https://alice:[REDACTED]@charts.example.com/repo"
/// );
/// assert_eq!(
///     redact_url_userinfo("http://tokenonly@proxy.internal:8080"),
///     "http://[REDACTED]@proxy.internal:8080"
/// );
/// assert_eq!(
///     redact_url_userinfo(r#"Get "http://tok.prod,Sec99@foo+bar.invalid/index.yaml": dial tcp"#),
///     r#"Get "http://[REDACTED]@foo+bar.invalid/index.yaml": dial tcp"#
/// );
/// assert_eq!(
///     redact_url_userinfo(r#"{"url":"https://app.example.com","contact":"ops@example.com"}"#),
///     r#"{"url":"https://app.example.com","contact":"ops@example.com"}"#
/// );
/// ```
#[must_use]
pub fn redact_url_userinfo(input: &str) -> String {
    let spans = find_url_userinfo_secret_spans(input);
    merge_and_apply_spans(input, spans)
}

/// Extracts embedded userinfo passwords or tokens from all URLs present in free-text `input`
/// using the same deterministic Pillar 2 grammar as [`redact_url_userinfo`].
#[must_use]
pub(crate) fn extract_url_userinfo_secrets(input: &str) -> Vec<String> {
    let spans = find_url_userinfo_secret_spans(input);
    extract_secrets_from_spans(input, &spans)
}

// ---------------------------------------------------------------------------
// Pillar 3 — Shell-Word Inline Flag Scanner, 7-Codepoint Vertical Whitespace,
//            & Interval-Union Three-Tier Redaction Engine
// ---------------------------------------------------------------------------

/// Returns `true` for any Unicode vertical / line-breaking whitespace character
/// (LF, CR, VT, FF, NEL, Line Separator, Paragraph Separator).
fn is_vertical_whitespace(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
    )
}

/// Returns `true` for any Unicode horizontal whitespace character
/// (exact complement of [`is_vertical_whitespace`] within [`char::is_whitespace`]).
fn is_horizontal_whitespace(c: char) -> bool {
    c.is_whitespace() && !is_vertical_whitespace(c)
}

/// Decides whether `'` in an odd-backslash `\'` sequence inside a single-quoted segment
/// closes the segment (POSIX literal `\`) rather than acting as an escaped quote
/// (C/Python/JS `\'`). Strictly `O(1)` (inspects at most 4 bytes).
fn single_quote_backslash_closes_segment(after_sq: &str) -> bool {
    if after_sq.is_empty() || after_sq.starts_with(char::is_whitespace) {
        return true;
    }
    if after_sq.starts_with(r"\''") || after_sq.starts_with("\"'\"'") {
        return true;
    }
    if let Some(after_second_sq) = after_sq.strip_prefix('\'')
        && !after_second_sq.is_empty()
        && !after_second_sq.starts_with(char::is_whitespace)
    {
        return true;
    }
    false
}

/// Scans the byte length of a CLI flag value token.
///
/// - Quote-started tokens (`"` / `'`): full shell-word tokenizer supporting POSIX single-quote
///   escaping (`'foo'\''bar'`, `'foo\'\''bar'`, `'foo'"'"'bar'`), C/Python `\'` & `\"` escapes,
///   concatenated/mixed quotes (`"a"'b'`, `"a""b"`), trailing unquoted suffixes (`"a"Secret`),
///   and outside-quote backslash escapes, stopping at unquoted, unescaped whitespace (and never
///   escaping vertical line breaks outside quotes).
/// - Unquoted-start tokens: never enter quote mode on interior `"`/`'`, stopping at unescaped
///   whitespace (and never crossing vertical whitespace even after `\`).
fn scan_token_len(s: &str) -> usize {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum QuoteState {
        Unquoted,
        InDouble,
        InSingle,
    }

    let mut chars = s.char_indices().peekable();
    let Some(&(_, first)) = chars.peek() else {
        return 0;
    };

    if first == '"' || first == '\'' {
        let mut state = QuoteState::Unquoted;
        while let Some((idx, ch)) = chars.next() {
            match state {
                QuoteState::Unquoted => {
                    if ch.is_whitespace() {
                        return idx;
                    }
                    match ch {
                        '"' => state = QuoteState::InDouble,
                        '\'' => state = QuoteState::InSingle,
                        '\\' => {
                            if let Some(&(_, next_ch)) = chars.peek()
                                && !is_vertical_whitespace(next_ch)
                            {
                                let _ = chars.next();
                            }
                        }
                        _ => {}
                    }
                }
                QuoteState::InDouble => match ch {
                    '\\' => {
                        let _ = chars.next();
                    }
                    '"' => state = QuoteState::Unquoted,
                    _ => {}
                },
                QuoteState::InSingle => match ch {
                    '\\' => {
                        if let Some(&(next_idx, next_ch)) = chars.peek() {
                            if next_ch == '\\' {
                                // Even backslash pair `\\`: consume both, stay in single quotes.
                                let _ = chars.next();
                            } else if next_ch == '\'' {
                                // `next_ch == '\''` is 1 ASCII byte, so `next_idx + 1 <= s.len()`
                                // is guaranteed to be a valid UTF-8 boundary.
                                let after_sq = &s[next_idx + 1..];
                                let _ = chars.next();
                                if single_quote_backslash_closes_segment(after_sq) {
                                    state = QuoteState::Unquoted;
                                }
                            }
                        }
                    }
                    '\'' => state = QuoteState::Unquoted,
                    _ => {}
                },
            }
        }
        return s.len();
    }

    while let Some((idx, ch)) = chars.next() {
        if ch.is_whitespace() {
            return idx;
        }
        if ch == '\\'
            && let Some(&(_, next_ch)) = chars.peek()
            && !is_vertical_whitespace(next_ch)
        {
            let _ = chars.next();
        }
    }
    s.len()
}

/// Collects byte spans for `--flag=value` and `--flag value` (horizontal-whitespace separated)
/// occurrences inside `input`.
fn find_inline_flag_value_spans(input: &str, flag: &str, spans: &mut Vec<(usize, usize)>) {
    if !input.contains(flag) {
        return;
    }

    let mut cursor = 0usize;
    while let Some(rel_idx) = input[cursor..].find(flag) {
        let start = cursor + rel_idx;
        let after_flag = start + flag.len();

        // Ensure flag boundary on the left (start of string or delimiter).
        let left_ok = start == 0
            || input[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '[' | '`'));

        if !left_ok {
            cursor = after_flag;
            continue;
        }

        let rest = &input[after_flag..];
        if let Some(after_eq) = rest.strip_prefix('=') {
            let val_start = after_flag + 1;
            let val_len = scan_token_len(after_eq);
            spans.push((val_start, val_start + val_len));
            cursor = val_start + val_len;
        } else if rest.starts_with(is_horizontal_whitespace) {
            // Skip one or more horizontal whitespace characters (never crossing vertical/line breaks).
            let val_slice = rest.trim_start_matches(is_horizontal_whitespace);
            let ws_len = rest.len() - val_slice.len();
            if val_slice.is_empty() || val_slice.starts_with(is_vertical_whitespace) {
                cursor = after_flag;
            } else {
                let val_start = after_flag + ws_len;
                let val_len = scan_token_len(val_slice);
                spans.push((val_start, val_start + val_len));
                cursor = val_start + val_len;
            }
        } else {
            cursor = after_flag;
        }
    }
}

/// Collects literal match byte spans for all non-empty, non-`[REDACTED]` entries in `extra_secrets`,
/// skipping matches that overlap pre-existing `[REDACTED]` markers in `text` on a per-secret basis
/// (a secret is allowed to overlap `[REDACTED]` only when that secret itself contains `[REDACTED]`).
fn find_extra_secret_spans(
    text: &str,
    extra_secrets: &[&str],
    spans: &mut Vec<(usize, usize)>,
) {
    if extra_secrets.is_empty() || text.is_empty() {
        return;
    }

    let mut secrets: Vec<&str> = extra_secrets
        .iter()
        .copied()
        .filter(|s| !s.is_empty() && *s != REDACTED)
        .collect();
    if secrets.is_empty() {
        return;
    }
    secrets.sort_unstable();
    secrets.dedup();

    let needs_marker_protection = secrets.iter().any(|s| !s.contains(REDACTED));
    let protected: Vec<(usize, usize)> = if needs_marker_protection && text.contains(REDACTED) {
        text.match_indices(REDACTED)
            .map(|(start, m)| (start, start + m.len()))
            .collect()
    } else {
        Vec::new()
    };

    for secret in secrets {
        let protect_this_secret = !protected.is_empty() && !secret.contains(REDACTED);
        let mut prot_idx = 0usize;
        for (start, matched) in text.match_indices(secret) {
            let end = start + matched.len();
            if protect_this_secret {
                while prot_idx < protected.len() && protected[prot_idx].1 <= start {
                    prot_idx += 1;
                }
                if protected
                    .get(prot_idx)
                    .is_some_and(|&(p_start, _)| p_start < end)
                {
                    continue;
                }
            }
            spans.push((start, end));
        }
    }
}

/// Tier 1 redactor: scrubs inline `--password` / `--kube-token` CLI flags, embedded URL userinfo
/// (via [`redact_url_userinfo`]'s deterministic RFC 3986 + Go `%q` grammar), and concrete literal
/// `extra_secrets` via a single interval-union pass over `text`.
#[must_use]
pub fn redact_secrets(text: &str, extra_secrets: &[&str]) -> String {
    let mut spans = Vec::new();
    find_inline_flag_value_spans(text, "--password", &mut spans);
    find_inline_flag_value_spans(text, "--kube-token", &mut spans);
    spans.extend(find_url_userinfo_secret_spans(text));
    find_extra_secret_spans(text, extra_secrets, &mut spans);
    merge_and_apply_spans(text, spans)
}

/// Tier 2 redactor: scrubs embedded URL userinfo and concrete literal `extra_secrets` via
/// interval-union WITHOUT running `--password` / `--kube-token` CLI-flag redaction.
///
/// Used for release mutation stdout (`rollback`, `uninstall`, and the non-`NOTES:` preamble of
/// `install` / `upgrade`) where Helm is never invoked with `--password` or `--kube-token`.
#[must_use]
pub(crate) fn redact_urls_and_secrets(text: &str, extra_secrets: &[&str]) -> String {
    let mut spans = find_url_userinfo_secret_spans(text);
    find_extra_secret_spans(text, extra_secrets, &mut spans);
    merge_and_apply_spans(text, spans)
}

/// Tier 3 helper: scrubs ONLY concrete literal `extra_secrets` (protecting pre-existing
/// `[REDACTED]` markers from short substring secrets like `"ED"` or `"RED"`).
#[must_use]
pub(crate) fn redact_literal_secrets(text: &str, extra_secrets: &[&str]) -> String {
    let mut spans = Vec::new();
    find_extra_secret_spans(text, extra_secrets, &mut spans);
    merge_and_apply_spans(text, spans)
}

/// Redacts sensitive values in a slice of CLI arguments prior to logging or error construction.
#[must_use]
pub(crate) fn redact_cli_args(args: &[String], extra_secrets: &[&str]) -> Vec<String> {
    let mut redacted = Vec::with_capacity(args.len());
    let mut redact_next = false;

    for arg in args {
        if redact_next {
            redacted.push(REDACTED.to_string());
            redact_next = false;
            continue;
        }

        if arg == "--password" || arg == "--kube-token" {
            redacted.push(arg.clone());
            redact_next = true;
            continue;
        }

        if arg.starts_with("--password=") {
            redacted.push(format!("--password={REDACTED}"));
            continue;
        }

        if arg.starts_with("--kube-token=") {
            redacted.push(format!("--kube-token={REDACTED}"));
            continue;
        }

        if has_scheme_prefix(arg.trim()) {
            let mut spans = find_single_url_secret_spans(arg);
            find_inline_flag_value_spans(arg, "--password", &mut spans);
            find_inline_flag_value_spans(arg, "--kube-token", &mut spans);
            find_extra_secret_spans(arg, extra_secrets, &mut spans);
            redacted.push(merge_and_apply_spans(arg, spans));
            continue;
        }

        redacted.push(redact_secrets(arg, extra_secrets));
    }

    redacted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_scheme_prefix_checks_rfc3986_leading_scheme_only() {
        for schemed in [
            "http://proxy:8080",
            "https://proxy:8443",
            "HTTP://proxy:8080",
            "socks5://127.0.0.1:1080",
            "socks5+tls://proxy.local:1080",
            "oci://registry.example.com/charts",
        ] {
            assert!(
                has_scheme_prefix(schemed),
                "expected leading scheme for {schemed}"
            );
        }

        for schemeless in [
            "proxy.local:8080",
            "alice:QuerySep99@proxy.local:8080/p?u=http://x",
            "alice:PathSep2Secret99@proxy.local:8080/http://bar",
            "TokFragSecret99@proxy.local:8080#https://bar",
            "alice:PwSepSecret99://foo@proxy.local:8080",
            "://no-scheme",
            "123://digit-start",
            "",
        ] {
            assert!(
                !has_scheme_prefix(schemeless),
                "must NOT treat {schemeless} as scheme-prefixed"
            );
        }
    }

    #[test]
    fn redact_url_userinfo_scrubs_credentials_and_preserves_paths() {
        assert_eq!(
            redact_url_userinfo("https://alice:s3cr3t@charts.example.com/repo"),
            "https://alice:[REDACTED]@charts.example.com/repo"
        );
        assert_eq!(
            redact_url_userinfo("http://tokenonly@proxy.internal:8080"),
            "http://[REDACTED]@proxy.internal:8080"
        );
        assert_eq!(
            redact_url_userinfo("https://charts.example.com/pkg/@v1.0.0"),
            "https://charts.example.com/pkg/@v1.0.0"
        );
        assert_eq!(
            redact_url_userinfo("failed fetching https://u:p@a.test/x and http://t@b.test:3128"),
            "failed fetching https://u:[REDACTED]@a.test/x and http://[REDACTED]@b.test:3128"
        );
        // Case A Go `%q` double-quoted URLs redact arbitrary RFC 3986 sub-delims (`, ; ' ) ]`).
        assert_eq!(
            redact_url_userinfo(
                r#"Get "https://alice:s3cr3t,comma;semi'q)p]b@charts.example.com/repo": dial tcp"#
            ),
            r#"Get "https://alice:[REDACTED]@charts.example.com/repo": dial tcp"#
        );
        assert_eq!(
            redact_url_userinfo(r#""http://tok;secret99@proxy.local:8443/path""#),
            r#""http://[REDACTED]@proxy.local:8443/path""#
        );
        // Case B free-text URLs redact non-prose RFC 3986 sub-delims (`! $ & * + = ~`).
        assert_eq!(
            redact_url_userinfo("https://alice:s3cr3t!bang$1&2*3+4=5~6@charts.example.com/repo"),
            "https://alice:[REDACTED]@charts.example.com/repo"
        );
        assert_eq!(
            redact_url_userinfo("'https://alice:pw@host.com',"),
            "'https://alice:[REDACTED]@host.com',"
        );
        assert_eq!(
            redact_url_userinfo("https://host1.com,https://u:pw@host2.com"),
            "https://host1.com,https://u:[REDACTED]@host2.com"
        );
        assert_eq!(
            redact_url_userinfo("https://alice:pw1@host1.com,https://bob:pw2@host2.com"),
            "https://alice:[REDACTED]@host1.com,https://bob:[REDACTED]@host2.com"
        );
        // Pathological consecutive `://` never loops infinitely.
        assert_eq!(redact_url_userinfo("https://://://"), "https://://://");
    }

    #[test]
    fn redact_url_userinfo_preserves_all_non_credential_prose_and_hosts_before_at_tokens() {
        for unchanged in [
            r#""https://example.com",ops@example.com"#,
            "https://example.com,admin@example.com",
            "<https://docs.example.com>,ops@example.com",
            r#"{"url":"https://app.example.com","contact":"ops@example.com"}"#,
            r#"{"homepage":"https://app.example.com","image":"nginx@sha256:abcdef0123456789"}"#,
            r#"<a href="https://docs.example.com">support@example.com</a>"#,
            "helm upgrade my-rel bitnami/wordpress --set externalUrl=https://blog.example.com,wordpressEmail=admin@example.com",
            r#"url="https://localhost:8080",email="ops@example.com""#,
            "url=https://app.example.com;contact=ops@example.com",
            "(https://app.example.com),ops@example.com",
            "'https://app.example.com','ops@example.com'",
            r#"{\"url\":\"https://app.example.com\",\"contact\":\"ops@example.com\"}"#,
            "<a href=https://app.example.com>ops@example.com</a>",
            "--set url=https://blog.example.com,email=admin@example.com,path=/var/data",
            "https://[2001:db8::1]:8080,ops@example.com",
            "https://[2001:db8::1],ops@example.com",
            "[https://[::1]:8080],ops@example.com",
            "url=https://localhost:8080;contact=ops@example.com",
            "https://app.example.com,nginx@sha256:abcdef0123456789",
        ] {
            assert_eq!(
                redact_url_userinfo(unchanged),
                unchanged,
                "must NOT corrupt non-credential prose: {unchanged}"
            );
            assert!(
                extract_url_userinfo_secrets(unchanged).is_empty(),
                "must NOT extract bogus secrets from: {unchanged}"
            );
        }

        // Credentialed URLs followed by email addresses preserve host AND trailing email.
        assert_eq!(
            redact_url_userinfo(r#""https://alice:RealSecret99@host1.com",ops@example.com"#),
            r#""https://alice:[REDACTED]@host1.com",ops@example.com"#
        );
        assert_eq!(
            extract_url_userinfo_secrets(
                r#""https://alice:RealSecret99@host1.com",ops@example.com"#
            ),
            vec!["RealSecret99".to_string()]
        );

        assert_eq!(
            redact_url_userinfo(
                r#"{"repo":"https://alice:RealSecret99@charts.local","owner":"ops@example.com"}"#
            ),
            r#"{"repo":"https://alice:[REDACTED]@charts.local","owner":"ops@example.com"}"#
        );
        assert_eq!(
            extract_url_userinfo_secrets(
                r#"{"repo":"https://alice:RealSecret99@charts.local","owner":"ops@example.com"}"#
            ),
            vec!["RealSecret99".to_string()]
        );

        // Unwrapped credentialed URLs + email (including IPv6), multi-@ password + email,
        // Go `%q` quoted KV + email, and escaped quote in JSON + email.
        assert_eq!(
            redact_url_userinfo("https://alice:RealSecret99@host1.com,ops@example.com"),
            "https://alice:[REDACTED]@host1.com,ops@example.com"
        );
        assert_eq!(
            redact_url_userinfo("https://alice:RealSecret99@[2001:db8::1]:8080,ops@example.com"),
            "https://alice:[REDACTED]@[2001:db8::1]:8080,ops@example.com"
        );
        assert_eq!(
            redact_url_userinfo("https://alice:p@ss@host1.com,ops@example.com"),
            "https://alice:[REDACTED]@host1.com,ops@example.com"
        );
        assert_eq!(
            redact_url_userinfo("url=https://alice:pw!1$2@host1.com,email=ops@example.com"),
            "url=https://alice:[REDACTED]@host1.com,email=ops@example.com"
        );
        assert_eq!(
            redact_url_userinfo(r#"url="https://alice:pw,1;2@host1.com",email="ops@example.com""#),
            r#"url="https://alice:[REDACTED]@host1.com",email="ops@example.com""#
        );
        assert_eq!(
            redact_url_userinfo(
                r#"{"url":"https://u:p\"q@charts.local","owner":"ops@example.com"}"#
            ),
            r#"{"url":"https://u:[REDACTED]@charts.local","owner":"ops@example.com"}"#
        );
    }

    #[test]
    fn redact_secrets_handles_flags_urls_and_extra_secrets() {
        let raw = "cmd --password=my-pass --kube-token tok123 https://u:pw@h.io raw-secret";
        let out = redact_secrets(raw, &["raw-secret", "raw"]);
        assert!(!out.contains("my-pass"));
        assert!(!out.contains("tok123"));
        assert!(!out.contains("pw"));
        assert!(!out.contains("raw-secret"));
        assert_eq!(
            out,
            "cmd --password=[REDACTED] --kube-token [REDACTED] https://u:[REDACTED]@h.io [REDACTED]"
        );

        // Interval-union ensures shorter substring secrets never truncate structured tokens
        // or corrupt `[REDACTED]` markers.
        assert_eq!(
            redact_secrets("cmd --password=sec_extra https://u:sec_extra@h.io", &["sec"]),
            "cmd --password=[REDACTED] https://u:[REDACTED]@h.io"
        );

        // Interval-union ensures `alice:PwSepSecret99://foo@proxy:8080` in stderr is fully redacted
        // when `PwSepSecret99://foo` is in `extra_secrets`.
        let pw_sep_stderr = "proxy=alice:PwSepSecret99://foo@proxy.local:8080 failed";
        let pw_sep_redacted = redact_secrets(pw_sep_stderr, &["PwSepSecret99://foo"]);
        assert_eq!(
            pw_sep_redacted,
            "proxy=alice:[REDACTED]@proxy.local:8080 failed"
        );

        // Tab-separated flags and unquoted tokens containing `,`, `;`, `'`, `)`, `]`.
        assert_eq!(
            redact_secrets("helm --password\tTabSecret99 failed", &[]),
            "helm --password\t[REDACTED] failed"
        );
        assert_eq!(
            redact_secrets("helm --password=my;SemiSecret99 failed", &[]),
            "helm --password=[REDACTED] failed"
        );
        assert_eq!(
            redact_secrets("helm --kube-token tok,CommaSecret99 failed", &[]),
            "helm --kube-token [REDACTED] failed"
        );
        assert_eq!(
            redact_secrets("helm --password=a'b,c;d)e]f next", &[]),
            "helm --password=[REDACTED] next"
        );
        assert_eq!(
            redact_secrets(
                "helm --password=\"quoted secret\" --kube-token 'sq tok' ok",
                &[]
            ),
            "helm --password=[REDACTED] --kube-token [REDACTED] ok"
        );
    }

    #[test]
    fn redact_literal_and_urls_and_secrets_preserve_flags_and_redacted_markers() {
        // Short secrets that are substrings of `[REDACTED]` never corrupt pre-existing markers.
        assert_eq!(
            redact_literal_secrets("already [REDACTED] and bare ED RED ACT", &["ED", "RED", "ACT"]),
            "already [REDACTED] and bare [REDACTED] [REDACTED] [REDACTED]"
        );
        assert_eq!(
            redact_literal_secrets("raw-secret and raw", &["raw", "raw-secret", "", REDACTED]),
            "[REDACTED] and [REDACTED]"
        );
        // Combined with structured URL redaction: `[REDACTED]` stays intact.
        assert_eq!(
            redact_urls_and_secrets("https://u:myEDpw@host.local ED", &["ED"]),
            "https://u:[REDACTED]@host.local [REDACTED]"
        );

        // Tier 2 (`redact_urls_and_secrets`) scrubs URLs & literal secrets while leaving CLI flag
        // placeholders and prose untouched.
        let text = concat!(
            "mycli --password \"$APP_PASSWORD\" --kube-token=$KUBE_TOKEN ",
            "{\"url\":\"https://app.example.com\",\"contact\":\"ops@example.com\"} ",
            "https://u:UnknownSecret99@repo.local/x ProxySecret88"
        );
        let out = redact_urls_and_secrets(text, &["ProxySecret88"]);
        assert!(out.contains("--password \"$APP_PASSWORD\""));
        assert!(out.contains("--kube-token=$KUBE_TOKEN"));
        assert!(out.contains(r#"{"url":"https://app.example.com","contact":"ops@example.com"}"#));
        assert!(out.contains("https://u:[REDACTED]@repo.local/x"));
        assert!(!out.contains("UnknownSecret99"));
        assert!(!out.contains("ProxySecret88"));
    }

    #[test]
    fn extract_url_userinfo_secrets_handles_sub_delims_and_tokens() {
        // Case A Go `%q` double-quoted URL extraction handles arbitrary prose sub-delims.
        assert_eq!(
            extract_url_userinfo_secrets(
                r#"Get "https://alice:s3cr3t,comma;semi'q)p]b@charts.example.com/repo": dial tcp"#
            ),
            vec!["s3cr3t,comma;semi'q)p]b".to_string()]
        );
        assert_eq!(
            extract_url_userinfo_secrets(r#""http://tok;secret99@proxy.local:8443/path""#),
            vec!["tok;secret99".to_string()]
        );
        // Case B free-text extraction handles non-prose RFC 3986 sub-delims directly.
        assert_eq!(
            extract_url_userinfo_secrets("http://tok!secret$99+x~y@proxy.local:8443/path"),
            vec!["tok!secret$99+x~y".to_string()]
        );
        // Pillar 1 standalone URL extraction handles arbitrary prose delimiters without quotes.
        assert_eq!(
            extract_single_url_secrets(
                "https://alice:s3cr3t,comma;semi'q)p]b@charts.example.com/repo"
            ),
            vec!["s3cr3t,comma;semi'q)p]b".to_string()]
        );
        assert!(extract_url_userinfo_secrets("https://charts.example.com/repo").is_empty());
        assert!(extract_url_userinfo_secrets("https://alice:@charts.example.com/repo").is_empty());
    }

    #[test]
    fn redact_cli_args_scrubs_flag_values_and_single_url_args() {
        let args = vec![
            "repo".to_string(),
            "add".to_string(),
            "myrepo".to_string(),
            "https://user:sec;ret,1@charts.example.com".to_string(),
            "--password".to_string(),
            "topsecret".to_string(),
            "--kube-token=tok-xyz".to_string(),
            "http://alice:Space Pw99@charts.local/repo".to_string(),
            "http://alice:80\\BsSecret99@charts.local/repo".to_string(),
            "http://alice:PwSepSecret99://foo@charts.local/repo".to_string(),
        ];
        let scrubbed = redact_cli_args(&args, &["topsecret"]);
        assert_eq!(scrubbed[3], "https://user:[REDACTED]@charts.example.com");
        assert_eq!(scrubbed[4], "--password");
        assert_eq!(scrubbed[5], "[REDACTED]");
        assert_eq!(scrubbed[6], "--kube-token=[REDACTED]");
        assert_eq!(scrubbed[7], "http://alice:[REDACTED]@charts.local/repo");
        assert_eq!(scrubbed[8], "http://alice:[REDACTED]@charts.local/repo");
        assert_eq!(scrubbed[9], "http://alice:[REDACTED]@charts.local/repo");
    }

    #[test]
    fn redact_and_extract_url_userinfo_handles_angle_brackets_quotes_and_prose_wrappers() {
        // Inside Go `%q` double-quoted URLs, `<`, `>`, escaped `\"`, and UTF-8 redact & extract.
        for (raw, expected_secret) in [
            (
                r#"Get "http://alice:Pw<Secret99@127.0.0.1:1/repo": dial tcp"#,
                "Pw<Secret99",
            ),
            (
                r#"Get "http://alice:Pw>Secret99@127.0.0.1:1/repo": dial tcp"#,
                "Pw>Secret99",
            ),
            (
                r#"Get "http://alice:Pw\"Secret99@127.0.0.1:1/repo": dial tcp"#,
                r#"Pw\"Secret99"#,
            ),
            (
                r#"Get "http://Tok<Secret99@127.0.0.1:1/repo": dial tcp"#,
                "Tok<Secret99",
            ),
            (
                r#"Get "http://alice:é<中>🔐\"@host/repo": dial tcp"#,
                r#"é<中>🔐\""#,
            ),
        ] {
            let redacted = redact_url_userinfo(raw);
            assert!(
                !redacted.contains(expected_secret),
                "leaked {expected_secret} in {redacted}"
            );
            assert!(redacted.contains("[REDACTED]@"));
            assert_eq!(
                extract_url_userinfo_secrets(raw),
                vec![expected_secret.to_string()]
            );
        }

        // Standalone Pillar 1 URL fields redact & extract raw unquoted `<`, `>`, `"`, and UTF-8.
        for (raw, expected_secret) in [
            ("http://alice:Pw<Secret99@127.0.0.1:1/repo", "Pw<Secret99"),
            ("http://alice:Pw>Secret99@127.0.0.1:1/repo", "Pw>Secret99"),
            (
                "http://alice:Pw\"Secret99@127.0.0.1:1/repo",
                "Pw\"Secret99",
            ),
            ("http://alice:é<中>🔐\"@host/repo", "é<中>🔐\""),
        ] {
            let redacted = redact_single_url(raw);
            assert!(!redacted.contains(expected_secret));
            assert!(redacted.contains("[REDACTED]@"));
            assert_eq!(
                extract_single_url_secrets(raw),
                vec![expected_secret.to_string()]
            );
        }

        // Prose-wrapped URLs preserve their closing `"` and `>` cleanly.
        assert_eq!(
            redact_url_userinfo(r#"Get "https://u:p@host": dial tcp"#),
            r#"Get "https://u:[REDACTED]@host": dial tcp"#
        );
        assert_eq!(
            redact_url_userinfo(r#"Get "https://u:p\"q@host": dial tcp"#),
            r#"Get "https://u:[REDACTED]@host": dial tcp"#
        );
        assert_eq!(
            redact_url_userinfo("see <https://u:p@host> for details"),
            "see <https://u:[REDACTED]@host> for details"
        );
        // Adjacent quoted URLs isolate each authority independently.
        assert_eq!(
            redact_url_userinfo(r#""https://host1.com","https://u:p<1@host2.com""#),
            r#""https://host1.com","https://u:[REDACTED]@host2.com""#
        );
        // Pathological consecutive `://` remains monotonic and UTF-8 safe.
        assert_eq!(redact_url_userinfo("://://://é"), "://://://é");
    }

    #[test]
    fn redact_inline_flags_handles_shell_word_quoting_escapes_and_all_7_vertical_ws() {
        // Unquoted tokens containing `<`, `>`, `"`, `'`, `\`, and POSIX escaped spaces.
        assert_eq!(
            redact_secrets("helm --password=my<Secret99 failed", &[]),
            "helm --password=[REDACTED] failed"
        );
        assert_eq!(
            redact_secrets("helm --password=my>Secret99 failed", &[]),
            "helm --password=[REDACTED] failed"
        );
        assert_eq!(
            redact_secrets("helm --password=my\"Secret99 failed", &[]),
            "helm --password=[REDACTED] failed"
        );
        assert_eq!(
            redact_secrets("helm --password=my'Secret99 failed", &[]),
            "helm --password=[REDACTED] failed"
        );
        assert_eq!(
            redact_secrets(r"helm --password=my\Secret99 failed", &[]),
            "helm --password=[REDACTED] failed"
        );
        assert_eq!(
            redact_secrets(r"helm --password=foo\ Secret99 failed", &[]),
            "helm --password=[REDACTED] failed"
        );
        assert_eq!(
            redact_secrets("helm --password=foo\\\nNextLine", &[]),
            "helm --password=[REDACTED]\nNextLine"
        );
        assert_eq!(
            redact_secrets("helm --kube-token tok<Secret99 failed", &[]),
            "helm --kube-token [REDACTED] failed"
        );

        // Shell-word & concatenated-quote cases.
        for (input, expected) in [
            (
                r"helm --password='foo'\''Secret99' failed",
                "helm --password=[REDACTED] failed",
            ),
            (
                r"helm --password 'foo'\''Secret99' failed",
                "helm --password [REDACTED] failed",
            ),
            (
                r"helm --kube-token 'tok'\''Secret99' failed",
                "helm --kube-token [REDACTED] failed",
            ),
            (
                r#"helm --password="my"Secret99 failed"#,
                "helm --password=[REDACTED] failed",
            ),
            (
                r#"helm --password "my"Secret99 failed"#,
                "helm --password [REDACTED] failed",
            ),
            (
                r#"helm --password=""Secret99 failed"#,
                "helm --password=[REDACTED] failed",
            ),
            (
                "helm --password=''Secret99 failed",
                "helm --password=[REDACTED] failed",
            ),
            (
                "helm --password='a'Secret99 failed",
                "helm --password=[REDACTED] failed",
            ),
            (
                r#"helm --password="part1"'Secret99' failed"#,
                "helm --password=[REDACTED] failed",
            ),
            (
                r#"helm --password="part1""Secret99" failed"#,
                "helm --password=[REDACTED] failed",
            ),
            (
                r#"helm --kube-token "tok"Secret99 failed"#,
                "helm --kube-token [REDACTED] failed",
            ),
            (
                r"helm --password='foo bar'\''Secret 99' failed",
                "helm --password=[REDACTED] failed",
            ),
            (
                r"helm --password='foo\'\''Secret 99' failed",
                "helm --password=[REDACTED] failed",
            ),
            (
                r#"helm --password='foo\'"'"'Secret 99' failed"#,
                "helm --password=[REDACTED] failed",
            ),
            (
                r"helm --password='foo\' next_arg",
                "helm --password=[REDACTED] next_arg",
            ),
            (
                r"helm --password='foo\'Secret99' failed",
                "helm --password=[REDACTED] failed",
            ),
            (
                r"helm --password='foo\'Secret 99' failed",
                "helm --password=[REDACTED] failed",
            ),
            (
                r"helm --password='foo\''Secret 99' failed",
                "helm --password=[REDACTED] failed",
            ),
            (
                r"helm --password='foo\'' next",
                "helm --password=[REDACTED] next",
            ),
            (
                r"helm --password='foo\\' next",
                "helm --password=[REDACTED] next",
            ),
            (
                r"helm --password='foo\\\'still' next",
                "helm --password=[REDACTED] next",
            ),
            (
                r#"helm --password="foo\"Secret99" failed"#,
                "helm --password=[REDACTED] failed",
            ),
            (
                r#"helm --password="foo\\" next"#,
                "helm --password=[REDACTED] next",
            ),
            (
                r#"helm --password="foo\\\"still" next"#,
                "helm --password=[REDACTED] next",
            ),
            (
                "helm --password=\"foo\\é\" next",
                "helm --password=[REDACTED] next",
            ),
            (
                "helm --password=\"foo\\🔐\" next",
                "helm --password=[REDACTED] next",
            ),
            ("helm --password=\"foo\\", "helm --password=[REDACTED]"),
            ("helm --password=\"\" next", "helm --password=[REDACTED] next"),
            ("helm --password= next", "helm --password=[REDACTED] next"),
        ] {
            let out = redact_secrets(input, &[]);
            assert_eq!(out, expected, "mismatch for input: {input}");
            assert!(!out.contains("Secret99"), "leaked Secret99 in: {out}");
            assert!(!out.contains("Secret 99"), "leaked Secret 99 in: {out}");
        }

        // Unicode horizontal whitespace (`' '`, `\t`, `\u{00A0}`, `\u{2003}`, `\u{3000}`) redacts cleanly.
        for hws in [
            " ",
            "\t",
            "\u{00A0}",
            "\u{2003}",
            "\u{3000}",
            " \u{00A0}\t\u{2003}\u{3000}",
        ] {
            let pw_in = format!("helm --password{hws}Secret99 failed");
            let pw_expected = format!("helm --password{hws}[REDACTED] failed");
            assert_eq!(redact_secrets(&pw_in, &[]), pw_expected);

            let tok_in = format!("helm --kube-token{hws}Secret99 failed");
            let tok_expected = format!("helm --kube-token{hws}[REDACTED] failed");
            assert_eq!(redact_secrets(&tok_in, &[]), tok_expected);
        }

        // All 7 Unicode vertical whitespace separators NEVER bleed across lines or insert zero-len `[REDACTED]`.
        for vws in [
            "\n", "\r", "\r\n", "\u{000B}", "\u{000C}", "\u{0085}", "\u{2028}", "\u{2029}",
        ] {
            for flag in ["--password", "--kube-token"] {
                let direct = format!("usage: {flag}{vws}NextLine");
                assert_eq!(
                    redact_secrets(&direct, &[]),
                    direct,
                    "direct vertical bleed for {flag} + {vws:?}"
                );
                for hws in [" ", "\t", "\u{00A0}", "\u{2003}", "\u{3000}"] {
                    let preceded = format!("usage: {flag}{hws}{vws}NextLine");
                    assert_eq!(
                        redact_secrets(&preceded, &[]),
                        preceded,
                        "horizontal+vertical bleed for {flag} + {hws:?} + {vws:?}"
                    );
                }
            }
        }
        // Left flag boundary still recognizes Unicode vertical whitespace.
        assert_eq!(
            redact_secrets("line1\u{2028}--password Secret99", &[]),
            "line1\u{2028}--password [REDACTED]"
        );
    }

    #[test]
    fn redact_and_extract_single_url_and_proxy_handle_spaces_backslashes_and_scheme_separators() {
        // Schemed proxies.
        assert_eq!(
            redact_proxy_url("http://alice:Pw<Secret99@proxy.local:8080"),
            "http://alice:[REDACTED]@proxy.local:8080"
        );
        assert_eq!(
            extract_proxy_userinfo_secrets("http://alice:Pw<Secret99@proxy.local:8080"),
            vec!["Pw<Secret99".to_string()]
        );
        assert_eq!(
            redact_proxy_url("socks5://tok;1,2@127.0.0.1:1080"),
            "socks5://[REDACTED]@127.0.0.1:1080"
        );

        // Pillar 1 malformed-port + slash-in-password regression (Gate 7 Security NEW BUG-1 #4)
        // and empty-port / pre-`@` slash-in-password regression checks.
        assert_eq!(
            redact_proxy_url("http://alice:Pw/foo@nonexistent.invalid:abc/repo"),
            "http://alice:[REDACTED]@nonexistent.invalid:abc/repo"
        );
        assert_eq!(
            extract_proxy_userinfo_secrets("http://alice:Pw/foo@nonexistent.invalid:abc/repo"),
            vec!["Pw/foo".to_string()]
        );
        assert_eq!(
            redact_single_url("http://alice:Pw/foo@nonexistent.invalid:abc/repo"),
            "http://alice:[REDACTED]@nonexistent.invalid:abc/repo"
        );
        assert_eq!(
            redact_single_url("http://alice:/Secret99@proxy:8080"),
            "http://alice:[REDACTED]@proxy:8080"
        );
        assert_eq!(
            redact_single_url("http://alice:Pw@127.0.0.1:/path/@v1"),
            "http://alice:[REDACTED]@127.0.0.1:/path/@v1"
        );
        assert_eq!(
            redact_single_url("http://alice:Pw/foo@127.0.0.1:/repo"),
            "http://alice:[REDACTED]@127.0.0.1:/repo"
        );

        // Schemeless proxies with trailing `://` in path/query/fragment/password & interior spaces.
        for (raw, expected_redacted, expected_secret) in [
            (
                "alice:NoSchemeSecret99@proxy.local:8080",
                "alice:[REDACTED]@proxy.local:8080",
                "NoSchemeSecret99",
            ),
            (
                "TokSecret99@proxy.local:8080",
                "[REDACTED]@proxy.local:8080",
                "TokSecret99",
            ),
            (
                "alice:p@ss<1>\"2;3,4@proxy.local:8080",
                "alice:[REDACTED]@proxy.local:8080",
                "p@ss<1>\"2;3,4",
            ),
            (
                "alice:QuerySep99@proxy.local:8080/p?u=http://x",
                "alice:[REDACTED]@proxy.local:8080/p?u=http://x",
                "QuerySep99",
            ),
            (
                "alice:PathSep2Secret99@proxy.local:8080/http://bar",
                "alice:[REDACTED]@proxy.local:8080/http://bar",
                "PathSep2Secret99",
            ),
            (
                "TokFragSecret99@proxy.local:8080#https://bar",
                "[REDACTED]@proxy.local:8080#https://bar",
                "TokFragSecret99",
            ),
            (
                "alice:PwSepSecret99://foo@proxy.local:8080",
                "alice:[REDACTED]@proxy.local:8080",
                "PwSepSecret99://foo",
            ),
            (
                "http://alice:PwSepSecret99://foo@proxy.local:8080",
                "http://alice:[REDACTED]@proxy.local:8080",
                "PwSepSecret99://foo",
            ),
            (
                "alice:Space PwSecret99@proxy.local:8080",
                "alice:[REDACTED]@proxy.local:8080",
                "Space PwSecret99",
            ),
            (
                "http://alice:Space PwSecret99@proxy.local:8080",
                "http://alice:[REDACTED]@proxy.local:8080",
                "Space PwSecret99",
            ),
            (
                "  \u{00A0}alice:Space Pw99@proxy.local:8080\u{2003}",
                "  \u{00A0}alice:[REDACTED]@proxy.local:8080\u{2003}",
                "Space Pw99",
            ),
        ] {
            assert_eq!(redact_proxy_url(raw), expected_redacted, "proxy: {raw}");
            assert_eq!(
                extract_proxy_userinfo_secrets(raw),
                vec![expected_secret.to_string()],
                "extract proxy: {raw}"
            );
        }

        // Single-URL redaction & extraction (interior space, NBSP, backslash, `://`-in-password).
        for (raw, expected_redacted, expected_secret) in [
            (
                "http://alice:Pw SpaceSecret99@127.0.0.1:36921/repos.json",
                "http://alice:[REDACTED]@127.0.0.1:36921/repos.json",
                "Pw SpaceSecret99",
            ),
            (
                "http://alice:Http\u{00A0}NbspSecret99@127.0.0.1:37431/repos.json",
                "http://alice:[REDACTED]@127.0.0.1:37431/repos.json",
                "Http\u{00A0}NbspSecret99",
            ),
            (
                r"http://alice:80\BsSecret99@127.0.0.1:37431/repos.json",
                "http://alice:[REDACTED]@127.0.0.1:37431/repos.json",
                r"80\BsSecret99",
            ),
            (
                "http://alice:PwSepSecret99://foo@proxy.local:8080/repo",
                "http://alice:[REDACTED]@proxy.local:8080/repo",
                "PwSepSecret99://foo",
            ),
        ] {
            assert_eq!(redact_single_url(raw), expected_redacted, "single url: {raw}");
            assert_eq!(
                extract_single_url_secrets(raw),
                vec![expected_secret.to_string()],
                "extract single url: {raw}"
            );
        }

        // Non-credential proxies and URLs remain untouched.
        for plain in [
            "proxy.local:8080",
            "127.0.0.1:3128",
            "[::1]:8080",
            "proxy.local:8080/path/@notcred",
            "",
            "   ",
        ] {
            assert_eq!(redact_proxy_url(plain), plain);
            assert!(extract_proxy_userinfo_secrets(plain).is_empty());
        }
        for plain_url in [
            "https://charts.example.com/pkg/@v1.0.0",
            "bitnami/nginx",
            "/tmp/charts/demo-1.0.0.tgz",
            "./dir/user@host/chart.tgz",
        ] {
            assert_eq!(redact_single_url(plain_url), plain_url);
            assert!(extract_single_url_secrets(plain_url).is_empty());
        }
        assert!(extract_proxy_userinfo_secrets("alice:[REDACTED]@proxy.local:8080").is_empty());
    }

    #[test]
    fn iter5_find_extra_secret_spans_protects_redacted_markers_per_secret() {
        // Sibling secret containing `[REDACTED]` must NOT disable marker protection
        // for short substring secrets like `"ED"` or `"[R"`.
        assert_eq!(
            redact_literal_secrets(
                "already [REDACTED] and [REDACTED]Secret99 and ED",
                &["[REDACTED]Secret99", "ED"]
            ),
            "already [REDACTED] and [REDACTED] and [REDACTED]"
        );
        assert_eq!(
            redact_literal_secrets(
                "already [REDACTED] and [REDACTED]Secret99",
                &["[REDACTED]Secret99", "Secret99"]
            ),
            "already [REDACTED] and [REDACTED]"
        );
        assert_eq!(
            redact_literal_secrets("already [REDACTED] and [REDACTED]", &[REDACTED]),
            "already [REDACTED] and [REDACTED]"
        );
        assert_eq!(
            redact_literal_secrets("already [REDACTED] and RED", &["RED"]),
            "already [REDACTED] and [REDACTED]"
        );
        assert_eq!(
            redact_literal_secrets(
                "already [REDACTED] and [REDACTED]Secret99 and [R",
                &["[REDACTED]Secret99", "[R"]
            ),
            "already [REDACTED] and [REDACTED] and [REDACTED]"
        );
        // Adjacent touch boundaries (`end == p_start` and `start == p_end`) are NOT overlaps.
        assert_eq!(
            redact_literal_secrets("prefix[REDACTED]suffix", &["prefix", "suffix", "ED"]),
            "[REDACTED][REDACTED][REDACTED]"
        );
        // Overlapping marker-containing secrets merge cleanly while `"ED"` is skipped on markers.
        assert_eq!(
            redact_literal_secrets(
                "[REDACTED]A[REDACTED]B",
                &["[REDACTED]A", "A[REDACTED]B", "ED"]
            ),
            "[REDACTED]"
        );
        // When all secrets contain `[REDACTED]`, all still redact cleanly.
        assert_eq!(
            redact_literal_secrets(
                "already [REDACTED] and [REDACTED]Secret99 and p[REDACTED]",
                &["[REDACTED]Secret99", "p[REDACTED]"]
            ),
            "already [REDACTED] and [REDACTED] and [REDACTED]"
        );
        // Combined structured URL redaction + marker-containing secret + short substring secret.
        assert_eq!(
            redact_secrets(
                "https://u:ED@h and [REDACTED] and [REDACTED]Secret99",
                &["[REDACTED]Secret99", "ED"]
            ),
            "https://u:[REDACTED]@h and [REDACTED] and [REDACTED]"
        );
        // Strictly O(N) performance on 10,000 `[REDACTED]` markers.
        let large = format!("{} ED", REDACTED.repeat(10_000));
        let start = std::time::Instant::now();
        let out = redact_literal_secrets(&large, &["[REDACTED]X", "ED"]);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "marker-protection scan exceeded O(N) budget: {:?}",
            start.elapsed()
        );
        assert_eq!(out, format!("{} [REDACTED]", REDACTED.repeat(10_000)));
    }

    #[test]
    fn case_a_go_quoted_and_escaped_urls_redact_all_live_302_shapes_without_prose_bleed() {
        // 1. All 21+ Gate 7 live `helm v3.22.2` HTTP 302 redirect shapes + nested query creds
        //    + escaped quotes (`\"`, `\\\"`) + single-escaped JSON-in-JSON (`\"...\"`, `\\\"...\\\"`).
        for (input, expected) in [
            // All 10 RFC 3986 §3.2.2 `sub-delims` hosts.
            (
                r#"Get "http://tok.prod,Secret99@foo+bar.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo+bar.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@foo!bar.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo!bar.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@foo$bar.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo$bar.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@foo&bar.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo&bar.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@foo*bar.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo*bar.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@foo=bar.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo=bar.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@foo;bar.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo;bar.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@foo,bar.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo,bar.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@foo(bar).invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo(bar).invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@foo'bar.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo'bar.invalid/index.yaml": dial tcp"#,
            ),
            // Empty host immediately before path / query / fragment.
            (
                r#"Get "http://tok.prod,Secret99@/index.yaml": http: no Host in request URL"#,
                r#"Get "http://[REDACTED]@/index.yaml": http: no Host in request URL"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@?k=v": http: no Host"#,
                r#"Get "http://[REDACTED]@?k=v": http: no Host"#,
            ),
            // Go `Location:` malformed ports & hosts (`:+80`, `:80!`, `{ | ^ ` \"`, parens, space).
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@nonexistent.invalid:+80/index.yaml": invalid port"#,
                r#"failed to parse Location header "http://[REDACTED]@nonexistent.invalid:+80/index.yaml": invalid port"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@127.0.0.1:+80/index.yaml": invalid port"#,
                r#"failed to parse Location header "http://[REDACTED]@127.0.0.1:+80/index.yaml": invalid port"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@[::1]:+80/index.yaml": invalid port"#,
                r#"failed to parse Location header "http://[REDACTED]@[::1]:+80/index.yaml": invalid port"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@nonexistent.invalid:80!/index.yaml": invalid port"#,
                r#"failed to parse Location header "http://[REDACTED]@nonexistent.invalid:80!/index.yaml": invalid port"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@foo{bar}.invalid/index.yaml": invalid host"#,
                r#"failed to parse Location header "http://[REDACTED]@foo{bar}.invalid/index.yaml": invalid host"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@foo|bar.invalid/index.yaml": invalid host"#,
                r#"failed to parse Location header "http://[REDACTED]@foo|bar.invalid/index.yaml": invalid host"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@foo^bar.invalid/index.yaml": invalid host"#,
                r#"failed to parse Location header "http://[REDACTED]@foo^bar.invalid/index.yaml": invalid host"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@foo`bar.invalid/index.yaml": invalid host"#,
                r#"failed to parse Location header "http://[REDACTED]@foo`bar.invalid/index.yaml": invalid host"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@foo\"bar.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@foo\"bar.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@127.0.0.1:8080(timeout)/index.yaml": invalid port"#,
                r#"failed to parse Location header "http://[REDACTED]@127.0.0.1:8080(timeout)/index.yaml": invalid port"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@127.0.0.1:8080|bad/index.yaml": invalid port"#,
                r#"failed to parse Location header "http://[REDACTED]@127.0.0.1:8080|bad/index.yaml": invalid port"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@[::1]:8080!bad/index.yaml": invalid port"#,
                r#"failed to parse Location header "http://[REDACTED]@[::1]:8080!bad/index.yaml": invalid port"#,
            ),
            (
                r#"failed to parse Location header "http://tok.prod,Secret99@nonexistent.invalid /index.yaml": invalid character " ""#,
                r#"failed to parse Location header "http://[REDACTED]@nonexistent.invalid /index.yaml": invalid character " ""#,
            ),
            // Empty ports, `%XX`, `~`, `:99999`, `:0`, `:abc`, query schemes, & nested query creds.
            (
                r#"Get "http://tok.prod,Secret99@nonexistent.invalid:/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@nonexistent.invalid:/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@[::1]:/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@[::1]:/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@nonexistent.invalid:": dial tcp"#,
                r#"Get "http://[REDACTED]@nonexistent.invalid:": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@b%C3%BCcher.example.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@b%C3%BCcher.example.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@my~host.example.invalid/index.yaml": dial tcp"#,
                r#"Get "http://[REDACTED]@my~host.example.invalid/index.yaml": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@nonexistent.invalid:99999": dial tcp"#,
                r#"Get "http://[REDACTED]@nonexistent.invalid:99999": dial tcp"#,
            ),
            (
                r#"Get "http://tok.prod,Secret99@127.0.0.1:0": dial tcp"#,
                r#"Get "http://[REDACTED]@127.0.0.1:0": dial tcp"#,
            ),
            (
                r#"parse "http://john.doe:1234,Secret99@nonexistent.invalid:abc/index.yaml": invalid port"#,
                r#"parse "http://john.doe:[REDACTED]@nonexistent.invalid:abc/index.yaml": invalid port"#,
            ),
            (
                r#"parse "http://tok.prod,Secret99@nonexistent.invalid:abc": invalid port"#,
                r#"parse "http://[REDACTED]@nonexistent.invalid:abc": invalid port"#,
            ),
            (
                r#"Get "http://api.token,Secret99@nonexistent.invalid/charts/index.yaml?mirror=http://mirror.invalid": dial tcp"#,
                r#"Get "http://[REDACTED]@nonexistent.invalid/charts/index.yaml?mirror=http://mirror.invalid": dial tcp"#,
            ),
            (
                r#"Get "https://api.token,Secret99@a.com/charts?next=https://bob:InnerSecret88@b.com": dial tcp"#,
                r#"Get "https://[REDACTED]@a.com/charts?next=https://bob:[REDACTED]@b.com": dial tcp"#,
            ),
            // Escaped `\"` and `\\` in passwords inside Go `%q`, `\"...\"`, and `\\\"...\\\"`.
            (
                r#"Get "http://alice:Pw\"Secret99@host": dial tcp"#,
                r#"Get "http://alice:[REDACTED]@host": dial tcp"#,
            ),
            (
                r#"Get "http://alice:Pw\\Secret99@host\\""#,
                r#"Get "http://alice:[REDACTED]@host\\""#,
            ),
            (
                r#"\"https://alice:p\\\"Secret99@host1.com\",\"contact\":\"ops@example.com\""#,
                r#"\"https://alice:[REDACTED]@host1.com\",\"contact\":\"ops@example.com\""#,
            ),
            (
                r#"Get \\\"http://api.token,Secret99@charts.example.com/repo\\\": dial tcp"#,
                r#"Get \\\"http://[REDACTED]@charts.example.com/repo\\\": dial tcp"#,
            ),
            (
                r#"{\"url\":\\\"https://alice:Secret99@api:8080\\\",\\\"contact\\\":\\\"ops@example.com\\\"}"#,
                r#"{\"url\":\\\"https://alice:[REDACTED]@api:8080\\\",\\\"contact\\\":\\\"ops@example.com\\\"}"#,
            ),
            // Malformed UTF-8 `%` host inside Go `%q` redacts without panic.
            (
                r#"Get "http://a:Secret99@host%é1/repo": dial tcp"#,
                r#"Get "http://a:[REDACTED]@host%é1/repo": dial tcp"#,
            ),
        ] {
            let out = redact_url_userinfo(input);
            assert_eq!(out, expected, "Case A redaction mismatch for: {input}");
            assert!(!out.contains("Secret99"), "leaked Secret99 in: {out}");
            assert!(
                !out.contains("InnerSecret88"),
                "leaked InnerSecret88 in: {out}"
            );
        }

        // 2. Zero bleed across JSON objects, JSON arrays, CJK JSON keys, HTML, unclosed escaped
        //    quotes, consumed closing quotes, and quoted prose sentences.
        for unchanged in [
            r#"{"url":"https://app.example.com","contact":"ops@example.com"}"#,
            r#"{"url":"https://localhost:8080","联系":"ops@example.com"}"#,
            r#"{"url":"https://api:8080","联系":"ops@example.com"}"#,
            r#"{"url":"https://app.example.com","联系":"nginx@sha256:0123456789"}"#,
            r#"["https://app.example.com","a@b.com","ops@example.com"]"#,
            r#"["https://app.example.com","ok!","ops@example.com"]"#,
            r#"<a href="https://docs.example.com">support@example.com</a>"#,
            r#""https://app.example.com",ops@example.com/a"b""#,
            r#""https://app.example.com",ops@example.com/a,b="c""#,
            r#""https://app.example.com",ops@example.com/a,b="""#,
            r#"\"https://app.example.com\",\"contact\":\"ops@example.com\""#,
            r#"{\"url\":\\\"https://api:8080\\\",\\\"contact\\\":\\\"ops@example.com\\\"}"#,
            r#"{"msg":"see \"https://app.example.com","contact":"ops@example.com"}"#,
            r#""https://example.com is great, email ops@example.com""#,
            r#""https://a.com"https://b.com,ops@example.com"#,
            r#""http://tok@""#,
        ] {
            assert_eq!(
                redact_url_userinfo(unchanged),
                unchanged,
                "Case A must NOT bleed across structured prose: {unchanged}"
            );
            assert!(
                extract_url_userinfo_secrets(unchanged).is_empty(),
                "Case A must NOT extract bogus secret from: {unchanged}"
            );
        }
    }

    #[test]
    fn case_b_free_text_structural_delimiter_boundary_and_prose_preservation() {
        // 1. Valid Case B free-text credentials (unquoted, '...', (...), <...>, [...], IPv6,
        //    non-prose sub-delims, UTF-8 IDNs, trailing `.`/`!`/`:`, empty/malformed ports, CJK).
        for (input, expected) in [
            (
                "https://alice:s3cr3t!bang$1&2*3+4=5~6@charts.example.com/repo",
                "https://alice:[REDACTED]@charts.example.com/repo",
            ),
            (
                "[https://alice:Secret99@[::1]:8080],ops@example.com",
                "[https://alice:[REDACTED]@[::1]:8080],ops@example.com",
            ),
            (
                "[https://alice:Secret99@[fe80::1%25eth0]:8080/repo]",
                "[https://alice:[REDACTED]@[fe80::1%25eth0]:8080/repo]",
            ),
            (
                "https://alice:Secret99@bücher.example.com/repo",
                "https://alice:[REDACTED]@bücher.example.com/repo",
            ),
            (
                "https://alice:Secret99@пример.рф",
                "https://alice:[REDACTED]@пример.рф",
            ),
            (
                "See https://alice:Secret99@charts.example.com:8080.",
                "See https://alice:[REDACTED]@charts.example.com:8080.",
            ),
            (
                "Failed https://alice:Secret99@127.0.0.1:8080!",
                "Failed https://alice:[REDACTED]@127.0.0.1:8080!",
            ),
            (
                "See https://alice:Secret99@[::1].",
                "See https://alice:[REDACTED]@[::1].",
            ),
            (
                "failed https://alice:Secret99@charts.example.com: dial tcp",
                "failed https://alice:[REDACTED]@charts.example.com: dial tcp",
            ),
            (
                "failed https://alice:Secret99@[::1]:/index.yaml",
                "failed https://alice:[REDACTED]@[::1]:/index.yaml",
            ),
            (
                "failed https://alice:Secret99@127.0.0.1:8080:err",
                "failed https://alice:[REDACTED]@127.0.0.1:8080:err",
            ),
            (
                "failed https://alice:Secret99@127.0.0.1:99999",
                "failed https://alice:[REDACTED]@127.0.0.1:99999",
            ),
            (
                "failed https://alice:Secret99@127.0.0.1:0",
                "failed https://alice:[REDACTED]@127.0.0.1:0",
            ),
            (
                "failed http://alice:Secret99@nonexistent.invalid:abc/index.yaml",
                "failed http://alice:[REDACTED]@nonexistent.invalid:abc/index.yaml",
            ),
            (
                "failed http://alice:Secret99@[::1]:abc/index.yaml",
                "failed http://alice:[REDACTED]@[::1]:abc/index.yaml",
            ),
            (
                "failed http://alice:Secret99@b%C3%BCcher.example.invalid/index.yaml",
                "failed http://alice:[REDACTED]@b%C3%BCcher.example.invalid/index.yaml",
            ),
            (
                "failed http://alice:Secret99@my~host.example.invalid/index.yaml",
                "failed http://alice:[REDACTED]@my~host.example.invalid/index.yaml",
            ),
            (
                "无法访问 https://alice:Secret99@127.0.0.1:8080请重试",
                "无法访问 https://alice:[REDACTED]@127.0.0.1:8080请重试",
            ),
            (
                "无法访问 https://alice:Secret99@127.0.0.1:8080（超时）",
                "无法访问 https://alice:[REDACTED]@127.0.0.1:8080（超时）",
            ),
            (
                "无法访问 https://alice:Secret99@127.0.0.1:8080，请重试",
                "无法访问 https://alice:[REDACTED]@127.0.0.1:8080，请重试",
            ),
            (
                "无法访问 https://alice:Secret99@127.0.0.1:8080：超时",
                "无法访问 https://alice:[REDACTED]@127.0.0.1:8080：超时",
            ),
            (
                "无法访问 https://alice:Secret99@127.0.0.1:8080。下一步",
                "无法访问 https://alice:[REDACTED]@127.0.0.1:8080。下一步",
            ),
            (
                "failed fetching https://alice:Secret99@127.0.0.1:8080(timeout)",
                "failed fetching https://alice:[REDACTED]@127.0.0.1:8080(timeout)",
            ),
            (
                "failed fetching https://alice:Secret99@127.0.0.1:8080[retry]",
                "failed fetching https://alice:[REDACTED]@127.0.0.1:8080[retry]",
            ),
            (
                "-https://alice:Secret99@charts.example.com/repo",
                "-https://alice:[REDACTED]@charts.example.com/repo",
            ),
        ] {
            let out = redact_url_userinfo(input);
            assert_eq!(out, expected, "Case B redaction mismatch for: {input}");
            assert!(!out.contains("Secret99"), "leaked Secret99 in: {out}");
        }

        // 2. Zero corruption on ALL prose baselines (CSV, JSON, HTML, Helm --set, git@, OCI
        //    digests, balanced parens, Wikipedia URLs, CJK prose, lists, emoticons, contractions).
        for unchanged in [
            "(see (https://app.example.com),ops@example.com)",
            "(see (https://app.example.com),ops@example.com) (https://en.wikipedia.org/wiki/Helm_(package_manager))",
            "(outer (see (https://app.example.com),ops@example.com))",
            "(see (https://app.example.com),ops@example.com) still happy :)",
            "(see (https://app.example.com),ops@example.com:)",
            "(see (https://app.example.com),git@github.com:org/repo)",
            "(see (https://app.example.com),nginx@sha256:abcdef0123456789)",
            "(https://app.example.com),(a@b.com),(ops@example.com)",
            "'https://app.example.com','a@b.com','ops@example.com'",
            "msg='don't (see (https://app.example.com),ops@example.com)'",
            "[see [https://app.example.com],ops@example.com] [https://charts.example.com/api?k=[1]]",
            "<see <https://app.example.com>,ops@example.com>",
            "https://app.example.com,git@github.com:org/repo",
            "https://app.example.com,nginx@sha256:abcdef0123456789",
            "https://app.example.com,mailto:ops@example.com?subject=help",
            "https://bücher.example.com,ops@example.com",
            "https://пример.рф,ops@пример.рф",
            "https://app.example.com，ops@example.com",
            "(https://app.example.com)，ops@example.com",
            "中文(see (https://app.example.com),ops@example.com)中文",
            r#""visit https://app.example.com,ops@example.com""#,
            "helm upgrade rel chart --set externalUrl=https://app.example.com,gitRepo=git@github.com:22/org/repo",
            "<a href=https://docs.example.com>ops@example.com/contact</a>",
            "123://alice:not-a-scheme@example.com",
        ] {
            assert_eq!(
                redact_url_userinfo(unchanged),
                unchanged,
                "Case B must NOT corrupt prose baseline: {unchanged}"
            );
            assert!(
                extract_url_userinfo_secrets(unchanged).is_empty(),
                "Case B must NOT extract bogus secret from: {unchanged}"
            );
        }
    }

    #[test]
    fn extra_secrets_and_pillar1_authoritatively_redact_arbitrary_punctuation_passwords() {
        // Arbitrary prose-delimiter passwords outside Go `%q` quotes are extracted by Pillar 1
        // and scrubbed 100% authoritatively via `extra_secrets` in `redact_secrets` and
        // `redact_urls_and_secrets`, including multi-`@` passwords via interval-union merging.
        let repo_urls = [
            "http://alice:8080)!Secret99@127.0.0.1:8080/repo",
            "http://alice:1234).Secret99@nonexistent.invalid/charts",
            "http://john.doe:1234,Secret99@127.0.0.1",
            "http://tok.prod;Secret99@127.0.0.1",
            "http://alice:p@corp.com,Secret99@127.0.0.1",
            "http://alice:Pw<Secret99>\"'()@proxy:8080/repo",
            "http://alice:Space Pw99@proxy:8080/repo",
            r"http://alice:80\BsSecret99@proxy:8080/repo",
            "http://alice:PwSepSecret99://foo@proxy:8080/repo",
        ];

        for url in repo_urls {
            let extracted = extract_single_url_secrets(url);
            assert!(
                !extracted.is_empty(),
                "Pillar 1 must extract secret from {url}"
            );
            let extra_refs: Vec<&str> = extracted.iter().map(String::as_str).collect();

            for wrapped in [
                format!("Unable to update ({url}): dial tcp"),
                format!("error fetching '{url}': timeout"),
                format!("see <{url}> failed"),
                format!("failed reaching {url}, retrying"),
            ] {
                let tier1 = redact_secrets(&wrapped, &extra_refs);
                let tier2 = redact_urls_and_secrets(&wrapped, &extra_refs);
                for secret in &extra_refs {
                    assert!(
                        !tier1.contains(secret),
                        "Tier 1 leaked {secret:?} in {tier1}"
                    );
                    assert!(
                        !tier2.contains(secret),
                        "Tier 2 leaked {secret:?} in {tier2}"
                    );
                }
                assert!(tier1.contains("[REDACTED]"));
                assert!(tier2.contains("[REDACTED]"));
            }
        }
    }

    #[test]
    fn pillar2_url_scanner_strict_linear_time_o1_space_and_utf8_panic_free_stress() {
        let cases = [
            "://".repeat(50_000),
            format!("\"https://{}ops@example.com\"", "a\",".repeat(25_000)),
            format!("\"https://{}ops@example.com\"", "@a\",".repeat(25_000)),
            format!("{}https://a:b@c", "(".repeat(50_000)),
            format!("(https://{}", "(".repeat(50_000)),
            "<https://a<".repeat(25_000),
            format!("https://{}ops@example.com", "a.com,".repeat(25_000)),
            format!("https://a.com,ops@example.com{}", "]".repeat(50_000)),
            format!("{}http://a:b@c", "\\".repeat(50_000)),
            format!(r#"Get "https://a:b@c/{}""#, "://".repeat(25_000)),
            "(https://a:b@c/".repeat(50_000),
            format!("获取失败(http://a:b@c/r)请{}", "中".repeat(50_000)),
            "🦀\"http://u:p@h\"日本語\u{2028}".repeat(20_000),
        ];
        for (i, payload) in cases.iter().enumerate() {
            let start = std::time::Instant::now();
            let _ = redact_url_userinfo(payload);
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "stress case {i} exceeded O(N) budget: {:?}",
                start.elapsed()
            );
        }

        // Malformed UTF-8 percent escapes and multi-byte boundary fuzzing never panic.
        let _ = redact_url_userinfo("http://a:b@host%é1/repo");
        let _ = redact_url_userinfo("http://a:b@host%🦀/repo");

        let alphabet = [
            "http://", "https://", "://", "\"", "\\\"", "\\\\\\\"", "'", "(", ")", "[", "]", "<",
            ">", "@", ":", ",", ";", "/", "?", "#", " ", "\n", "\u{2028}", "é", "中", "，", "（",
            "）", "🦀", "a", "1", "%",
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..500 {
            let mut s = String::new();
            for _ in 0..24 {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let idx = (seed >> 33) as usize % alphabet.len();
                s.push_str(alphabet[idx]);
            }
            let _ = redact_url_userinfo(&s);
            let _ = redact_secrets(&s, &[]);
            let _ = redact_proxy_url(&s);
        }
    }
}
