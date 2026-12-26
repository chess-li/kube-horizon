//! Error types and HTTP/Kubernetes status classification for `kh-kube`.

use std::error::Error as StdError;
use std::io::ErrorKind;
use std::path::PathBuf;

use thiserror::Error;

/// Convenience result alias for all `kh-kube` operations.
pub type KubeResult<T> = std::result::Result<T, KubeError>;

/// Unified error type for Kubernetes kubeconfig sync, auth/TLS/proxy, discovery,
/// connection lifecycle, and downstream M2B/M2C operations.
#[derive(Debug, Error)]
pub enum KubeError {
    /// Kubernetes API `Status` error or non-2xx HTTP response (HTTP status preserved).
    #[error("kubernetes API error (HTTP {status} {reason}): {message}")]
    Api {
        /// HTTP status code (e.g., 401, 403, 404, 410, 503).
        status: u16,
        /// Kubernetes `Status.reason` or HTTP canonical reason phrase.
        reason: String,
        /// Human-readable error message from API status or response body.
        message: String,
    },

    /// `reqwest` transport, connection, or builder error (URL stripped to prevent secret leakage).
    #[error("HTTP request error: {0}")]
    Reqwest(#[source] reqwest::Error),

    /// Other `kube::Error` variants (hyper, tower service, stream, request building).
    #[error("kubernetes client error: {0}")]
    Kube(#[source] Box<kube::Error>),

    /// Kubeconfig structural or loading error.
    #[error("kubeconfig error: {0}")]
    Kubeconfig(String),

    /// Kubeconfig YAML validation failed with one or more collected errors.
    #[error("kubeconfig validation failed: {}", .0.join("; "))]
    Validation(Vec<String>),

    /// Requested context does not exist in kubeconfig file.
    #[error("context '{0}' not found in kubeconfig")]
    ContextNotFound(String),

    /// Deleting `current-context` while other contexts remain requires an explicit replacement.
    #[error(
        "deleting current-context '{context_name}' requires a replacement from remaining contexts: {}",
        remaining_contexts.join(", ")
    )]
    CurrentContextReplacementRequired {
        /// The `current-context` the caller requested to delete.
        context_name: String,
        /// Remaining valid context names in the same kubeconfig file.
        remaining_contexts: Vec<String>,
    },

    /// Supplied replacement `current-context` is invalid or equals the deleted context.
    #[error("invalid replacement current-context '{replacement}' while deleting '{context_name}'")]
    InvalidReplacementContext {
        /// The context being deleted.
        context_name: String,
        /// The invalid replacement name supplied by the caller.
        replacement: String,
    },

    /// Authentication/credential failure (exec plugin, tokenFile, OIDC, basic, client cert/key).
    /// Maps to `ClusterHealthStatus::AccessDenied` during health check.
    #[error("authentication error: {0}")]
    Auth(String),

    /// TLS / CA / certificate configuration error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Proxy configuration or protocol error.
    #[error("proxy error: {0}")]
    Proxy(String),

    /// API group/version/resource discovery or resolution error.
    #[error("API discovery error: {0}")]
    Discovery(String),

    /// Kubeconfig filesystem watcher / sync error.
    #[error("kubeconfig sync error: {0}")]
    Sync(String),

    /// Cluster ID is not registered in `ClusterManager`.
    #[error("cluster '{0}' not found")]
    ClusterNotFound(String),

    /// Operation timed out.
    #[error("operation timed out: {0}")]
    Timeout(String),

    /// Operation cancelled by disconnect / `CancellationToken`.
    #[error("operation cancelled")]
    Cancelled,

    /// Filesystem I/O error with optional path context.
    #[error(
        "I/O error{}: {source}",
        path.as_ref().map(|p| format!(" at '{}'", p.display())).unwrap_or_default()
    )]
    Io {
        /// Optional filesystem path associated with the I/O failure.
        path: Option<PathBuf>,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// YAML parse or serialization error (`serde-saphyr`).
    #[error("YAML error: {0}")]
    Yaml(String),

    /// JSON parse or serialization error (`serde_json`).
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl KubeError {
    /// Construct a path-annotated I/O error.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }

    /// Construct an I/O error without a specific path.
    pub fn io_without_path(source: std::io::Error) -> Self {
        Self::Io { path: None, source }
    }

    /// Build a `KubeError::Api` from a raw HTTP status code and response body,
    /// attempting to decode a Kubernetes `Status` payload first.
    pub fn from_http_response(status: u16, body: &str) -> Self {
        if let Ok(k8s_status) = serde_json::from_str::<kube::core::Status>(body)
            && (!k8s_status.message.is_empty()
                || !k8s_status.reason.is_empty()
                || k8s_status.code != 0)
        {
            let code = if k8s_status.code != 0 {
                k8s_status.code
            } else {
                status
            };
            let reason = if k8s_status.reason.is_empty() {
                canonical_http_reason(code)
            } else {
                k8s_status.reason
            };
            let message = if k8s_status.message.is_empty() {
                reason.clone()
            } else {
                k8s_status.message
            };
            return Self::Api {
                status: code,
                reason,
                message,
            };
        }

        let reason = canonical_http_reason(status);
        let trimmed = body.trim();
        let message = if trimmed.is_empty() {
            reason.clone()
        } else {
            truncate_utf8(trimmed, 1024).to_owned()
        };

        Self::Api {
            status,
            reason,
            message,
        }
    }

    /// Extract the HTTP status code if this error originated from an HTTP/Kubernetes API response.
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            Self::Reqwest(err) => err.status().map(|s| s.as_u16()),
            Self::Kube(err) => match err.as_ref() {
                kube::Error::Api(status) => Some(effective_kube_status_code(status)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns `true` if this error carries an HTTP `4xx` status code.
    pub fn is_4xx(&self) -> bool {
        self.status_code().is_some_and(|c| (400..500).contains(&c))
    }

    /// Returns `true` if this error carries an HTTP `5xx` status code.
    pub fn is_5xx(&self) -> bool {
        self.status_code().is_some_and(|c| (500..600).contains(&c))
    }

    /// Returns `true` if this error represents Kubernetes `410 Gone` / `Expired` (watch relist).
    pub fn is_gone_410(&self) -> bool {
        if self.status_code() == Some(410) {
            return true;
        }
        matches!(
            self,
            Self::Api { reason, .. }
                if reason.eq_ignore_ascii_case("Expired") || reason.eq_ignore_ascii_case("Gone")
        )
    }

    /// Returns `true` for HTTP `401 Unauthorized` or `404 Not Found` (watch halt conditions).
    pub fn is_auth_or_not_found(&self) -> bool {
        matches!(self.status_code(), Some(401 | 404))
    }

    /// Returns `true` for HTTP `403 Forbidden`.
    pub fn is_forbidden_403(&self) -> bool {
        self.status_code() == Some(403)
    }

    /// Returns `true` for credential/authentication plugin failures (`KubeError::Auth`).
    pub fn is_auth_failure(&self) -> bool {
        matches!(self, Self::Auth(_))
    }

    /// Returns `true` if this error (or any error in its source chain) represents a timeout.
    pub fn is_timeout(&self) -> bool {
        match self {
            Self::Timeout(_) => return true,
            Self::Reqwest(err) if err.is_timeout() => return true,
            Self::Io { source, .. } if source.kind() == ErrorKind::TimedOut => return true,
            _ => {}
        }

        let mut current: Option<&(dyn StdError + 'static)> = self.source();
        let mut depth = 0;
        while let Some(err) = current {
            if depth >= 16 {
                break;
            }
            if let Some(io_err) = err.downcast_ref::<std::io::Error>()
                && io_err.kind() == ErrorKind::TimedOut
            {
                return true;
            }
            if let Some(req_err) = err.downcast_ref::<reqwest::Error>()
                && req_err.is_timeout()
            {
                return true;
            }
            if err.downcast_ref::<tokio::time::error::Elapsed>().is_some() {
                return true;
            }
            let lower = err.to_string().to_ascii_lowercase();
            if lower.contains("timed out") || lower.contains("timeout") {
                return true;
            }
            current = err.source();
            depth += 1;
        }

        false
    }
}

/// Derive a reliable HTTP status code from a Kubernetes `Status` payload even if `code == 0`.
pub(crate) fn effective_kube_status_code(status: &kube::core::Status) -> u16 {
    if status.code != 0 {
        return status.code;
    }
    match status.reason.as_str() {
        "BadRequest" => 400,
        "Unauthorized" => 401,
        "Forbidden" => 403,
        "NotFound" => 404,
        "MethodNotAllowed" => 405,
        "Conflict" => 409,
        "Gone" | "Expired" => 410,
        "Invalid" => 422,
        "TooManyRequests" => 429,
        "ServiceUnavailable" => 503,
        "Timeout" | "ServerTimeout" => 504,
        _ => 500,
    }
}

fn canonical_http_reason(status: u16) -> String {
    reqwest::StatusCode::from_u16(status)
        .ok()
        .and_then(|c| c.canonical_reason())
        .unwrap_or("")
        .to_owned()
}

pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl From<kube::Error> for KubeError {
    fn from(err: kube::Error) -> Self {
        match err {
            kube::Error::Api(status) => {
                let code = effective_kube_status_code(&status);
                let reason = if status.reason.is_empty() {
                    canonical_http_reason(code)
                } else {
                    status.reason
                };
                let message = if status.message.is_empty() {
                    reason.clone()
                } else {
                    status.message
                };
                Self::Api {
                    status: code,
                    reason,
                    message,
                }
            }
            kube::Error::Auth(e) => Self::Auth(e.to_string()),
            kube::Error::RustlsTls(e) => Self::Tls(e.to_string()),
            kube::Error::ProxyProtocolUnsupported { proxy_url } => {
                let redacted = crate::client_builder::redact_proxy_url(&proxy_url.to_string());
                Self::Proxy(format!(
                    "configured proxy '{redacted}' uses an unsupported protocol"
                ))
            }
            kube::Error::ProxyProtocolDisabled {
                proxy_url,
                protocol_feature,
            } => {
                let redacted = crate::client_builder::redact_proxy_url(&proxy_url.to_string());
                Self::Proxy(format!(
                    "configured proxy '{redacted}' requires the disabled feature {protocol_feature:?}"
                ))
            }
            kube::Error::InferKubeconfig(e) => Self::Kubeconfig(e.to_string()),
            kube::Error::InferConfig(e) => Self::Kubeconfig(e.to_string()),
            kube::Error::Discovery(e) => Self::Discovery(e.to_string()),
            kube::Error::SerdeError(e) => Self::Json(e),
            other => Self::Kube(Box::new(other)),
        }
    }
}

impl From<reqwest::Error> for KubeError {
    fn from(err: reqwest::Error) -> Self {
        let sanitized = err.without_url();
        if let Some(status) = sanitized.status() {
            let code = status.as_u16();
            let reason = status.canonical_reason().unwrap_or("").to_owned();
            let message = sanitized.to_string();
            return Self::Api {
                status: code,
                reason,
                message,
            };
        }
        Self::Reqwest(sanitized)
    }
}

impl From<notify::Error> for KubeError {
    fn from(err: notify::Error) -> Self {
        Self::Sync(err.to_string())
    }
}

impl From<std::io::Error> for KubeError {
    fn from(source: std::io::Error) -> Self {
        Self::Io { path: None, source }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_status_classification_works() {
        let e401 = KubeError::from_http_response(401, r#"{"kind":"Status","code":401,"reason":"Unauthorized","message":"bad token"}"#);
        assert_eq!(e401.status_code(), Some(401));
        assert!(e401.is_4xx());
        assert!(!e401.is_5xx());
        assert!(e401.is_auth_or_not_found());
        assert!(!e401.is_forbidden_403());
        assert!(!e401.is_gone_410());

        let e403 = KubeError::from_http_response(403, "Forbidden");
        assert_eq!(e403.status_code(), Some(403));
        assert!(e403.is_4xx());
        assert!(e403.is_forbidden_403());
        assert!(!e403.is_auth_or_not_found());

        let e404 = KubeError::from_http_response(404, "");
        assert!(e404.is_auth_or_not_found());

        let e410 = KubeError::from_http_response(410, r#"{"kind":"Status","code":0,"reason":"Expired","message":"too old"}"#);
        assert_eq!(e410.status_code(), Some(410));
        assert!(e410.is_gone_410());

        let e503 = KubeError::from_http_response(503, "Service Unavailable");
        assert_eq!(e503.status_code(), Some(503));
        assert!(e503.is_5xx());
        assert!(!e503.is_4xx());

        let auth = KubeError::Auth("exec failed".into());
        assert!(auth.is_auth_failure());
        assert_eq!(auth.status_code(), None);

        let timeout = KubeError::io_without_path(std::io::Error::new(ErrorKind::TimedOut, "timed out"));
        assert!(timeout.is_timeout());
    }

    #[test]
    fn truncate_utf8_respects_char_boundaries() {
        let s = "hello 🚀 world";
        let truncated = truncate_utf8(s, 8);
        assert_eq!(truncated, "hello ");
    }

    #[test]
    fn from_kube_proxy_protocol_errors_redacts_credentials() {
        let uri = kube::Config::new(
            "SOCKS5://alice:DirectSecretPwd@proxy.corp:1080"
                .parse()
                .expect("parse proxy uri"),
        )
        .cluster_url;

        let unsupported = KubeError::from(kube::Error::ProxyProtocolUnsupported {
            proxy_url: Box::new(uri.clone()),
        });
        assert!(matches!(unsupported, KubeError::Proxy(_)));
        let unsupported_display = unsupported.to_string();
        let unsupported_debug = format!("{unsupported:?}");
        for text in [&unsupported_display, &unsupported_debug] {
            assert!(
                !text.contains("alice") && !text.contains("DirectSecretPwd"),
                "ProxyProtocolUnsupported leaked credentials: {text}"
            );
            assert!(
                text.contains("proxy.corp:1080"),
                "expected proxy host preserved in {text}"
            );
        }

        let disabled = KubeError::from(kube::Error::ProxyProtocolDisabled {
            proxy_url: Box::new(uri),
            protocol_feature: "kube/socks5",
        });
        assert!(matches!(disabled, KubeError::Proxy(_)));
        let disabled_display = disabled.to_string();
        let disabled_debug = format!("{disabled:?}");
        for text in [&disabled_display, &disabled_debug] {
            assert!(
                !text.contains("alice") && !text.contains("DirectSecretPwd"),
                "ProxyProtocolDisabled leaked credentials: {text}"
            );
            assert!(
                text.contains("proxy.corp:1080") && text.contains("kube/socks5"),
                "expected proxy host and feature preserved in {text}"
            );
        }
    }
}
