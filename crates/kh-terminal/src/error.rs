//! Error types and strict input validation for `kh-terminal`.

use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by PTY sessions, `kubectl` management, Pod exec/attach, and NodeShell.
#[derive(Debug, Error)]
pub enum TerminalError {
    /// A caller-supplied identifier or parameter failed validation (e.g., flag injection or empty name).
    #[error("invalid argument `{field}`: {reason}")]
    InvalidArgument {
        /// Name of the invalid field or parameter.
        field: &'static str,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// PTY allocation, spawn, resize, or control failure.
    #[error("PTY error: {0}")]
    Pty(String),

    /// Standard filesystem or subprocess I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Attempted to interact with a terminal session that has already been closed or exited.
    #[error("terminal session is closed")]
    Closed,

    /// Error resolving, downloading, or verifying a `kubectl` binary.
    #[error("kubectl error: {0}")]
    Kubectl(String),

    /// HTTP client/transport failure during `kubectl` binary download.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Node shell pod did not reach `Running` phase before the configured timeout expired.
    #[error("Pod creation timed out")]
    NodeShellTimeout,

    /// Node shell pod failed during creation or terminated before exec could attach.
    #[error("Failed to be created: {0}")]
    NodeShellFailed(String),

    /// Generic backend failure (e.g., `kubectl` subprocess exit failure).
    #[error("backend error: {0}")]
    Backend(String),

    /// Filesystem path operation failed for a specific path.
    #[error("path error for `{path}`: {reason}")]
    Path {
        /// Offending filesystem path.
        path: PathBuf,
        /// Failure detail.
        reason: String,
    },
}

/// Validates a Kubernetes identifier (`namespace`, `pod`, `container`, `node_name`, `imagePullSecret`)
/// before passing it to `kubectl` argv or Pod manifests.
///
/// Rejects empty strings, leading `'-'` (CLI flag injection), ASCII control characters
/// (`\0`, `\r`, `\n`, `\t`, etc.), any whitespace, `'/'`, `'\\'`, `".."`, and exact `"."`.
pub fn validate_k8s_identifier(field: &'static str, value: &str) -> Result<(), TerminalError> {
    if value.is_empty() {
        return Err(TerminalError::InvalidArgument {
            field,
            reason: "must not be empty".to_string(),
        });
    }
    if value.starts_with('-') {
        return Err(TerminalError::InvalidArgument {
            field,
            reason: "must not start with '-' (potential flag injection)".to_string(),
        });
    }
    if value == "." || value.contains("..") {
        return Err(TerminalError::InvalidArgument {
            field,
            reason: "must not contain path traversal segments".to_string(),
        });
    }
    if value.contains('/') || value.contains('\\') {
        return Err(TerminalError::InvalidArgument {
            field,
            reason: "must not contain path separators".to_string(),
        });
    }
    if value
        .chars()
        .any(|ch| ch.is_ascii_control() || ch.is_whitespace())
    {
        return Err(TerminalError::InvalidArgument {
            field,
            reason: "must not contain whitespace or control characters".to_string(),
        });
    }
    Ok(())
}
