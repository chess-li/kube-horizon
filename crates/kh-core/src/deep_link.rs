//! `lens://app/...` deep-link protocol parser covering all 10 upstream routes.
//!
//! Performs RFC 3986 fragment/query splitting, raw-segment splitting prior to
//! strict panic-free percent-decoding, UTF-8 validation, and normalization of
//! extension package specs compatible with [`crate::extensions::ExtensionInstallInput`].

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::catalog::ClusterId;
use crate::extensions::ExtensionInstallInput;

/// Supported URI scheme for Kube Horizon / OpenLens deep links.
pub const DEEP_LINK_SCHEME: &str = "lens";

/// Supported internal authority host for `lens://app/...` deep links.
pub const DEEP_LINK_HOST: &str = "app";

/// Structured error returned when parsing an invalid or malformed deep-link URL.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DeepLinkError {
    /// Input URL was empty or whitespace-only.
    #[error("deep-link URL cannot be empty")]
    EmptyUrl,
    /// Input URL contained ASCII/Unicode control characters (`\0`, `\r`, `\n`, C0/DEL/C1).
    #[error("deep-link URL contains invalid control characters")]
    InvalidCharacters,
    /// Input URL lacked a `://` scheme delimiter.
    #[error("deep-link URL is missing '://' scheme separator")]
    MissingScheme,
    /// Scheme was not `lens` (case-insensitive).
    #[error("unsupported deep-link scheme '{0}' (expected 'lens')")]
    UnsupportedScheme(String),
    /// Authority/host was not `app` (case-insensitive) or contained userinfo/port.
    #[error("unsupported deep-link host '{0}' (expected 'app')")]
    UnsupportedHost(String),
    /// Malformed or truncated percent-escape sequence (e.g., `%ZZ`, `%2`, `%`).
    #[error("invalid percent-encoding in deep-link URL: '{0}'")]
    InvalidPercentEncoding(String),
    /// Percent-decoded bytes did not form valid UTF-8.
    #[error("percent-decoded deep-link component is not valid UTF-8")]
    InvalidUtf8,
}

/// Parsed internal `lens://app/...` deep-link route (all 10 upstream routes + `Unknown`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeepLinkRoute {
    /// `lens://app/preferences[?highlight=<tab>]`
    Preferences {
        /// Optional preferences tab/section highlight query parameter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        highlight: Option<String>,
    },
    /// `lens://app` or `lens://app/`
    Home,
    /// `lens://app/landing`
    Landing,
    /// `lens://app/landing/view/:group/:kind`
    CatalogCategory {
        /// Catalog category group (e.g., `"entity.k8slens.dev"`).
        group: String,
        /// Catalog category kind (e.g., `"KubernetesCluster"`).
        kind: String,
    },
    /// `lens://app/cluster`
    AddCluster,
    /// `lens://app/entity/:entityId/settings[#<tab>]`
    EntitySettings {
        /// Target catalog entity UID.
        entity_id: String,
        /// Optional settings section/tab fragment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab: Option<String>,
    },
    /// `lens://app/cluster/:clusterId` (deprecated alias in upstream OpenLens)
    Cluster {
        /// Target cluster ID.
        cluster_id: ClusterId,
    },
    /// `lens://app/cluster/:clusterId/settings[#<tab>]` (deprecated alias in upstream OpenLens)
    ClusterSettings {
        /// Target cluster ID.
        cluster_id: ClusterId,
        /// Optional settings section/tab fragment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab: Option<String>,
    },
    /// `lens://app/extensions`
    Extensions,
    /// `lens://app/extensions/install/[<@>publisher/]<name>[?version=<v>]`
    InstallExtension {
        /// Normalized scope/publisher without leading `'@'`, when scoped.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        publisher: Option<String>,
        /// Package name.
        name: String,
        /// Optional version pin from `?version=<v>`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
    /// Unrecognized path under `lens://app/<tail>`.
    Unknown {
        /// Remaining path portion after `lens://app/`.
        tail: String,
    },
}

impl DeepLinkRoute {
    /// Parses a `lens://app/...` deep-link URL into a typed [`DeepLinkRoute`].
    pub fn parse(url: &str) -> Result<Self, DeepLinkError> {
        if url.chars().any(char::is_control) {
            return Err(DeepLinkError::InvalidCharacters);
        }

        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err(DeepLinkError::EmptyUrl);
        }

        let Some((scheme, rest)) = trimmed.split_once("://") else {
            return Err(DeepLinkError::MissingScheme);
        };

        if !scheme.eq_ignore_ascii_case(DEEP_LINK_SCHEME) {
            return Err(DeepLinkError::UnsupportedScheme(scheme.to_string()));
        }

        // RFC 3986: strip `#fragment` FIRST, then `?query` from the preceding slice.
        let (before_fragment, raw_fragment) = match rest.split_once('#') {
            Some((before, frag)) => (before, Some(frag)),
            None => (rest, None),
        };
        let (authority_and_path, raw_query) = match before_fragment.split_once('?') {
            Some((ap, query)) => (ap, Some(query)),
            None => (before_fragment, None),
        };

        let (authority, raw_path) = match authority_and_path.split_once('/') {
            Some((host, path)) => (host, path),
            None => (authority_and_path, ""),
        };

        // Strict authority check: rejects empty host, wrong host, userinfo, and ports.
        if !authority.eq_ignore_ascii_case(DEEP_LINK_HOST) {
            return Err(DeepLinkError::UnsupportedHost(authority.to_string()));
        }

        let fragment = match raw_fragment {
            Some(raw) => {
                let decoded = percent_decode(raw)?;
                let clean = decoded.trim();
                if clean.is_empty() {
                    None
                } else {
                    Some(clean.to_string())
                }
            }
            None => None,
        };

        let query_params = match raw_query {
            Some(raw) => parse_query_params(raw)?,
            None => Vec::new(),
        };

        if raw_path.is_empty() {
            return Ok(Self::Home);
        }

        // Normalize a single trailing slash on non-empty paths (e.g. "/preferences/"),
        // while preserving interior empty segments ("/cluster//settings") as invalid.
        let normalized_raw_path = raw_path.strip_suffix('/').unwrap_or(raw_path);

        // Split on raw '/' BEFORE percent-decoding so "%2F" remains within a single segment.
        let mut segments = Vec::new();
        for raw_segment in normalized_raw_path.split('/') {
            segments.push(percent_decode(raw_segment)?);
        }

        let seg_lower: Vec<String> = segments
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let seg_lower_refs: Vec<&str> = seg_lower.iter().map(String::as_str).collect();
        let route = match seg_lower_refs.as_slice() {
            ["preferences"] => Self::Preferences {
                highlight: query_param(&query_params, "highlight"),
            },
            ["landing"] => Self::Landing,
            ["landing", "view", _, _]
                if !segments[2].trim().is_empty() && !segments[3].trim().is_empty() =>
            {
                Self::CatalogCategory {
                    group: segments[2].clone(),
                    kind: segments[3].clone(),
                }
            }
            ["cluster"] => Self::AddCluster,
            ["entity", _, "settings"] if !segments[1].trim().is_empty() => Self::EntitySettings {
                entity_id: segments[1].clone(),
                tab: fragment,
            },
            ["cluster", _] if !segments[1].trim().is_empty() => Self::Cluster {
                cluster_id: ClusterId::new(&segments[1]),
            },
            ["cluster", _, "settings"] if !segments[1].trim().is_empty() => {
                Self::ClusterSettings {
                    cluster_id: ClusterId::new(&segments[1]),
                    tab: fragment,
                }
            }
            ["extensions"] => Self::Extensions,
            ["extensions", "install", _] => build_install_extension_route(
                None,
                &segments[2],
                query_param(&query_params, "version"),
                raw_path,
            ),
            ["extensions", "install", _, _] => {
                let raw_publisher = &segments[2];
                let publisher = raw_publisher.strip_prefix('@').unwrap_or(raw_publisher);
                build_install_extension_route(
                    Some(publisher),
                    &segments[3],
                    query_param(&query_params, "version"),
                    raw_path,
                )
            }
            _ => Self::Unknown {
                tail: raw_path.to_string(),
            },
        };

        Ok(route)
    }

    /// Returns `true` for deprecated upstream route aliases (`Cluster`, `ClusterSettings`).
    pub fn is_deprecated(&self) -> bool {
        matches!(self, Self::Cluster { .. } | Self::ClusterSettings { .. })
    }

    /// Returns `true` when this route fell through to [`DeepLinkRoute::Unknown`].
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }

    /// Formats an npm/extension package specifier (`@publisher/name@version` or `name@version`)
    /// directly compatible with [`crate::extensions::ExtensionInstallInput::parse`].
    pub fn extension_package_spec(&self) -> Option<String> {
        let Self::InstallExtension {
            publisher,
            name,
            version,
        } = self
        else {
            return None;
        };

        let base = match publisher {
            Some(pub_name) => format!("@{pub_name}/{name}"),
            None => name.clone(),
        };

        Some(match version {
            Some(ver) => format!("{base}@{ver}"),
            None => base,
        })
    }
}

impl FromStr for DeepLinkRoute {
    type Err = DeepLinkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn parse_query_params(raw_query: &str) -> Result<Vec<(String, String)>, DeepLinkError> {
    let mut params = Vec::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode(raw_key)?;
        let value = percent_decode(raw_value)?;
        params.push((key, value));
    }
    Ok(params)
}

fn build_install_extension_route(
    publisher: Option<&str>,
    name: &str,
    version: Option<String>,
    raw_path: &str,
) -> DeepLinkRoute {
    let publisher_valid = publisher.is_none_or(|p| is_valid_npm_ident(p) && !has_local_path_suffix(p));
    let name_valid = is_valid_npm_ident(name) && !has_local_path_suffix(name);
    let version_valid = version.as_deref().is_none_or(is_valid_npm_version);

    if !publisher_valid || !name_valid || !version_valid {
        return DeepLinkRoute::Unknown {
            tail: raw_path.to_string(),
        };
    }

    let expected_scope = publisher.map(ToOwned::to_owned);
    let expected_name = name.to_string();
    let expected_version = version;

    let candidate = DeepLinkRoute::InstallExtension {
        publisher: expected_scope.clone(),
        name: expected_name.clone(),
        version: expected_version.clone(),
    };

    let roundtrips_as_npm = candidate
        .extension_package_spec()
        .as_deref()
        .and_then(|spec| ExtensionInstallInput::parse(spec).ok())
        .is_some_and(|parsed| match parsed {
            ExtensionInstallInput::NpmPackage {
                scope,
                name: parsed_name,
                version: parsed_version,
            } => {
                scope == expected_scope
                    && parsed_name == expected_name
                    && parsed_version == expected_version
            }
            ExtensionInstallInput::LocalPath(_) | ExtensionInstallInput::Url(_) => false,
        });

    if roundtrips_as_npm {
        candidate
    } else {
        DeepLinkRoute::Unknown {
            tail: raw_path.to_string(),
        }
    }
}

fn is_valid_npm_ident(ident: &str) -> bool {
    !ident.is_empty()
        && ident.len() <= 214
        && !ident.starts_with('.')
        && !ident.starts_with('_')
        && !ident.contains("..")
        && ident
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
}

fn has_local_path_suffix(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.ends_with(".tgz")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tar")
        || lower.ends_with(".json")
}

fn is_valid_npm_version(version: &str) -> bool {
    !version.is_empty()
        && !version.contains('@')
        && !version.contains('/')
        && !version.contains('\\')
        && !version.contains("..")
        && !version.contains("://")
        && !version
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        && !has_local_path_suffix(version)
}

fn query_param(params: &[(String, String)], key: &str) -> Option<String> {
    params
        .iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.trim())
        .rfind(|v| !v.is_empty())
        .map(ToOwned::to_owned)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Strict panic-free RFC 3986 percent-decoder (preserves `+` literally).
fn percent_decode(input: &str) -> Result<String, DeepLinkError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            let Some(&hi) = bytes.get(i + 1) else {
                return Err(DeepLinkError::InvalidPercentEncoding(
                    input[i..].to_string(),
                ));
            };
            let Some(&lo) = bytes.get(i + 2) else {
                return Err(DeepLinkError::InvalidPercentEncoding(
                    input[i..].to_string(),
                ));
            };
            let (Some(hi_val), Some(lo_val)) = (hex_value(hi), hex_value(lo)) else {
                let bad: String = input[i..].chars().take(3).collect();
                return Err(DeepLinkError::InvalidPercentEncoding(bad));
            };
            out.push((hi_val << 4) | lo_val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    let decoded = String::from_utf8(out).map_err(|_| DeepLinkError::InvalidUtf8)?;
    if decoded.chars().any(char::is_control) {
        return Err(DeepLinkError::InvalidCharacters);
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_10_routes_and_case_insensitive_scheme_host() {
        // 1. Preferences
        assert_eq!(
            DeepLinkRoute::parse("lens://app/preferences").unwrap(),
            DeepLinkRoute::Preferences { highlight: None }
        );
        assert_eq!(
            DeepLinkRoute::parse("LENS://APP/preferences/?highlight=editor#ignored").unwrap(),
            DeepLinkRoute::Preferences {
                highlight: Some("editor".to_string())
            }
        );
        // Empty highlight query param normalizes to None; '?' inside '#fragment' is NOT query.
        assert_eq!(
            DeepLinkRoute::parse("lens://app/preferences?highlight=").unwrap(),
            DeepLinkRoute::Preferences { highlight: None }
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://app/preferences#frag?highlight=editor").unwrap(),
            DeepLinkRoute::Preferences { highlight: None }
        );

        // 2. Home
        assert_eq!(DeepLinkRoute::parse("lens://app").unwrap(), DeepLinkRoute::Home);
        assert_eq!(DeepLinkRoute::parse("lens://app/").unwrap(), DeepLinkRoute::Home);

        // 3. Landing
        assert_eq!(
            DeepLinkRoute::parse("lens://app/landing").unwrap(),
            DeepLinkRoute::Landing
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://app/landing/").unwrap(),
            DeepLinkRoute::Landing
        );

        // 4. CatalogCategory
        assert_eq!(
            DeepLinkRoute::parse("lens://app/landing/view/entity.k8slens.dev/KubernetesCluster")
                .unwrap(),
            DeepLinkRoute::CatalogCategory {
                group: "entity.k8slens.dev".to_string(),
                kind: "KubernetesCluster".to_string(),
            }
        );

        // 5. AddCluster
        assert_eq!(
            DeepLinkRoute::parse("lens://app/cluster").unwrap(),
            DeepLinkRoute::AddCluster
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://app/cluster/").unwrap(),
            DeepLinkRoute::AddCluster
        );

        // 6. EntitySettings (+ fragment tab + encoded %2F stays inside single segment!)
        assert_eq!(
            DeepLinkRoute::parse("lens://app/entity/a%2Fb/settings#proxy").unwrap(),
            DeepLinkRoute::EntitySettings {
                entity_id: "a/b".to_string(),
                tab: Some("proxy".to_string()),
            }
        );

        // 7. Cluster (deprecated)
        let cluster = DeepLinkRoute::parse("lens://app/cluster/abc123").unwrap();
        assert!(cluster.is_deprecated());
        assert_eq!(
            cluster,
            DeepLinkRoute::Cluster {
                cluster_id: ClusterId::new("abc123"),
            }
        );

        // 8. ClusterSettings (deprecated)
        let cluster_settings =
            DeepLinkRoute::parse("lens://app/cluster/abc123/settings#metrics").unwrap();
        assert!(cluster_settings.is_deprecated());
        assert_eq!(
            cluster_settings,
            DeepLinkRoute::ClusterSettings {
                cluster_id: ClusterId::new("abc123"),
                tab: Some("metrics".to_string()),
            }
        );

        // 9. Extensions (case-insensitive scheme, host, and static route keyword)
        assert_eq!(
            DeepLinkRoute::parse("Lens://App/Extensions/").unwrap(),
            DeepLinkRoute::Extensions
        );
        assert_eq!(
            DeepLinkRoute::parse("LENS://APP/Landing/View/entity.k8slens.dev/KubernetesCluster")
                .unwrap(),
            DeepLinkRoute::CatalogCategory {
                group: "entity.k8slens.dev".to_string(),
                kind: "KubernetesCluster".to_string(),
            }
        );

        // 10. InstallExtension (unscoped, @publisher/name, publisher/name, %40publisher/name, semver +build)
        let unscoped =
            DeepLinkRoute::parse("lens://app/extensions/install/lens-ext?version=1.2.3+build.4")
                .unwrap();
        assert_eq!(
            unscoped,
            DeepLinkRoute::InstallExtension {
                publisher: None,
                name: "lens-ext".to_string(),
                version: Some("1.2.3+build.4".to_string()),
            }
        );
        assert_eq!(
            unscoped.extension_package_spec().as_deref(),
            Some("lens-ext@1.2.3+build.4")
        );

        let scoped_at = DeepLinkRoute::parse(
            "lens://app/extensions/install/@mirantis/lens-ext?version=2.0.0",
        )
        .unwrap();
        let scoped_encoded = DeepLinkRoute::parse(
            "lens://app/extensions/install/%40mirantis/lens-ext?version=2.0.0",
        )
        .unwrap();
        let scoped_plain =
            DeepLinkRoute::parse("lens://app/extensions/install/mirantis/lens-ext?version=2.0.0")
                .unwrap();
        assert_eq!(scoped_at, scoped_encoded);
        assert_eq!(scoped_at, scoped_plain);
        let spec = scoped_at.extension_package_spec().unwrap();
        assert_eq!(spec, "@mirantis/lens-ext@2.0.0");
        assert_eq!(
            ExtensionInstallInput::parse(&spec).expect("valid npm package spec"),
            ExtensionInstallInput::NpmPackage {
                scope: Some("mirantis".to_string()),
                name: "lens-ext".to_string(),
                version: Some("2.0.0".to_string()),
            }
        );

        // FromStr trait works identically.
        assert_eq!(
            "lens://app/extensions".parse::<DeepLinkRoute>().unwrap(),
            DeepLinkRoute::Extensions
        );
    }

    #[test]
    fn rejects_invalid_schemes_hosts_control_chars_and_malformed_percent_encoding() {
        assert_eq!(DeepLinkRoute::parse(""), Err(DeepLinkError::EmptyUrl));
        assert_eq!(DeepLinkRoute::parse("   "), Err(DeepLinkError::EmptyUrl));
        assert_eq!(
            DeepLinkRoute::parse("lens://app/preferences\n"),
            Err(DeepLinkError::InvalidCharacters)
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://app/pref\0"),
            Err(DeepLinkError::InvalidCharacters)
        );
        assert_eq!(
            DeepLinkRoute::parse("not-a-url"),
            Err(DeepLinkError::MissingScheme)
        );
        assert_eq!(
            DeepLinkRoute::parse("https://app/preferences"),
            Err(DeepLinkError::UnsupportedScheme("https".to_string()))
        );
        assert_eq!(
            DeepLinkRoute::parse("lens:///preferences"),
            Err(DeepLinkError::UnsupportedHost(String::new()))
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://evil/preferences"),
            Err(DeepLinkError::UnsupportedHost("evil".to_string()))
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://app:8080/preferences"),
            Err(DeepLinkError::UnsupportedHost("app:8080".to_string()))
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://user@app/preferences"),
            Err(DeepLinkError::UnsupportedHost("user@app".to_string()))
        );

        // Malformed / truncated percent encoding & invalid UTF-8
        assert!(matches!(
            DeepLinkRoute::parse("lens://app/entity/%ZZ/settings"),
            Err(DeepLinkError::InvalidPercentEncoding(_))
        ));
        assert!(matches!(
            DeepLinkRoute::parse("lens://app/entity/%2/settings"),
            Err(DeepLinkError::InvalidPercentEncoding(_))
        ));
        assert!(matches!(
            DeepLinkRoute::parse("lens://app/entity/abc%"),
            Err(DeepLinkError::InvalidPercentEncoding(_))
        ));
        assert_eq!(
            DeepLinkRoute::parse("lens://app/entity/%FF/settings"),
            Err(DeepLinkError::InvalidUtf8)
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://app/entity/%C0%AF/settings"),
            Err(DeepLinkError::InvalidUtf8)
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://app/entity/%ED%A0%80/settings"),
            Err(DeepLinkError::InvalidUtf8)
        );
    }

    #[test]
    fn empty_required_params_and_unrecognized_paths_fall_through_to_unknown() {
        for url in [
            "lens://app/does/not/exist",
            "lens://app/cluster//settings",
            "lens://app/entity//settings",
            "lens://app/landing/view//Pod",
            "lens://app/extensions/install/",
            "lens://app/extensions/install/@/pkg",
            "lens://app/extensions/install/@scopeonly",
        ] {
            let route = DeepLinkRoute::parse(url).expect("valid lens://app URL");
            assert!(route.is_unknown(), "expected Unknown for {url}, got {route:?}");
        }

        // Valid multi-byte UTF-8 percent encoding succeeds.
        let utf8_route = DeepLinkRoute::parse("lens://app/entity/%E4%B8%AD%E6%96%87/settings")
            .expect("valid utf8");
        assert_eq!(
            utf8_route,
            DeepLinkRoute::EntitySettings {
                entity_id: "中文".to_string(),
                tab: None,
            }
        );
    }

    #[test]
    fn percent_decode_never_panics_on_multibyte_utf8_after_percent() {
        for url in [
            "lens://app/entity/%中/settings",
            "lens://app/entity/%aé/settings",
            "lens://app/entity/%🚀/settings",
            "lens://app/preferences?highlight=%2é",
            "lens://app/preferences?highlight=%中",
            "lens://app/preferences?%aé=1",
            "lens://app/entity/%0中/settings",
            "lens://app/entity/id/settings#%中",
        ] {
            let err = DeepLinkRoute::parse(url).expect_err(&format!("expected error for {url}"));
            assert!(
                matches!(err, DeepLinkError::InvalidPercentEncoding(_)),
                "expected InvalidPercentEncoding for {url}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_percent_encoded_control_characters_in_all_components() {
        for url in [
            // Path segments (C0, CR, LF, ESC, DEL, C1 NEL)
            "lens://app/entity/foo%00bar/settings",
            "lens://app/entity/foo%0Abar/settings",
            "lens://app/entity/foo%0Dbar/settings",
            "lens://app/cluster/abc%1B%5B31m",
            "lens://app/cluster/abc%7Fdef",
            "lens://app/cluster/abc%C2%85def",
            "lens://app/extensions/install/pkg%00evil",
            // Query keys and values
            "lens://app/preferences?highlight=editor%00evil",
            "lens://app/preferences?highlight=editor%0Aevil",
            "lens://app/preferences?highlight=editor%0Devil",
            "lens://app/preferences?highlight=editor%1Bevil",
            "lens://app/preferences?highlight=editor%7Fevil",
            "lens://app/preferences?highlight=editor%C2%85evil",
            "lens://app/preferences?%00=1",
            "lens://app/preferences?%C2%85=1",
            // Fragments
            "lens://app/entity/e1/settings#tab%00evil",
            "lens://app/entity/e1/settings#tab%0Aevil",
            "lens://app/entity/e1/settings#tab%0Devil",
            "lens://app/entity/e1/settings#tab%1Bevil",
            "lens://app/entity/e1/settings#tab%7Fevil",
            "lens://app/entity/e1/settings#tab%C2%85evil",
        ] {
            assert_eq!(
                DeepLinkRoute::parse(url),
                Err(DeepLinkError::InvalidCharacters),
                "expected InvalidCharacters for {url}"
            );
        }
    }

    #[test]
    fn install_extension_blocks_smuggling_and_invalid_npm_specs_and_roundtrips_valid() {
        // Every path/URL smuggling vector and invalid npm identifier/version MUST fall through to Unknown.
        for bad_url in [
            "lens://app/extensions/install/%2Fetc%2Fpasswd",
            "lens://app/extensions/install/..%2F..%2Fevil.tgz",
            "lens://app/extensions/install/evil.tgz",
            "lens://app/extensions/install/evil.tar",
            "lens://app/extensions/install/evil.tar.gz",
            "lens://app/extensions/install/evil.json",
            "lens://app/extensions/install/@mirantis/evil.tgz",
            "lens://app/extensions/install/@mirantis/evil.json",
            "lens://app/extensions/install/@mirantis/pkg?version=1.0.0.tgz",
            "lens://app/extensions/install/@mirantis/pkg?version=1.0.0.tar.gz",
            "lens://app/extensions/install/https%3A%2F%2Fevil.com%2Fpwn.tgz",
            "lens://app/extensions/install/@@org/pkg",
            "lens://app/extensions/install/@Org/MyPkg",
            "lens://app/extensions/install/@mirantis/@pkg",
            "lens://app/extensions/install/pkg@1.0?version=2.0",
            "lens://app/extensions/install/@org/pkg?version=1.0@2.0",
            "lens://app/extensions/install/@org/pkg?version=1.0/../../x",
            "lens://app/extensions/install/@org/pkg?version=1.0%5Cevil",
            "lens://app/extensions/install/@org/pkg?version=1.0..2",
            "lens://app/extensions/install/@org/pkg?version=1.0%20beta",
            "lens://app/extensions/install/my%20pkg",
            "lens://app/extensions/install/%20/pkg",
            "lens://app/extensions/install/@%20/pkg",
            "lens://app/extensions/install/@org/a%2Fb",
            "lens://app/extensions/install/.hidden-pkg",
            "lens://app/extensions/install/_underscore-pkg",
            "lens://app/extensions/install/@.badscope/pkg",
            "lens://app/extensions/install/a..b",
        ] {
            let route = DeepLinkRoute::parse(bad_url)
                .unwrap_or_else(|e| panic!("expected Ok(Unknown) for {bad_url}, got Err({e:?})"));
            assert!(
                route.is_unknown(),
                "expected Unknown for smuggling/invalid npm URL {bad_url}, got {route:?}"
            );
        }

        // Valid unscoped, scoped, and versioned install URLs MUST round-trip to ExtensionInstallInput::NpmPackage.
        for (url, exp_scope, exp_name, exp_ver) in [
            ("lens://app/extensions/install/lens-ext", None, "lens-ext", None),
            (
                "lens://app/extensions/install/lens-ext?version=1.2.3+build.4",
                None,
                "lens-ext",
                Some("1.2.3+build.4"),
            ),
            (
                "lens://app/extensions/install/@mirantis/lens-ext",
                Some("mirantis"),
                "lens-ext",
                None,
            ),
            (
                "lens://app/extensions/install/@my-org/ext_v2.0?version=2.1.0-rc.1",
                Some("my-org"),
                "ext_v2.0",
                Some("2.1.0-rc.1"),
            ),
            (
                "lens://app/extensions/install/mirantis/lens-ext?version=latest",
                Some("mirantis"),
                "lens-ext",
                Some("latest"),
            ),
        ] {
            let route = DeepLinkRoute::parse(url).expect("valid install URL");
            let spec = route
                .extension_package_spec()
                .expect("InstallExtension must produce package spec");
            assert_eq!(
                ExtensionInstallInput::parse(&spec).expect("spec must parse as NpmPackage"),
                ExtensionInstallInput::NpmPackage {
                    scope: exp_scope.map(ToOwned::to_owned),
                    name: exp_name.to_string(),
                    version: exp_ver.map(ToOwned::to_owned),
                }
            );
        }
    }

    #[test]
    fn whitespace_only_required_params_fall_through_and_duplicate_query_params_resolve() {
        for blank_param_url in [
            "lens://app/entity/%20/settings",
            "lens://app/cluster/%20",
            "lens://app/cluster/%20/settings",
            "lens://app/landing/view/%20/Pod",
            "lens://app/landing/view/group/%20",
            "lens://app/extensions/install/%20",
            "lens://app/extensions/install/@%20/pkg",
            "lens://app/extensions/install/@org/%20",
        ] {
            let route = DeepLinkRoute::parse(blank_param_url).expect("valid URL syntax");
            assert!(
                route.is_unknown(),
                "expected Unknown for blank param URL {blank_param_url}, got {route:?}"
            );
        }

        // Duplicate query params: empty values do not mask non-empty values; last non-empty wins.
        assert_eq!(
            DeepLinkRoute::parse("lens://app/preferences?highlight=&highlight=editor").unwrap(),
            DeepLinkRoute::Preferences {
                highlight: Some("editor".to_string()),
            }
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://app/preferences?highlight=editor&highlight=").unwrap(),
            DeepLinkRoute::Preferences {
                highlight: Some("editor".to_string()),
            }
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://app/preferences?highlight=first&highlight=second")
                .unwrap(),
            DeepLinkRoute::Preferences {
                highlight: Some("second".to_string()),
            }
        );
        assert_eq!(
            DeepLinkRoute::parse("lens://app/extensions/install/lens-ext?version=&version=1.2.3")
                .unwrap(),
            DeepLinkRoute::InstallExtension {
                publisher: None,
                name: "lens-ext".to_string(),
                version: Some("1.2.3".to_string()),
            }
        );
    }
}
