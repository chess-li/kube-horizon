//! Helm repository management, `repositories.yaml` parsing, EC#14 Bitnami auto-bootstrap,
//! and Artifact Hub public repository listing.

use std::borrow::Cow;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::env::{
    HelmConfig, collect_config_url_secrets, exec_helm, exec_helm_with_stdin,
    validate_no_control_chars, validate_password, validate_path_arg, validate_public_repos_url,
    validate_repo_name, validate_repo_url, validate_username,
};
use crate::error::{
    HelmError, REDACTED, extract_single_url_secrets, has_scheme_prefix, redact_secrets,
    redact_single_url,
};

/// Curated Artifact Hub public Helm repositories feed (OpenLens upstream URL).
pub const PUBLIC_HELM_REPOS_URL: &str =
    "https://github.com/lensapp/artifact-hub-repositories/releases/download/latest/repositories.json";

/// Default repository name auto-bootstrapped when 0 repositories are configured (EC#14).
pub const DEFAULT_BOOTSTRAP_REPO_NAME: &str = "bitnami";

/// Default repository URL auto-bootstrapped when 0 repositories are configured (EC#14).
pub const DEFAULT_BOOTSTRAP_REPO_URL: &str = "https://charts.bitnami.com/bitnami";

/// Verbatim Helm stderr marker emitted by `helm repo update` when 0 repositories exist.
pub const NO_REPOSITORIES_FOUND_MARKER: &str =
    "no repositories found. You must add one before updating";

/// Hard upper bound on HTTP response size when fetching public Helm repositories (16 MiB).
pub const MAX_PUBLIC_REPOS_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound on `repositories.yaml` file size (16 MiB).
const MAX_REPOSITORIES_YAML_BYTES: u64 = 16 * 1024 * 1024;

/// Specification for adding or updating a Helm chart repository (`helm repo add`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmRepoSpec {
    /// Local repository alias (e.g. `"bitnami"`).
    pub name: String,
    /// Repository URL (`https://...`, `http://...`, or `oci://...`).
    pub url: String,
    /// Optional HTTP Basic Auth username (`--username`).
    #[serde(default)]
    pub username: Option<String>,
    /// Optional HTTP Basic Auth password (piped via `--password-stdin`, redacted in `Debug`).
    #[serde(default)]
    pub password: Option<String>,
    /// Optional CA bundle path (`--ca-file`).
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Optional client certificate path (`--cert-file`).
    #[serde(default)]
    pub cert_file: Option<PathBuf>,
    /// Optional client private key path (`--key-file`).
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Skip TLS certificate verification (`--insecure-skip-tls-verify`).
    #[serde(default)]
    pub insecure_skip_tls_verify: bool,
    /// Forward credentials to all domains (`--pass-credentials-all`).
    #[serde(default)]
    pub pass_credentials_all: bool,
    /// Overwrite an existing repository with the same name (`--force-update`).
    #[serde(default)]
    pub force_update: bool,
}

impl HelmRepoSpec {
    /// Creates a minimal [`HelmRepoSpec`] with default auth/TLS flags disabled.
    #[must_use]
    pub fn new(name: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            url: url.into(),
            username: None,
            password: None,
            ca_file: None,
            cert_file: None,
            key_file: None,
            insecure_skip_tls_verify: false,
            pass_credentials_all: false,
            force_update: false,
        }
    }
}

impl fmt::Debug for HelmRepoSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_password = self.password.as_ref().map(|_| REDACTED);
        f.debug_struct("HelmRepoSpec")
            .field("name", &self.name)
            .field("url", &redact_single_url(&self.url))
            .field("username", &self.username)
            .field("password", &redacted_password)
            .field("ca_file", &self.ca_file)
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .field("insecure_skip_tls_verify", &self.insecure_skip_tls_verify)
            .field("pass_credentials_all", &self.pass_credentials_all)
            .field("force_update", &self.force_update)
            .finish()
    }
}

/// Active configured Helm repository parsed from `repositories.yaml`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmRepo {
    /// Local repository alias.
    pub name: String,
    /// Repository URL.
    pub url: String,
    /// Resolved local index cache file (`<HELM_REPOSITORY_CACHE>/<name>-index.yaml`).
    pub cache_file_path: PathBuf,
    /// Optional HTTP Basic Auth username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional HTTP Basic Auth password (redacted in `Debug`).
    #[serde(default)]
    pub password: Option<String>,
    /// Optional CA bundle path.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Optional client certificate path.
    #[serde(default)]
    pub cert_file: Option<PathBuf>,
    /// Optional client private key path.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Whether TLS certificate verification is skipped for this repository.
    #[serde(default)]
    pub insecure_skip_tls_verify: bool,
    /// Whether credentials are passed across redirects/domains.
    #[serde(default)]
    pub pass_credentials_all: bool,
}

impl fmt::Debug for HelmRepo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_password = self.password.as_ref().map(|_| REDACTED);
        f.debug_struct("HelmRepo")
            .field("name", &self.name)
            .field("url", &redact_single_url(&self.url))
            .field("cache_file_path", &self.cache_file_path)
            .field("username", &self.username)
            .field("password", &redacted_password)
            .field("ca_file", &self.ca_file)
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .field("insecure_skip_tls_verify", &self.insecure_skip_tls_verify)
            .field("pass_credentials_all", &self.pass_credentials_all)
            .finish()
    }
}

/// Entry from the curated Artifact Hub public Helm repositories catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicHelmRepo {
    /// Repository name slug.
    pub name: String,
    /// Repository URL.
    pub url: String,
    /// Optional human-readable display name (`null` in many Artifact Hub entries).
    #[serde(default)]
    pub display_name: Option<String>,
    /// Optional Artifact Hub repository UUID.
    #[serde(default)]
    pub repository_id: Option<String>,
    /// Whether the repository is marked official on Artifact Hub.
    #[serde(default)]
    pub official: bool,
    /// Whether the publisher is verified on Artifact Hub.
    #[serde(default)]
    pub verified_publisher: bool,
    /// Whether the repository is marked disabled on Artifact Hub.
    #[serde(default)]
    pub disabled: bool,
    /// Optional publishing organization slug.
    #[serde(default)]
    pub organization_name: Option<String>,
    /// Optional publishing organization display name.
    #[serde(default)]
    pub organization_display_name: Option<String>,
    /// Optional individual publisher alias.
    #[serde(default)]
    pub user_alias: Option<String>,
}

/// Raw deserialization shape of Helm's `repositories.yaml` (supports mixed camelCase / snake_case).
#[derive(Debug, Default, Deserialize)]
struct RawRepositoriesFile {
    #[serde(default, deserialize_with = "deserialize_opt_vec_skip_nulls")]
    repositories: Vec<RawRepoEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct RawRepoEntry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default, rename = "caFile", alias = "ca_file")]
    ca_file: Option<String>,
    #[serde(default, rename = "certFile", alias = "cert_file")]
    cert_file: Option<String>,
    #[serde(default, rename = "keyFile", alias = "key_file")]
    key_file: Option<String>,
    #[serde(
        default,
        alias = "insecureSkipTlsVerify",
        deserialize_with = "deserialize_null_default"
    )]
    insecure_skip_tls_verify: bool,
    #[serde(
        default,
        alias = "passCredentialsAll",
        deserialize_with = "deserialize_null_default"
    )]
    pass_credentials_all: bool,
}

/// Best-effort scalar-only string wrapper for defense-in-depth `repositories.yaml` secret
/// extraction: converts any YAML scalar (`str`, integer, float, bool) to `Some(String)` while
/// draining `null`, sequences (`[a, b]`), and mappings (`{ bad: 1 }`) via `IgnoredAny` without
/// failing the parent document or dropping healthy sibling entries.
#[derive(Debug, Default)]
struct OptionalScalarString(Option<String>);

impl<'de> Deserialize<'de> for OptionalScalarString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ScalarVisitor;

        impl<'de> Visitor<'de> for ScalarVisitor {
            type Value = OptionalScalarString;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a YAML scalar or ignored container")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(None))
            }

            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                deserializer.deserialize_any(self)
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(Some(v.to_string())))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(Some(v.to_string())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(Some(v.to_string())))
            }

            fn visit_i128<E>(self, v: i128) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(Some(v.to_string())))
            }

            fn visit_u128<E>(self, v: u128) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(Some(v.to_string())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(Some(v.to_string())))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(Some(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(Some(v)))
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(OptionalScalarString(
                    std::str::from_utf8(v).ok().map(str::to_owned),
                ))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptionalScalarString(None))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptionalScalarString(None))
            }
        }

        deserializer.deserialize_any(ScalarVisitor)
    }
}

/// Minimal resilient deserialization shape used exclusively for best-effort secret extraction
/// from `repositories.yaml`: isolates non-mapping entries, non-string keys, and non-scalar field
/// values so one malformed repo entry never drops healthy sibling repositories' secrets.
#[derive(Debug, Default)]
struct RawRepoSecretsFile {
    repositories: Vec<RawRepoSecretEntry>,
}

#[derive(Debug, Default)]
struct RawRepoSecretEntry {
    name: Option<String>,
    url: Option<String>,
    password: Option<String>,
}

impl<'de> Deserialize<'de> for RawRepoSecretEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntryVisitor;

        impl<'de> Visitor<'de> for EntryVisitor {
            type Value = RawRepoSecretEntry;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a repository mapping entry or ignored non-mapping value")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                deserializer.deserialize_any(self)
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_i128<E>(self, _: i128) -> Result<Self::Value, E> {
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_u128<E>(self, _: u128) -> Result<Self::Value, E> {
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_bytes<E>(self, _: &[u8]) -> Result<Self::Value, E> {
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawRepoSecretEntry::default())
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entry = RawRepoSecretEntry::default();
                while let Some(key) = map.next_key::<OptionalScalarString>()? {
                    match key.0.as_deref() {
                        Some("name") => {
                            entry.name = map.next_value::<OptionalScalarString>()?.0;
                        }
                        Some("url") => {
                            entry.url = map.next_value::<OptionalScalarString>()?.0;
                        }
                        Some("password") => {
                            entry.password = map.next_value::<OptionalScalarString>()?.0;
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(entry)
            }
        }

        deserializer.deserialize_any(EntryVisitor)
    }
}

struct ResilientRepoEntries(Vec<RawRepoSecretEntry>);

impl<'de> Deserialize<'de> for ResilientRepoEntries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntriesVisitor;

        impl<'de> Visitor<'de> for EntriesVisitor {
            type Value = ResilientRepoEntries;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of repository entries or ignored non-sequence value")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                deserializer.deserialize_any(self)
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_i128<E>(self, _: i128) -> Result<Self::Value, E> {
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_u128<E>(self, _: u128) -> Result<Self::Value, E> {
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_bytes<E>(self, _: &[u8]) -> Result<Self::Value, E> {
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(ResilientRepoEntries(Vec::new()))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = seq.next_element::<RawRepoSecretEntry>()? {
                    if entry.url.is_some() || entry.password.is_some() {
                        entries.push(entry);
                    }
                }
                Ok(ResilientRepoEntries(entries))
            }
        }

        deserializer.deserialize_any(EntriesVisitor)
    }
}

impl<'de> Deserialize<'de> for RawRepoSecretsFile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FileVisitor;

        impl<'de> Visitor<'de> for FileVisitor {
            type Value = RawRepoSecretsFile;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a repositories.yaml mapping or ignored value")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                deserializer.deserialize_any(self)
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_i128<E>(self, _: i128) -> Result<Self::Value, E> {
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_u128<E>(self, _: u128) -> Result<Self::Value, E> {
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_bytes<E>(self, _: &[u8]) -> Result<Self::Value, E> {
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RawRepoSecretsFile::default())
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut repositories = Vec::new();
                while let Some(key) = map.next_key::<OptionalScalarString>()? {
                    if key.0.as_deref() == Some("repositories") {
                        repositories = map.next_value::<ResilientRepoEntries>()?.0;
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(RawRepoSecretsFile { repositories })
            }
        }

        deserializer.deserialize_any(FileVisitor)
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_opt_vec_skip_nulls<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<Option<T>>>::deserialize(deserializer)?
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect())
}

fn repositories_yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 32,
            max_documents: 4,
            max_nodes: 100_000,
            max_events: 250_000,
            max_anchors: 1_000,
            max_aliases: 2_000,
            max_total_scalar_bytes: 16 * 1024 * 1024,
            max_inclusion_depth: 0,
            enforce_alias_anchor_ratio: true,
        },
        alias_limits: serde_saphyr::alias_limits! {
            max_total_replayed_events: 50_000,
            max_replay_stack_depth: 16,
            max_alias_expansions_per_anchor: 256,
        },
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::LastWins,
        strict_booleans: true,
        with_snippet: false,
    }
}

/// Parses Helm's `repositories.yaml` content and resolves each repository's local cache path.
pub(crate) fn parse_repositories_yaml(
    yaml: &str,
    cache_dir: &Path,
) -> Result<Vec<HelmRepo>, HelmError> {
    if yaml.trim().is_empty() {
        return Ok(Vec::new());
    }

    let parsed: RawRepositoriesFile =
        serde_saphyr::from_str_with_options(yaml, repositories_yaml_options())
            .map_err(|err| HelmError::YamlParse(err.without_snippet().to_string()))?;

    let mut repos = Vec::with_capacity(parsed.repositories.len());
    for entry in parsed.repositories {
        validate_repo_name(&entry.name)?;
        let cache_file_path = cache_dir.join(format!("{}-index.yaml", entry.name));

        let non_empty_str = |opt: Option<String>| -> Option<String> {
            opt.filter(|s| !s.is_empty())
        };
        let non_empty_path = |opt: Option<String>| -> Option<PathBuf> {
            opt.filter(|s| !s.is_empty()).map(PathBuf::from)
        };

        repos.push(HelmRepo {
            name: entry.name,
            url: entry.url,
            cache_file_path,
            username: non_empty_str(entry.username),
            password: non_empty_str(entry.password),
            ca_file: non_empty_path(entry.ca_file),
            cert_file: non_empty_path(entry.cert_file),
            key_file: non_empty_path(entry.key_file),
            insecure_skip_tls_verify: entry.insecure_skip_tls_verify,
            pass_credentials_all: entry.pass_credentials_all,
        });
    }

    Ok(repos)
}

/// Reads and parses `repositories.yaml` from disk, returning `Ok(vec![])` if the file does not exist.
pub(crate) async fn read_repositories_file(
    repo_config_path: PathBuf,
    cache_dir: PathBuf,
) -> Result<Vec<HelmRepo>, HelmError> {
    tokio::task::spawn_blocking(move || read_repositories_file_sync(&repo_config_path, &cache_dir))
        .await
        .map_err(|err| HelmError::InvalidInput(format!("blocking repo read task failed: {err}")))?
}

fn read_repositories_yaml_text_sync(repo_config_path: &Path) -> Result<Option<String>, HelmError> {
    // Check metadata BEFORE File::open so opening a Unix FIFO cannot block indefinitely.
    let pre_meta = match std::fs::metadata(repo_config_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(HelmError::Io {
                path: repo_config_path.to_path_buf(),
                source,
            });
        }
    };
    if !pre_meta.is_file() {
        return Err(HelmError::InvalidInput(format!(
            "repositories config `{}` is not a regular file",
            repo_config_path.display()
        )));
    }
    if pre_meta.len() > MAX_REPOSITORIES_YAML_BYTES {
        return Err(HelmError::InvalidInput(format!(
            "repositories config `{}` exceeds {} byte limit",
            repo_config_path.display(),
            MAX_REPOSITORIES_YAML_BYTES
        )));
    }

    let file = match std::fs::File::open(repo_config_path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(HelmError::Io {
                path: repo_config_path.to_path_buf(),
                source,
            });
        }
    };

    let meta = file.metadata().map_err(|source| HelmError::Io {
        path: repo_config_path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(HelmError::InvalidInput(format!(
            "repositories config `{}` is not a regular file",
            repo_config_path.display()
        )));
    }
    if meta.len() > MAX_REPOSITORIES_YAML_BYTES {
        return Err(HelmError::InvalidInput(format!(
            "repositories config `{}` exceeds {} byte limit",
            repo_config_path.display(),
            MAX_REPOSITORIES_YAML_BYTES
        )));
    }

    let mut buf = Vec::new();
    file.take(MAX_REPOSITORIES_YAML_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| HelmError::Io {
            path: repo_config_path.to_path_buf(),
            source,
        })?;
    if buf.len() as u64 > MAX_REPOSITORIES_YAML_BYTES {
        return Err(HelmError::InvalidInput(format!(
            "repositories config `{}` exceeds {} byte limit",
            repo_config_path.display(),
            MAX_REPOSITORIES_YAML_BYTES
        )));
    }

    let yaml = String::from_utf8(buf).map_err(|err| {
        HelmError::YamlParse(format!(
            "repositories config `{}` is not valid UTF-8: {err}",
            repo_config_path.display()
        ))
    })?;

    Ok(Some(yaml))
}

fn read_repositories_file_sync(
    repo_config_path: &Path,
    cache_dir: &Path,
) -> Result<Vec<HelmRepo>, HelmError> {
    let Some(yaml) = read_repositories_yaml_text_sync(repo_config_path)? else {
        return Ok(Vec::new());
    };
    parse_repositories_yaml(&yaml, cache_dir)
}

fn resolve_best_effort_repo_config_path_with_env<F>(
    config: &HelmConfig,
    mut get_env: F,
) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    if let Some(path) = config
        .repository_config
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        return Some(path.clone());
    }

    let non_empty_env = |getter: &mut F, key: &str| -> Option<PathBuf> {
        getter(key).filter(|v| !v.is_empty()).map(PathBuf::from)
    };

    if let Some(repo_cfg) = non_empty_env(&mut get_env, "HELM_REPOSITORY_CONFIG") {
        return Some(repo_cfg);
    }
    if let Some(cfg_home) = non_empty_env(&mut get_env, "HELM_CONFIG_HOME") {
        return Some(cfg_home.join("repositories.yaml"));
    }
    if let Some(xdg_home) = non_empty_env(&mut get_env, "XDG_CONFIG_HOME") {
        return Some(xdg_home.join("helm").join("repositories.yaml"));
    }

    #[cfg(target_os = "macos")]
    {
        non_empty_env(&mut get_env, "HOME")
            .map(|h| h.join("Library").join("Preferences").join("helm").join("repositories.yaml"))
    }
    #[cfg(windows)]
    {
        non_empty_env(&mut get_env, "APPDATA").map(|a| a.join("helm").join("repositories.yaml"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        non_empty_env(&mut get_env, "HOME")
            .map(|h| h.join(".config").join("helm").join("repositories.yaml"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

fn resolve_best_effort_repo_config_path(config: &HelmConfig) -> Option<PathBuf> {
    resolve_best_effort_repo_config_path_with_env(config, |k| std::env::var_os(k))
}

fn repositories_secrets_yaml_options() -> serde_saphyr::Options {
    let mut opts = repositories_yaml_options();
    opts.leading_zero_numbers_as_strings = true;
    opts.non_finite_float_policy = serde_saphyr::NonFiniteFloatPolicy::AsString;
    opts
}

fn extract_repositories_secrets_from_yaml(yaml: &str, repo_filter: Option<&str>) -> Vec<String> {
    if yaml.trim().is_empty() {
        return Vec::new();
    }
    let Ok(parsed) = serde_saphyr::from_str_with_options::<RawRepoSecretsFile>(
        yaml,
        repositories_secrets_yaml_options(),
    ) else {
        return Vec::new();
    };

    let mut secrets = Vec::new();
    for entry in parsed.repositories {
        if let Some(target_repo) = repo_filter
            && entry.name.as_deref() != Some(target_repo)
        {
            continue;
        }
        if let Some(url) = entry.url.as_deref() {
            secrets.extend(extract_single_url_secrets(url));
        }
        if let Some(pw) = entry.password
            && !pw.is_empty()
            && pw != REDACTED
        {
            secrets.push(pw);
        }
    }
    secrets.sort_unstable();
    secrets.dedup();
    secrets
}

fn extract_repositories_secrets_sync(
    repo_config_path: &Path,
    repo_filter: Option<&str>,
) -> Vec<String> {
    let Ok(Some(yaml)) = read_repositories_yaml_text_sync(repo_config_path) else {
        return Vec::new();
    };
    extract_repositories_secrets_from_yaml(&yaml, repo_filter)
}

/// Best-effort, regular-file-guarded, size-bounded extraction of embedded URL userinfo and
/// Basic Auth passwords from `repositories.yaml`.
///
/// Silently returns an empty `Vec` on missing, unreadable, non-regular (FIFO/device/directory),
/// oversized, non-UTF-8, or malformed YAML files so caller command semantics and error handling
/// remain strictly unchanged.
pub(crate) async fn best_effort_repo_secrets(
    config: &HelmConfig,
    repo_filter: Option<&str>,
) -> Vec<String> {
    let Some(repo_cfg_path) = resolve_best_effort_repo_config_path(config) else {
        return Vec::new();
    };
    let filter_owned = repo_filter.map(str::to_string);
    tokio::task::spawn_blocking(move || {
        extract_repositories_secrets_sync(&repo_cfg_path, filter_owned.as_deref())
    })
    .await
    .unwrap_or_default()
}

/// Executes `helm repo add` with strict input validation, `--password-stdin`, and secret redaction.
pub(crate) async fn add_repo_with_config(
    config: &HelmConfig,
    spec: &HelmRepoSpec,
) -> Result<String, HelmError> {
    validate_repo_name(&spec.name)?;
    validate_repo_url(&spec.url)?;

    let username = spec.username.as_deref().filter(|s| !s.is_empty());
    let password = spec.password.as_deref().filter(|s| !s.is_empty());

    if let Some(u) = username {
        validate_username(u)?;
    }
    if let Some(pw) = password {
        validate_password(pw)?;
        if username.is_none() {
            return Err(HelmError::InvalidInput(
                "repository password requires a username".to_string(),
            ));
        }
    }

    let mut args = vec![
        "repo".to_string(),
        "add".to_string(),
        spec.name.clone(),
        spec.url.clone(),
    ];

    if spec.insecure_skip_tls_verify {
        args.push("--insecure-skip-tls-verify".to_string());
    }
    if spec.pass_credentials_all {
        args.push("--pass-credentials-all".to_string());
    }
    if spec.force_update {
        args.push("--force-update".to_string());
    }
    if let Some(u) = username {
        args.push("--username".to_string());
        args.push(u.to_string());
    }
    if password.is_some() {
        args.push("--password-stdin".to_string());
    }
    if let Some(ca) = &spec.ca_file {
        let ca_str = validate_path_arg(ca, "ca_file")?;
        args.push("--ca-file".to_string());
        args.push(ca_str);
    }
    if let Some(key) = &spec.key_file {
        let key_str = validate_path_arg(key, "key_file")?;
        args.push("--key-file".to_string());
        args.push(key_str);
    }
    if let Some(cert) = &spec.cert_file {
        let cert_str = validate_path_arg(cert, "cert_file")?;
        args.push("--cert-file".to_string());
        args.push(cert_str);
    }

    let mut owned_secrets = collect_config_url_secrets(config);
    owned_secrets.extend(extract_single_url_secrets(&spec.url));
    let mut extra_secrets: Vec<&str> = Vec::with_capacity(1 + owned_secrets.len());
    if let Some(pw) = password {
        extra_secrets.push(pw);
    }
    extra_secrets.extend(owned_secrets.iter().map(String::as_str));

    let stdout = exec_helm_with_stdin(
        config,
        &args,
        None,
        password.map(str::as_bytes),
        &extra_secrets,
    )
    .await?;
    Ok(redact_secrets(&stdout, &extra_secrets))
}

/// Executes `helm repo remove <name>` after validating the repository name.
pub(crate) async fn remove_repo_with_config(
    config: &HelmConfig,
    name: &str,
) -> Result<String, HelmError> {
    validate_repo_name(name)?;
    let args = vec!["repo".to_string(), "remove".to_string(), name.to_string()];
    let config_secrets = collect_config_url_secrets(config);
    let repo_secrets = best_effort_repo_secrets(config, Some(name)).await;
    let exec_extra: Vec<&str> = config_secrets
        .iter()
        .chain(repo_secrets.iter())
        .map(String::as_str)
        .collect();
    let stdout = exec_helm(config, &args, None, &exec_extra).await?;
    Ok(redact_secrets(&stdout, &exec_extra))
}

/// Executes `helm repo update`, handling EC#14 Bitnami auto-bootstrap when 0 repos exist.
pub(crate) async fn update_repos_with_config(config: &HelmConfig) -> Result<String, HelmError> {
    let args = vec!["repo".to_string(), "update".to_string()];
    let mut owned_secrets = collect_config_url_secrets(config);
    owned_secrets.extend(best_effort_repo_secrets(config, None).await);
    let extra_secrets: Vec<&str> = owned_secrets.iter().map(String::as_str).collect();
    match exec_helm(config, &args, None, &extra_secrets).await {
        Ok(stdout) => Ok(redact_secrets(&stdout, &extra_secrets)),
        Err(HelmError::CommandFailed { stderr, .. })
            if config.auto_bootstrap_bitnami && stderr.contains(NO_REPOSITORIES_FOUND_MARKER) =>
        {
            tracing::debug!(
                "helm repo update found 0 repositories; bootstrapping default `{DEFAULT_BOOTSTRAP_REPO_NAME}` repository"
            );
            let spec = HelmRepoSpec::new(DEFAULT_BOOTSTRAP_REPO_NAME, DEFAULT_BOOTSTRAP_REPO_URL);
            add_repo_with_config(config, &spec).await
        }
        Err(err) => Err(err),
    }
}

/// Fetches and parses the curated Artifact Hub public Helm repositories list.
pub(crate) async fn fetch_public_repos_with_config(
    config: &HelmConfig,
) -> Result<Vec<PublicHelmRepo>, HelmError> {
    validate_no_control_chars(&config.public_repos_url, "public_repos_url")?;
    let url = config.public_repos_url.trim();
    validate_public_repos_url(url)?;

    let mut owned_secrets = collect_config_url_secrets(config);
    owned_secrets.extend(extract_single_url_secrets(url));
    let extra_secrets: Vec<&str> = owned_secrets.iter().map(String::as_str).collect();

    let mut builder = reqwest::Client::builder().timeout(config.public_repos_timeout);

    let trimmed_proxy = match config.https_proxy.as_deref() {
        Some(raw_proxy) => {
            validate_no_control_chars(raw_proxy, "https_proxy")?;
            let trimmed = raw_proxy.trim();
            if trimmed.is_empty() {
                None
            } else {
                if trimmed.chars().any(char::is_whitespace) {
                    return Err(HelmError::InvalidInput(
                        "https_proxy must not contain whitespace".to_string(),
                    ));
                }
                if trimmed.contains('\\') {
                    return Err(HelmError::InvalidInput(
                        "https_proxy must not contain backslashes".to_string(),
                    ));
                }
                Some(trimmed)
            }
        }
        None => None,
    };

    if let Some(proxy_url) = trimmed_proxy {
        let normalized_proxy: Cow<'_, str> = if has_scheme_prefix(proxy_url) {
            Cow::Borrowed(proxy_url)
        } else {
            Cow::Owned(format!("http://{proxy_url}"))
        };
        let proxy = reqwest::Proxy::all(normalized_proxy.as_ref())
            .map_err(|err| HelmError::Http(redact_secrets(&err.to_string(), &extra_secrets)))?;
        builder = builder.proxy(proxy);
    } else if is_loopback_http_url(url) {
        // Prevent ambient host HTTP(S)_PROXY env vars from hijacking local mock/test endpoints.
        builder = builder.no_proxy();
    }

    if config.allow_untrusted_cas {
        builder = builder.danger_accept_invalid_certs(true);
    }

    let client = builder
        .build()
        .map_err(|err| HelmError::Http(redact_secrets(&err.to_string(), &extra_secrets)))?;

    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|err| HelmError::Http(redact_secrets(&err.to_string(), &extra_secrets)))?;

    if !resp.status().is_success() {
        let msg = format!(
            "HTTP {} fetching public Helm repositories from {}",
            resp.status(),
            redact_single_url(url)
        );
        return Err(HelmError::Http(redact_secrets(&msg, &extra_secrets)));
    }

    if let Some(declared_len) = resp.content_length()
        && declared_len > MAX_PUBLIC_REPOS_RESPONSE_BYTES as u64
    {
        return Err(HelmError::Http(format!(
            "public Helm repositories response length {declared_len} exceeds limit of {MAX_PUBLIC_REPOS_RESPONSE_BYTES} bytes"
        )));
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| HelmError::Http(redact_secrets(&err.to_string(), &extra_secrets)))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_PUBLIC_REPOS_RESPONSE_BYTES {
            return Err(HelmError::Http(format!(
                "public Helm repositories response exceeded limit of {MAX_PUBLIC_REPOS_RESPONSE_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    let mut repos: Vec<PublicHelmRepo> = serde_json::from_slice(&body)
        .map_err(|err| HelmError::JsonParse(format!("invalid public repositories JSON: {err}")))?;

    repos.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(repos)
}

fn is_loopback_http_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rfind('@')
        .map_or(authority, |at| &authority[at + 1..]);
    let host = if let Some(inner) = host_port.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_repositories_yaml_handles_mixed_casing_and_null_repositories() {
        let yaml = r#"
apiVersion: ""
generated: "0001-01-01T00:00:00Z"
repositories:
- caFile: /etc/ssl/ca.crt
  certFile: /etc/ssl/client.crt
  keyFile: /etc/ssl/client.key
  insecure_skip_tls_verify: true
  pass_credentials_all: true
  name: custom-auth
  url: https://charts.example.com/private
  username: alice
  password: secret-value
- caFile: ""
  certFile: ""
  keyFile: ""
  insecure_skip_tls_verify: false
  name: bitnami
  url: https://charts.bitnami.com/bitnami
  username: ""
  password: ""
"#;
        let repos = parse_repositories_yaml(yaml, Path::new("/tmp/helm-cache")).expect("parse");
        assert_eq!(repos.len(), 2);

        let first = &repos[0];
        assert_eq!(first.name, "custom-auth");
        assert_eq!(
            first.cache_file_path,
            PathBuf::from("/tmp/helm-cache/custom-auth-index.yaml")
        );
        assert_eq!(first.ca_file.as_deref(), Some(Path::new("/etc/ssl/ca.crt")));
        assert_eq!(
            first.cert_file.as_deref(),
            Some(Path::new("/etc/ssl/client.crt"))
        );
        assert_eq!(
            first.key_file.as_deref(),
            Some(Path::new("/etc/ssl/client.key"))
        );
        assert!(first.insecure_skip_tls_verify);
        assert!(first.pass_credentials_all);
        assert_eq!(first.username.as_deref(), Some("alice"));
        assert_eq!(first.password.as_deref(), Some("secret-value"));

        // Verify Debug never leaks password!
        let dbg = format!("{first:?}");
        assert!(!dbg.contains("secret-value"));
        assert!(dbg.contains("[REDACTED]"));

        let second = &repos[1];
        assert_eq!(second.name, "bitnami");
        assert!(second.username.is_none());
        assert!(second.password.is_none());
        assert!(second.ca_file.is_none());

        // Null repositories list deserializes cleanly as empty.
        let empty = parse_repositories_yaml("apiVersion: \"\"\nrepositories: null\n", Path::new("/c"))
            .expect("parse null repos");
        assert!(empty.is_empty());
    }

    #[test]
    fn parse_repositories_yaml_rejects_traversal_repo_name() {
        let yaml = "repositories:\n- name: ../evil\n  url: https://example.com\n";
        assert!(parse_repositories_yaml(yaml, Path::new("/cache")).is_err());
    }

    #[test]
    fn helm_repo_spec_debug_redacts_password_and_url_userinfo() {
        let mut spec = HelmRepoSpec::new(
            "corp",
            "https://bob:url;pw,comma'q)p]b@charts.corp.local",
        );
        spec.username = Some("bob".to_string());
        spec.password = Some("bodypw".to_string());
        let dbg = format!("{spec:?}");
        assert!(!dbg.contains("url;pw,comma'q)p]b"));
        assert!(!dbg.contains("bodypw"));
        assert!(dbg.contains("https://bob:[REDACTED]@charts.corp.local"));
        assert!(dbg.contains("[REDACTED]"));

        // Raw `<`, `>`, `"`, interior spaces, NBSP, backslashes, and `://` in URL userinfo must
        // all be redacted in HelmRepoSpec & HelmRepo Debug even on unvalidated structs.
        for pw in [
            "Pw<Secret99",
            "Pw>Secret99",
            "Pw\"Secret99",
            "Space Secret99",
            "Nbsp\u{00A0}Secret99",
            r"80\BsSecret99",
            "PwSepSecret99://foo",
        ] {
            let url = format!("http://alice:{pw}@127.0.0.1:1/repo");
            let spec_bad = HelmRepoSpec::new("bad", url.clone());
            let spec_dbg = format!("{spec_bad:?}");
            assert!(!spec_dbg.contains("Secret99"), "leaked in spec: {spec_dbg}");
            assert!(spec_dbg.contains("http://alice:[REDACTED]@127.0.0.1:1/repo"));

            let repo_bad = HelmRepo {
                name: "bad".to_string(),
                url,
                cache_file_path: PathBuf::from("/tmp/bad-index.yaml"),
                username: Some("alice".to_string()),
                password: Some(pw.to_string()),
                ca_file: None,
                cert_file: None,
                key_file: None,
                insecure_skip_tls_verify: false,
                pass_credentials_all: false,
            };
            let repo_dbg = format!("{repo_bad:?}");
            assert!(!repo_dbg.contains("Secret99"), "leaked in repo: {repo_dbg}");
            assert!(repo_dbg.contains("http://alice:[REDACTED]@127.0.0.1:1/repo"));
        }
    }

    #[test]
    fn parse_repositories_yaml_preserves_yaml11_literals_and_skips_null_items() {
        let yaml = r#"
repositories:
- null
- name: no
  url: https://charts.example.com/repo
  username: yes
  password: off
  insecure_skip_tls_verify: false
"#;
        let repos = parse_repositories_yaml(yaml, Path::new("/cache")).expect("parse");
        assert_eq!(repos.len(), 1);
        assert_eq!(repos[0].name, "no");
        assert_eq!(repos[0].username.as_deref(), Some("yes"));
        assert_eq!(repos[0].password.as_deref(), Some("off"));
    }

    #[cfg(unix)]
    #[test]
    fn read_repositories_file_sync_rejects_fifo_without_blocking() {
        let dir = std::env::temp_dir().join(format!(
            "kh-helm-fifo-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let fifo_path = dir.join("repositories.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed");

        let err = read_repositories_file_sync(&fifo_path, &dir)
            .expect_err("FIFO repositories.yaml must fail immediately");
        assert!(matches!(err, HelmError::InvalidInput(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_repositories_secrets_extracts_url_and_password_and_tolerates_quirks() {
        let yaml = r#"
apiVersion: ""
repositories:
- null
- name: corp
  url: "http://alice:8080)!Secret99@127.0.0.1:1/repo"
  password: "BasicAuthSecret99"
- name: dotted
  url: "http://john.doe:1234,SecretComma99@127.0.0.1"
  password: ""
- name: semi
  url: "http://tok.prod;SecretSemi99@127.0.0.1"
  password: "[REDACTED]"
- name: ../weird-name
  url: "http://u:QuirkySecret99@charts.example.com"
  insecure_skip_tls_verify: not-a-bool
"#;
        let all = extract_repositories_secrets_from_yaml(yaml, None);
        assert_eq!(
            all,
            vec![
                "1234,SecretComma99".to_string(),
                "8080)!Secret99".to_string(),
                "BasicAuthSecret99".to_string(),
                "QuirkySecret99".to_string(),
                "tok.prod;SecretSemi99".to_string(),
            ]
        );

        let corp_only = extract_repositories_secrets_from_yaml(yaml, Some("corp"));
        assert_eq!(
            corp_only,
            vec![
                "8080)!Secret99".to_string(),
                "BasicAuthSecret99".to_string(),
            ]
        );
        assert!(extract_repositories_secrets_from_yaml(yaml, Some("missing")).is_empty());
        assert!(extract_repositories_secrets_from_yaml("", None).is_empty());
        assert!(extract_repositories_secrets_from_yaml("   \n", None).is_empty());
        assert!(extract_repositories_secrets_from_yaml(":::\n  [unclosed", None).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn extract_repositories_secrets_sync_ignores_missing_fifo_dir_and_non_utf8() {
        let dir = std::env::temp_dir().join(format!(
            "kh-helm-repo-sec-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");

        // Missing file -> empty.
        assert!(extract_repositories_secrets_sync(&dir.join("missing.yaml"), None).is_empty());
        // Directory -> empty.
        assert!(extract_repositories_secrets_sync(&dir, None).is_empty());
        // Non-UTF-8 regular file -> empty.
        let bin_path = dir.join("invalid-utf8.yaml");
        std::fs::write(&bin_path, [0xFF, 0xFE, 0xFD]).expect("write invalid utf8");
        assert!(extract_repositories_secrets_sync(&bin_path, None).is_empty());
        // Unix FIFO -> empty immediately without blocking.
        let fifo_path = dir.join("repositories.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed");
        assert!(extract_repositories_secrets_sync(&fifo_path, None).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_best_effort_repo_config_path_matches_helm_precedence() {
        let mut cfg = HelmConfig {
            repository_config: Some(PathBuf::from("/explicit/repositories.yaml")),
            ..HelmConfig::default()
        };
        let env_all = |k: &str| match k {
            "HELM_REPOSITORY_CONFIG" => Some(std::ffi::OsString::from("/env-repo/r.yaml")),
            "HELM_CONFIG_HOME" => Some(std::ffi::OsString::from("/helm-home")),
            "XDG_CONFIG_HOME" => Some(std::ffi::OsString::from("/xdg-home")),
            "HOME" => Some(std::ffi::OsString::from("/user-home")),
            "APPDATA" => Some(std::ffi::OsString::from("/appdata")),
            _ => None,
        };
        // 1. Explicit config wins.
        assert_eq!(
            resolve_best_effort_repo_config_path_with_env(&cfg, env_all),
            Some(PathBuf::from("/explicit/repositories.yaml"))
        );

        // 2. Empty explicit path falls through to HELM_REPOSITORY_CONFIG.
        cfg.repository_config = Some(PathBuf::new());
        assert_eq!(
            resolve_best_effort_repo_config_path_with_env(&cfg, env_all),
            Some(PathBuf::from("/env-repo/r.yaml"))
        );

        // 3. Empty HELM_REPOSITORY_CONFIG falls through to HELM_CONFIG_HOME.
        cfg.repository_config = None;
        assert_eq!(
            resolve_best_effort_repo_config_path_with_env(&cfg, |k| match k {
                "HELM_REPOSITORY_CONFIG" => Some(std::ffi::OsString::new()),
                "HELM_CONFIG_HOME" => Some(std::ffi::OsString::from("/helm-home")),
                "XDG_CONFIG_HOME" => Some(std::ffi::OsString::from("/xdg-home")),
                "HOME" => Some(std::ffi::OsString::from("/user-home")),
                _ => None,
            }),
            Some(PathBuf::from("/helm-home/repositories.yaml"))
        );

        // 4. XDG_CONFIG_HOME fallback.
        assert_eq!(
            resolve_best_effort_repo_config_path_with_env(&cfg, |k| match k {
                "XDG_CONFIG_HOME" => Some(std::ffi::OsString::from("/xdg-home")),
                "HOME" => Some(std::ffi::OsString::from("/user-home")),
                _ => None,
            }),
            Some(PathBuf::from("/xdg-home/helm/repositories.yaml"))
        );

        // 5. OS default fallback.
        let os_default = resolve_best_effort_repo_config_path_with_env(&cfg, |k| match k {
            "HOME" => Some(std::ffi::OsString::from("/user-home")),
            "APPDATA" => Some(std::ffi::OsString::from("/appdata")),
            _ => None,
        });
        #[cfg(target_os = "macos")]
        assert_eq!(
            os_default,
            Some(PathBuf::from(
                "/user-home/Library/Preferences/helm/repositories.yaml"
            ))
        );
        #[cfg(windows)]
        assert_eq!(
            os_default,
            Some(PathBuf::from("/appdata/helm/repositories.yaml"))
        );
        #[cfg(all(unix, not(target_os = "macos")))]
        assert_eq!(
            os_default,
            Some(PathBuf::from("/user-home/.config/helm/repositories.yaml"))
        );

        // 6. All unset -> None.
        assert_eq!(resolve_best_effort_repo_config_path_with_env(&cfg, |_| None), None);
    }

    #[test]
    fn extract_repositories_secrets_isolates_malformed_entries_fields_and_rejects_alias_bombs() {
        let yaml = r#"
apiVersion: ""
extraTopLevel: .inf
repositories:
- null
- "garbage"
- 42
- [1, 2]
- name: bad-pw-seq
  url: "http://alice:GoodUrlSecret1@127.0.0.1:8080/repo"
  password: [a, b]
- name: bad-url-map
  url: { bad: 1 }
  password: GoodPwSecret2
- name: [bad]
  url: "http://bob:NamelessUrlSecret3@127.0.0.1:8080/repo"
  password: NamelessPwSecret4
- name: weird-keys-and-scalars
  123: foo
  [a, b]: bar
  null: baz
  extra: .inf
  url: "http://carol:SiblingUrlSecret5@charts.example.com"
  password: 001234
- name: int-pw
  url: "https://charts.example.com/int"
  password: 123456
- name: bool-pw
  url: "https://charts.example.com/bool"
  password: true
- name: healthy
  url: "http://dave:HealthyUrlSecret6@127.0.0.1:8080/charts"
  password: HealthyPwSecret7
"#;
        let all = extract_repositories_secrets_from_yaml(yaml, None);
        assert_eq!(
            all,
            vec![
                "001234".to_string(),
                "123456".to_string(),
                "GoodPwSecret2".to_string(),
                "GoodUrlSecret1".to_string(),
                "HealthyPwSecret7".to_string(),
                "HealthyUrlSecret6".to_string(),
                "NamelessPwSecret4".to_string(),
                "NamelessUrlSecret3".to_string(),
                "SiblingUrlSecret5".to_string(),
                "true".to_string(),
            ]
        );

        let healthy_only = extract_repositories_secrets_from_yaml(yaml, Some("healthy"));
        assert_eq!(
            healthy_only,
            vec![
                "HealthyPwSecret7".to_string(),
                "HealthyUrlSecret6".to_string(),
            ]
        );

        let leading_zero =
            extract_repositories_secrets_from_yaml(yaml, Some("weird-keys-and-scalars"));
        assert_eq!(
            leading_zero,
            vec!["001234".to_string(), "SiblingUrlSecret5".to_string()]
        );

        // Non-mapping root and non-sequence `repositories:` return empty cleanly.
        assert!(extract_repositories_secrets_from_yaml("- just\n- a\n- list\n", None).is_empty());
        assert!(
            extract_repositories_secrets_from_yaml("repositories:\n  bad: 1\n", None).is_empty()
        );

        // Billion-laughs YAML alias bomb must still be rejected by `repositories_yaml_options()`.
        let alias_bomb = r#"
a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e]
g: &g [*f, *f, *f, *f, *f, *f, *f, *f, *f]
repositories:
- name: boom
  url: https://alice:BombSecret99@127.0.0.1
  extra: *g
"#;
        assert!(extract_repositories_secrets_from_yaml(alias_bomb, None).is_empty());
    }
}
