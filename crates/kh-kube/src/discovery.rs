//! Cluster health checks (`/version`), metadata & 19-distro detectors (including OpenShift probe),
//! RBAC `SelfSubjectAccessReview` / concurrency-5 `SelfSubjectRulesReview`, namespace discovery
//! with HTTP 403 fallback, `/api` & `/apis` multi-version discovery, and [`ApiResourceResolver`]
//! with `fallbackApiBases` (Features F10 & F11).

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
    SelfSubjectRulesReview, SelfSubjectRulesReviewSpec, SubjectRulesReviewStatus,
};
use k8s_openapi::api::core::v1::{Namespace, Node};
use kh_core::{ClusterDistribution, ClusterMetadata, ResourceKind};
use kube::api::{Api, ListParams, PostParams};
use kube::core::{GroupVersionKind, Version as KubeVersion};
use kube::discovery::{ApiCapabilities, ApiResource, Scope};
use serde::Deserialize;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::error::{KubeError, KubeResult};

/// Maximum concurrent per-group discovery requests.
pub const DISCOVERY_CONCURRENCY_LIMIT: usize = 5;

/// Maximum concurrent per-namespace `SelfSubjectRulesReview` requests (upstream OpenLens parity).
pub const SSRR_CONCURRENCY_LIMIT: usize = 5;

/// Cluster connectivity health status returned by `GET /version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ClusterHealthStatus {
    /// API server unreachable, timed out, TLS error, or HTTP 5xx.
    Offline = 0,
    /// API server reachable (or auth plugin failed) but credentials rejected (HTTP 4xx / `KubeError::Auth`).
    AccessDenied = 1,
    /// `GET /version` succeeded.
    AccessGranted = 2,
}

/// Outcome of a `/version` cluster health probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheckResult {
    /// Classified connectivity status.
    pub status: ClusterHealthStatus,
    /// `true` for `AccessGranted` and `AccessDenied`; `false` for `Offline`.
    pub online: bool,
    /// `true` iff `AccessGranted`.
    pub accessible: bool,
    /// Kubernetes `gitVersion` string when `AccessGranted`.
    pub git_version: Option<String>,
    /// ISO-8601 UTC timestamp (`Z`) when `AccessGranted`.
    pub last_seen: Option<String>,
    /// Diagnostic message for `ConnectionUpdate::Log(Error, ...)` when not `AccessGranted`.
    pub error_message: Option<String>,
}

/// Result of `SelfSubjectAccessReview` probes (`is_admin` and `is_global_watch_enabled`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SsarPermissions {
    /// `create *` in `kube-system` allowed.
    pub is_admin: bool,
    /// Cluster-wide `watch *` allowed.
    pub is_global_watch_enabled: bool,
}

/// Result of cluster namespace discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceDiscoveryResult {
    /// Allowed namespace names for listing/watching and SSRR.
    pub namespaces: Vec<String>,
    /// `true` iff `GET /api/v1/namespaces` returned HTTP 403 Forbidden and fell back to context namespace.
    pub list_forbidden: bool,
}

/// A subresource discovered under a primary Kubernetes API resource (e.g. `pods/log`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSubresource {
    /// Subresource suffix (e.g., `"log"`, `"scale"`, `"status"`).
    pub subresource: String,
    /// Kind returned by this subresource.
    pub kind: String,
    /// Supported verbs.
    pub verbs: Vec<String>,
}

/// A primary (non-subresource) Kubernetes API resource discovered from `/api/{v}` or `/apis/{g}/{v}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredApiResource {
    /// API group (`""` for core `v1`).
    pub group: String,
    /// API version (e.g., `"v1"`, `"v1beta1"`).
    pub version: String,
    /// Combined `apiVersion` (`"v1"` for core, `"{group}/{version}"` otherwise).
    pub api_version: String,
    /// Plural resource name (e.g., `"pods"`, `"deployments"`, `"ingresses"`).
    pub api_name: String,
    /// Resource kind (e.g., `"Pod"`, `"Ingress"`).
    pub kind: String,
    /// Whether the resource is namespaced.
    pub namespaced: bool,
    /// Supported verbs reported by discovery.
    pub verbs: Vec<String>,
    /// Attached subresources (e.g., `status`, `scale`, `log`).
    pub subresources: Vec<DiscoveredSubresource>,
    /// `true` iff this version is the API server's preferred version for `group`.
    pub is_preferred: bool,
}

/// Resolved Kubernetes API resource target ready for `kube::Api<DynamicObject>` or raw REST requests.
#[derive(Debug, Clone)]
pub struct ResolvedApiResource {
    /// `kube` dynamic discovery resource descriptor.
    pub api_resource: ApiResource,
    /// `kube` capabilities (scope, supported verbs, subresources).
    pub capabilities: ApiCapabilities,
    /// Base REST path for this resource (e.g., `"/api/v1/pods"`, `"/apis/extensions/v1beta1/ingresses"`).
    pub api_base_path: String,
}

impl ResolvedApiResource {
    /// Compute the exact Kubernetes REST collection URL path for listing/watching/creating.
    pub fn collection_url(&self, namespace: Option<&str>) -> String {
        let prefix = if self.api_resource.group.is_empty() {
            format!("/api/{}", self.api_resource.version)
        } else {
            format!(
                "/apis/{}/{}",
                self.api_resource.group, self.api_resource.version
            )
        };

        if self.capabilities.scope == Scope::Namespaced
            && let Some(ns) = namespace.map(str::trim).filter(|s| !s.is_empty())
        {
            return format!("{prefix}/namespaces/{ns}/{}", self.api_resource.plural);
        }

        format!("{prefix}/{}", self.api_resource.plural)
    }

    /// Compute the exact Kubernetes REST object URL path for get/update/patch/delete.
    pub fn object_url(&self, namespace: Option<&str>, name: &str) -> String {
        format!("{}/{name}", self.collection_url(namespace))
    }
}

/// Multi-version API resource resolver populated from `/api` and `/apis` discovery,
/// implementing preferred-version negotiation, allowed-version policies, and `fallbackApiBases`.
#[derive(Debug, Clone, Default)]
pub struct ApiResourceResolver {
    populated: bool,
    known_resources: Vec<DiscoveredApiResource>,
    api_groups: HashSet<String>,
    /// Indexed by `(group, plural)` -> all discovered versions of that resource.
    by_group_plural: HashMap<(String, String), Vec<usize>>,
}

impl ApiResourceResolver {
    /// Construct a resolver from discovered primary API resources and API group names.
    pub fn from_discovered(
        resources: Vec<DiscoveredApiResource>,
        api_groups: HashSet<String>,
    ) -> Self {
        let mut by_group_plural: HashMap<(String, String), Vec<usize>> = HashMap::new();
        for (idx, res) in resources.iter().enumerate() {
            by_group_plural
                .entry((res.group.clone(), res.api_name.clone()))
                .or_default()
                .push(idx);
        }

        Self {
            populated: true,
            known_resources: resources,
            api_groups,
            by_group_plural,
        }
    }

    /// Returns `true` if API discovery has populated this resolver.
    pub fn is_populated(&self) -> bool {
        self.populated
    }

    /// All discovered primary (non-subresource) API resources.
    pub fn known_resources(&self) -> &[DiscoveredApiResource] {
        &self.known_resources
    }

    /// All discovered API group names from `/apis` (e.g., `"apps"`, `"project.openshift.io"`).
    pub fn api_groups(&self) -> &HashSet<String> {
        &self.api_groups
    }

    /// Resolve an arbitrary `(group, plural)` pair using server-preferred / highest-priority version.
    pub fn resolve_by_group_plural(&self, group: &str, plural: &str) -> Option<ResolvedApiResource> {
        let candidates = self.candidates(group, plural)?;
        let chosen = select_best_version(&candidates, None)?;
        Some(discovered_to_resolved(chosen))
    }

    /// Resolve any [`kh_core::ResourceKind`] into a [`ResolvedApiResource`], honoring
    /// preferred versions, `allowedUsableVersions` (HPA, PDB), and `fallbackApiBases`
    /// (Ingress & IngressClass -> `extensions/v1beta1`).
    pub fn resolve(&self, kind: &ResourceKind) -> KubeResult<ResolvedApiResource> {
        if let ResourceKind::Custom {
            group,
            version,
            plural,
            kind: custom_kind,
            namespaced,
        } = kind
        {
            let clean_plural = plural.trim();
            let raw_group = group.trim();
            let raw_ver = version.trim();
            let (clean_group, clean_version) = if !raw_group.is_empty() {
                let ver = raw_ver
                    .strip_prefix(&format!("{raw_group}/"))
                    .or_else(|| raw_ver.split_once('/').map(|(_, v)| v))
                    .unwrap_or(raw_ver)
                    .trim();
                (raw_group, ver)
            } else if let Some((g, v)) = raw_ver.split_once('/') {
                (g.trim(), v.trim())
            } else {
                ("", raw_ver)
            };

            if let Some(candidates) = self.candidates(clean_group, clean_plural) {
                if !clean_version.is_empty()
                    && let Some(exact) = candidates.iter().find(|r| r.version == clean_version)
                {
                    return Ok(discovered_to_resolved(exact));
                }
                if let Some(best) = select_best_version(&candidates, None) {
                    return Ok(discovered_to_resolved(best));
                }
            }

            let ver = if clean_version.is_empty() {
                "v1"
            } else {
                clean_version
            };
            return Ok(build_static_resolved(
                clean_group,
                ver,
                clean_plural,
                custom_kind.trim(),
                *namespaced,
            ));
        }

        let (Some(primary_group), Some(plural)) = (kind.api_group(), kind.plural()) else {
            return Err(KubeError::Discovery(format!(
                "resource kind {:?} does not map to a Kubernetes REST API resource",
                kind
            )));
        };

        let allowed_versions = allowed_usable_versions_for(kind);
        let fallback_base = fallback_api_base_for(kind);

        if self.populated {
            if let Some(candidates) = self.candidates(primary_group, plural)
                && let Some(chosen) = select_best_version(&candidates, allowed_versions)
            {
                return Ok(discovered_to_resolved(chosen));
            }

            if let Some((fb_group, fb_version, fb_plural)) = fallback_base
                && let Some(candidates) = self.candidates(fb_group, fb_plural)
            {
                if let Some(exact) = candidates.iter().find(|r| r.version == fb_version) {
                    return Ok(discovered_to_resolved(exact));
                }
                if let Some(best) = select_best_version(&candidates, None) {
                    return Ok(discovered_to_resolved(best));
                }
            }

            return Err(KubeError::Discovery(format!(
                "resource {:?} ({}/{}) is not served by cluster",
                kind, primary_group, plural
            )));
        }

        // Pre-discovery static fallback based on kh_core defaults.
        let default_gv = kind
            .default_api_version()
            .unwrap_or(std::borrow::Cow::Borrowed("v1"));
        let version = default_gv
            .split_once('/')
            .map(|(_, v)| v)
            .unwrap_or(default_gv.as_ref());
        Ok(build_static_resolved(
            primary_group,
            version,
            plural,
            builtin_k8s_kind_name(kind),
            kind.is_namespaced(),
        ))
    }

    fn candidates(&self, group: &str, plural: &str) -> Option<Vec<&DiscoveredApiResource>> {
        let indices = self
            .by_group_plural
            .get(&(group.to_owned(), plural.to_owned()))?;
        let mut out = Vec::with_capacity(indices.len());
        for &idx in indices {
            if let Some(res) = self.known_resources.get(idx) {
                out.push(res);
            }
        }
        (!out.is_empty()).then_some(out)
    }
}

/// Result of running `/api` and `/apis` discovery.
#[derive(Debug, Clone)]
pub struct ApiDiscoveryOutcome {
    /// Populated resolver for all discovered API resources.
    pub resolver: ApiResourceResolver,
    /// Non-fatal warnings for individual unavailable aggregated APIService groups.
    pub warnings: Vec<String>,
}

/// Pure-Rust FIPS 180-4 SHA-256 digest (zero extra crate dependencies).
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len: u64 = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((input.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Compute lowercase 64-char hex FIPS 180-4 SHA-256 digest.
///
/// # Example
/// ```
/// assert_eq!(
///     kh_kube::sha256_hex(b"abc"),
///     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
/// );
/// ```
pub fn sha256_hex(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(input);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Perform a `GET /version` health check bounded by `timeout` and classify the result into
/// `AccessGranted`, `AccessDenied`, or `Offline`.
pub async fn check_cluster_health_with_timeout(
    kube_client: &kube::Client,
    timeout: Duration,
) -> HealthCheckResult {
    match tokio::time::timeout(timeout, kube_client.apiserver_version()).await {
        Ok(Ok(info)) => HealthCheckResult {
            status: ClusterHealthStatus::AccessGranted,
            online: true,
            accessible: true,
            git_version: (!info.git_version.trim().is_empty()).then_some(info.git_version),
            last_seen: Some(jiff::Timestamp::now().to_string()),
            error_message: None,
        },
        Ok(Err(raw_err)) => {
            let err = KubeError::from(raw_err);
            classify_health_error(&err)
        }
        Err(_) => classify_health_error(&KubeError::Timeout(format!(
            "GET /version timed out after {}ms",
            timeout.as_millis()
        ))),
    }
}

/// Perform a `GET /version` health check using [`crate::DEFAULT_REQUEST_TIMEOUT`] (30s) and
/// classify the result into `AccessGranted`, `AccessDenied`, or `Offline`.
pub async fn check_cluster_health(kube_client: &kube::Client) -> HealthCheckResult {
    check_cluster_health_with_timeout(kube_client, crate::client_builder::DEFAULT_REQUEST_TIMEOUT)
        .await
}

/// Classify a client-build or `/version` [`KubeError`] into [`HealthCheckResult`].
pub fn classify_health_error(err: &KubeError) -> HealthCheckResult {
    if err.is_4xx() {
        HealthCheckResult {
            status: ClusterHealthStatus::AccessDenied,
            online: true,
            accessible: false,
            git_version: None,
            last_seen: None,
            error_message: Some("Invalid credentials".to_owned()),
        }
    } else if err.is_auth_failure() {
        HealthCheckResult {
            status: ClusterHealthStatus::AccessDenied,
            online: true,
            accessible: false,
            git_version: None,
            last_seen: None,
            error_message: Some("Failed to fetch credentials".to_owned()),
        }
    } else if err.is_timeout() {
        HealthCheckResult {
            status: ClusterHealthStatus::Offline,
            online: false,
            accessible: false,
            git_version: None,
            last_seen: None,
            error_message: Some("Connection timed out".to_owned()),
        }
    } else {
        HealthCheckResult {
            status: ClusterHealthStatus::Offline,
            online: false,
            accessible: false,
            git_version: None,
            last_seen: None,
            error_message: Some(err.to_string()),
        }
    }
}

/// Collect cluster metadata (`version`, SHA-256 `cluster_id`, `nodes_count`, `last_seen`,
/// and all 19 `ClusterDistribution` variants including OpenShift API probing).
pub async fn detect_cluster_metadata(
    kube_client: &kube::Client,
    _http_client: &reqwest::Client,
    api_base_url: &str,
    context_name: &str,
    known_git_version: Option<&str>,
    discovered_api_groups: Option<&HashSet<String>>,
) -> ClusterMetadata {
    let version = match known_git_version.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => Some(v.to_owned()),
        None => kube_client
            .apiserver_version()
            .await
            .ok()
            .map(|i| i.git_version)
            .filter(|v| !v.trim().is_empty()),
    };

    let default_ns_fut = async {
        let api: Api<Namespace> = Api::all(kube_client.clone());
        match api.get("default").await {
            Ok(ns) => ns
                .metadata
                .uid
                .filter(|uid| !uid.trim().is_empty())
                .map(|uid| sha256_hex(uid.as_bytes())),
            Err(err) => {
                tracing::debug!(error = %err, "failed to fetch default namespace for cluster ID");
                None
            }
        }
    };

    let nodes_count_fut = async {
        let api: Api<Node> = Api::all(kube_client.clone());
        match api.list(&ListParams::default()).await {
            Ok(list) => u32::try_from(list.items.len()).ok(),
            Err(err) => {
                tracing::debug!(error = %err, "failed to list nodes for metadata count");
                None
            }
        }
    };

    let (uid_hash, nodes_count) = tokio::join!(default_ns_fut, nodes_count_fut);
    let cluster_id = Some(uid_hash.unwrap_or_else(|| sha256_hex(api_base_url.as_bytes())));

    let api_hostname = reqwest::Url::parse(api_base_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();

    let version_str = version.as_deref().unwrap_or("");
    let (mut distribution, _accuracy) =
        ClusterDistribution::detect(version_str, context_name, &api_hostname, false);

    // Only probe for OpenShift when `version` contains '+' and none of the first 18 known
    // distribution rules matched (avoids unnecessary HTTP probes on +k3s, +k0s, +vmware, +IKS).
    if matches!(distribution, ClusterDistribution::Custom(_)) {
        let has_openshift_api = if discovered_api_groups
            .is_some_and(|g| g.contains("project.openshift.io"))
        {
            true
        } else {
            probe_openshift_api(kube_client).await
        };
        if has_openshift_api {
            distribution = ClusterDistribution::Openshift;
        }
    }

    ClusterMetadata {
        version,
        cluster_id,
        distribution,
        nodes_count,
        last_seen: Some(jiff::Timestamp::now().to_string()),
        ..ClusterMetadata::default()
    }
}

#[derive(Debug, Deserialize)]
struct RootPathsResponse {
    #[serde(default)]
    paths: Vec<String>,
}

async fn probe_openshift_api(kube_client: &kube::Client) -> bool {
    // 1. Upstream OpenLens probe: `GET /` JSON `paths` containing `/apis/project.openshift.io`.
    //    Sent through `kube_client` so all auth, TLS, proxy, and multi-value impersonation
    //    headers (`impersonate-group`, `impersonate-extra-*`) match cluster API requests.
    if let Ok(mut root_req) = kube::core::Request::new("/").list(&ListParams::default())
        && let Ok(root_uri) = "/".parse()
    {
        *root_req.uri_mut() = root_uri;
        root_req.headers_mut().insert(
            reqwest::header::ACCEPT,
            reqwest::header::HeaderValue::from_static("application/json"),
        );
        if let Ok(parsed) = kube_client.request::<RootPathsResponse>(root_req).await
            && parsed.paths.iter().any(|p| {
                p == "/apis/project.openshift.io" || p.starts_with("/apis/project.openshift.io/")
            })
        {
            return true;
        }
    }

    // 2. Fallback direct probe: `GET /apis/project.openshift.io` returning 2xx.
    if let Ok(mut group_req) = kube::core::Request::new("/apis")
        .get("project.openshift.io", &kube::api::GetParams::default())
    {
        group_req.headers_mut().insert(
            reqwest::header::ACCEPT,
            reqwest::header::HeaderValue::from_static("application/json"),
        );
        return matches!(
            kube_client
                .send(group_req.map(kube::client::Body::from))
                .await,
            Ok(resp) if resp.status().is_success()
        );
    }

    false
}

/// Internal SSAR result distinguishing definitive `Some(bool)` responses from transient errors (`None`).
#[derive(Debug, Clone, Default)]
pub(crate) struct DetailedSsarPermissions {
    pub(crate) is_admin: Option<bool>,
    pub(crate) is_global_watch_enabled: Option<bool>,
    pub(crate) warning: Option<String>,
}

/// Evaluate `is_admin` (`create *` in `kube-system`) and `is_global_watch_enabled` (`watch *`)
/// via Kubernetes `SelfSubjectAccessReview`.
pub async fn check_ssar_permissions(kube_client: &kube::Client) -> SsarPermissions {
    let detailed = check_ssar_permissions_detailed(kube_client).await;
    SsarPermissions {
        is_admin: detailed.is_admin.unwrap_or(false),
        is_global_watch_enabled: detailed.is_global_watch_enabled.unwrap_or(false),
    }
}

pub(crate) async fn check_ssar_permissions_detailed(
    kube_client: &kube::Client,
) -> DetailedSsarPermissions {
    let admin_fut = run_ssar_detailed(
        kube_client,
        ResourceAttributes {
            namespace: Some("kube-system".to_owned()),
            resource: Some("*".to_owned()),
            verb: Some("create".to_owned()),
            ..Default::default()
        },
    );

    let global_watch_fut = run_ssar_detailed(
        kube_client,
        ResourceAttributes {
            resource: Some("*".to_owned()),
            verb: Some("watch".to_owned()),
            ..Default::default()
        },
    );

    let (admin_res, global_watch_res) = tokio::join!(admin_fut, global_watch_fut);
    let (is_admin, admin_warn) = classify_ssar_outcome(admin_res, "is_admin");
    let (is_global_watch_enabled, watch_warn) =
        classify_ssar_outcome(global_watch_res, "is_global_watch_enabled");

    let warning = match (admin_warn, watch_warn) {
        (Some(a), Some(b)) => Some(format!("{a}; {b}")),
        (Some(w), None) | (None, Some(w)) => Some(w),
        (None, None) => None,
    };

    DetailedSsarPermissions {
        is_admin,
        is_global_watch_enabled,
        warning,
    }
}

fn classify_ssar_outcome(
    res: KubeResult<bool>,
    probe_name: &str,
) -> (Option<bool>, Option<String>) {
    match res {
        Ok(allowed) => (Some(allowed), None),
        Err(err) => {
            // Non-429 4xx responses (e.g., 403 Forbidden / 404 NotFound) are definitive denials;
            // 5xx, 429, network, and timeout errors are transient and should not clobber prior state.
            let is_transient = !err.is_4xx() || err.status_code() == Some(429);
            tracing::warn!(
                probe = probe_name,
                error = %err,
                is_transient,
                "SelfSubjectAccessReview failed"
            );
            if is_transient {
                (
                    None,
                    Some(format!("SelfSubjectAccessReview ({probe_name}) failed: {err}")),
                )
            } else {
                (Some(false), None)
            }
        }
    }
}

async fn run_ssar_detailed(
    kube_client: &kube::Client,
    attrs: ResourceAttributes,
) -> KubeResult<bool> {
    let api: Api<SelfSubjectAccessReview> = Api::all(kube_client.clone());
    let req = SelfSubjectAccessReview {
        spec: SelfSubjectAccessReviewSpec {
            resource_attributes: Some(attrs),
            non_resource_attributes: None,
        },
        ..Default::default()
    };

    let resp = api
        .create(&PostParams::default(), &req)
        .await
        .map_err(KubeError::from)?;
    Ok(resp.status.is_some_and(|s| s.allowed))
}

/// Internal namespace discovery result distinguishing genuine HTTP 403 from transient errors.
#[derive(Debug, Clone)]
pub(crate) struct DetailedNamespaceDiscovery {
    pub(crate) result: NamespaceDiscoveryResult,
    /// Non-403 failure message when listing namespaces failed transiently (e.g., HTTP 5xx/network).
    pub(crate) transient_error: Option<String>,
}

/// Discover accessible namespaces:
/// 1. If `accessible_namespaces` contains any trimmed non-empty names, returns those directly.
/// 2. Otherwise queries `GET /api/v1/namespaces`.
/// 3. On error, falls back to `context_namespace` (setting `list_forbidden = true` on HTTP 403).
pub async fn discover_namespaces(
    kube_client: &kube::Client,
    accessible_namespaces: &[String],
    context_namespace: Option<&str>,
) -> NamespaceDiscoveryResult {
    discover_namespaces_detailed(kube_client, accessible_namespaces, context_namespace)
        .await
        .result
}

pub(crate) async fn discover_namespaces_detailed(
    kube_client: &kube::Client,
    accessible_namespaces: &[String],
    context_namespace: Option<&str>,
) -> DetailedNamespaceDiscovery {
    let mut configured = Vec::new();
    let mut seen = HashSet::new();
    for ns in accessible_namespaces {
        let trimmed = ns.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            configured.push(trimmed.to_owned());
        }
    }
    if !configured.is_empty() {
        return DetailedNamespaceDiscovery {
            result: NamespaceDiscoveryResult {
                namespaces: configured,
                list_forbidden: false,
            },
            transient_error: None,
        };
    }

    let api: Api<Namespace> = Api::all(kube_client.clone());
    match api.list(&ListParams::default()).await {
        Ok(list) => {
            let mut namespaces = Vec::with_capacity(list.items.len());
            for ns in list.items {
                if let Some(name) = ns.metadata.name
                    && !name.trim().is_empty()
                {
                    namespaces.push(name);
                }
            }
            DetailedNamespaceDiscovery {
                result: NamespaceDiscoveryResult {
                    namespaces,
                    list_forbidden: false,
                },
                transient_error: None,
            }
        }
        Err(raw_err) => {
            let err = KubeError::from(raw_err);
            let list_forbidden = err.is_forbidden_403();
            let transient_error = if list_forbidden {
                None
            } else {
                Some(err.to_string())
            };
            let fallback: Vec<String> = context_namespace
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .into_iter()
                .collect();
            tracing::debug!(
                error = %err,
                list_forbidden,
                ?fallback,
                "namespace listing failed; using fallback namespace"
            );
            DetailedNamespaceDiscovery {
                result: NamespaceDiscoveryResult {
                    namespaces: fallback,
                    list_forbidden,
                },
                transient_error,
            }
        }
    }
}

/// Discover all core (`/api`) and named (`/apis`) Kubernetes API resources across served versions
/// with concurrency capped at [`DISCOVERY_CONCURRENCY_LIMIT`] (5).
///
/// Individual unavailable group-versions (e.g., broken aggregated APIService returning 503)
/// emit non-fatal warnings without failing overall discovery.
pub async fn discover_api_resources(kube_client: &kube::Client) -> KubeResult<ApiDiscoveryOutcome> {
    let (core_res, groups_res) = tokio::join!(
        kube_client.list_core_api_versions(),
        kube_client.list_api_groups()
    );

    let core_versions = core_res.map_err(KubeError::from)?;
    let api_group_list = groups_res.map_err(KubeError::from)?;

    struct GroupVersionTarget {
        group: String,
        version: String,
        group_version: String,
        is_preferred: bool,
    }

    let mut targets = Vec::new();
    let mut api_groups = HashSet::new();

    for ver in &core_versions.versions {
        let is_preferred = ver == "v1" || core_versions.versions.len() == 1;
        targets.push(GroupVersionTarget {
            group: String::new(),
            version: ver.clone(),
            group_version: ver.clone(),
            is_preferred,
        });
    }

    for group in &api_group_list.groups {
        api_groups.insert(group.name.clone());
        let preferred_ver = group
            .preferred_version
            .as_ref()
            .map(|pv| pv.version.as_str());
        for ver in &group.versions {
            targets.push(GroupVersionTarget {
                group: group.name.clone(),
                version: ver.version.clone(),
                group_version: ver.group_version.clone(),
                is_preferred: preferred_ver == Some(ver.version.as_str()),
            });
        }
    }

    let sem = Arc::new(Semaphore::new(DISCOVERY_CONCURRENCY_LIMIT));
    let mut join_set = JoinSet::new();

    for target in targets {
        let client = kube_client.clone();
        let sem = Arc::clone(&sem);
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let api_path = if target.group.is_empty() {
                format!("/api/{}", target.version)
            } else {
                format!("/apis/{}", target.group_version)
            };

            let res = if target.group.is_empty() {
                client.list_core_api_resources(&target.version).await
            } else {
                client.list_api_group_resources(&target.group_version).await
            };

            Some((target, api_path, res))
        });
    }

    let mut discovered = Vec::new();
    let mut warnings = Vec::new();

    while let Some(joined) = join_set.join_next().await {
        let Ok(Some((target, api_path, res))) = joined else {
            continue;
        };

        match res {
            Ok(list) => {
                let mut primary_by_name: HashMap<String, DiscoveredApiResource> = HashMap::new();
                let mut subresources: Vec<(String, DiscoveredSubresource)> = Vec::new();

                for item in list.resources {
                    if let Some((parent_name, sub_name)) = item.name.split_once('/') {
                        subresources.push((
                            parent_name.to_owned(),
                            DiscoveredSubresource {
                                subresource: sub_name.to_owned(),
                                kind: item.kind,
                                verbs: item.verbs,
                            },
                        ));
                    } else {
                        let group = item
                            .group
                            .filter(|g| !g.is_empty())
                            .unwrap_or_else(|| target.group.clone());
                        let version = item
                            .version
                            .filter(|v| !v.is_empty())
                            .unwrap_or_else(|| target.version.clone());
                        let api_version = if group.is_empty() {
                            version.clone()
                        } else {
                            format!("{group}/{version}")
                        };
                        primary_by_name.insert(
                            item.name.clone(),
                            DiscoveredApiResource {
                                group,
                                version,
                                api_version,
                                api_name: item.name,
                                kind: item.kind,
                                namespaced: item.namespaced,
                                verbs: item.verbs,
                                subresources: Vec::new(),
                                is_preferred: target.is_preferred,
                            },
                        );
                    }
                }

                for (parent_name, sub) in subresources {
                    if let Some(parent) = primary_by_name.get_mut(&parent_name) {
                        parent.subresources.push(sub);
                    }
                }

                discovered.extend(primary_by_name.into_values());
            }
            Err(err) => {
                tracing::warn!(path = %api_path, error = %err, "API group discovery failed");
                warnings.push(format!("Kube APIs under \"{api_path}\" may not be displayed"));
            }
        }
    }

    discovered.sort_by(|a, b| {
        (&a.group, &a.api_name, &a.version).cmp(&(&b.group, &b.api_name, &b.version))
    });

    Ok(ApiDiscoveryOutcome {
        resolver: ApiResourceResolver::from_discovered(discovered, api_groups),
        warnings,
    })
}

/// Compute `ClusterState.resources_to_show` via concurrency-5 `SelfSubjectRulesReview`
/// across `allowed_namespaces`, formatted strictly to match [`kh_core::build_sidebar_tree`]:
///
/// - Core `v1` resources (`group == ""`): bare plural (e.g., `"nodes"`, `"pods"`, `"configmaps"`).
/// - Named API groups: `"{group}/{plural}"` with a forward slash `/` (e.g., `"apps/deployments"`,
///   `"networking.k8s.io/ingresses"`, `"extensions/ingresses"`).
/// - Subresources containing `'/'` are excluded.
pub async fn compute_resources_to_show(
    kube_client: &kube::Client,
    allowed_namespaces: &[String],
    known_resources: &[DiscoveredApiResource],
) -> Vec<String> {
    if allowed_namespaces.is_empty() || known_resources.is_empty() {
        return Vec::new();
    }

    let primary_resources: Vec<(String, String)> = known_resources
        .iter()
        .filter(|r| !r.api_name.contains('/'))
        .map(|r| (r.group.clone(), r.api_name.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    if primary_resources.is_empty() {
        return Vec::new();
    }

    let sem = Arc::new(Semaphore::new(SSRR_CONCURRENCY_LIMIT));
    let mut join_set = JoinSet::new();

    for ns in allowed_namespaces {
        let ns_name = ns.clone();
        let client = kube_client.clone();
        let sem = Arc::clone(&sem);
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let api: Api<SelfSubjectRulesReview> = Api::all(client);
            let req = SelfSubjectRulesReview {
                spec: SelfSubjectRulesReviewSpec {
                    namespace: Some(ns_name.clone()),
                },
                ..Default::default()
            };
            let outcome = api.create(&PostParams::default(), &req).await;
            Some((ns_name, outcome))
        });
    }

    let mut allowed_keys: BTreeSet<String> = BTreeSet::new();

    while let Some(joined) = join_set.join_next().await {
        let Ok(Some((ns_name, res))) = joined else {
            continue;
        };

        let status: Option<SubjectRulesReviewStatus> = match res {
            Ok(review) => review.status,
            Err(err) => {
                tracing::warn!(
                    namespace = %ns_name,
                    error = %err,
                    "SelfSubjectRulesReview failed; falling back to allowing discovered resources"
                );
                None
            }
        };

        match status {
            None => {
                for (group, plural) in &primary_resources {
                    allowed_keys.insert(format_sidebar_resource_key(group, plural));
                }
            }
            Some(st) if st.incomplete => {
                for (group, plural) in &primary_resources {
                    allowed_keys.insert(format_sidebar_resource_key(group, plural));
                }
            }
            Some(st) => {
                for (group, plural) in &primary_resources {
                    if resource_rules_allow_list(&st, group, plural) {
                        allowed_keys.insert(format_sidebar_resource_key(group, plural));
                    }
                }
            }
        }
    }

    allowed_keys.into_iter().collect()
}

/// Format a discovered `(group, plural)` pair into the exact key format expected by
/// [`kh_core::is_resource_allowed`] and [`kh_core::build_sidebar_tree`].
pub fn format_sidebar_resource_key(group: &str, plural: &str) -> String {
    if group.is_empty() {
        plural.to_owned()
    } else {
        format!("{group}/{plural}")
    }
}

fn resource_rules_allow_list(status: &SubjectRulesReviewStatus, group: &str, plural: &str) -> bool {
    status.resource_rules.iter().any(|rule| {
        // Kubernetes RBAC rules scoped to specific `resourceNames` do not authorize collection-level LIST.
        if rule
            .resource_names
            .as_deref()
            .is_some_and(|names| !names.is_empty())
        {
            return false;
        }

        let group_matches = match &rule.api_groups {
            None => false,
            Some(groups) => groups.iter().any(|g| g == "*" || g == group),
        };
        if !group_matches {
            return false;
        }

        let resource_matches = match &rule.resources {
            None => false,
            Some(resources) => resources.iter().any(|r| r == "*" || r == plural),
        };
        if !resource_matches {
            return false;
        }

        rule.verbs.iter().any(|v| v == "*" || v == "list")
    })
}

fn allowed_usable_versions_for(kind: &ResourceKind) -> Option<&'static [&'static str]> {
    match kind {
        ResourceKind::HorizontalPodAutoscalers => Some(&["v2", "v2beta2", "v2beta1", "v1"]),
        ResourceKind::PodDisruptionBudgets => Some(&["v1", "v1beta1"]),
        _ => None,
    }
}

fn fallback_api_base_for(kind: &ResourceKind) -> Option<(&'static str, &'static str, &'static str)> {
    match kind {
        ResourceKind::Ingresses => Some(("extensions", "v1beta1", "ingresses")),
        ResourceKind::IngressClasses => Some(("extensions", "v1beta1", "ingressclasses")),
        _ => None,
    }
}

fn select_best_version<'a>(
    candidates: &[&'a DiscoveredApiResource],
    allowed_versions: Option<&[&str]>,
) -> Option<&'a DiscoveredApiResource> {
    if let Some(allowed) = allowed_versions {
        // Prefer server's preferredVersion if it is in the allowed usable list.
        if let Some(pref) = candidates
            .iter()
            .copied()
            .find(|r| r.is_preferred && allowed.contains(&r.version.as_str()))
        {
            return Some(pref);
        }
        // Otherwise pick the first served version in allowed_versions order.
        for &ver in allowed {
            if let Some(found) = candidates.iter().copied().find(|r| r.version == ver) {
                return Some(found);
            }
        }
        return None;
    }

    if let Some(pref) = candidates.iter().copied().find(|r| r.is_preferred) {
        return Some(pref);
    }

    let mut sorted = candidates.to_vec();
    sorted.sort_by_key(|r| Reverse(KubeVersion::parse(&r.version).priority()));
    sorted.first().copied()
}

fn discovered_to_resolved(res: &DiscoveredApiResource) -> ResolvedApiResource {
    let gvk = GroupVersionKind::gvk(&res.group, &res.version, &res.kind);
    let api_resource = ApiResource::from_gvk_with_plural(&gvk, &res.api_name);
    let scope = if res.namespaced {
        Scope::Namespaced
    } else {
        Scope::Cluster
    };

    let subresources = res
        .subresources
        .iter()
        .map(|sub| {
            let sub_gvk = GroupVersionKind::gvk(&res.group, &res.version, &sub.kind);
            let sub_ar = ApiResource::from_gvk_with_plural(
                &sub_gvk,
                &format!("{}/{}", res.api_name, sub.subresource),
            );
            let sub_caps = ApiCapabilities {
                scope: scope.clone(),
                subresources: Vec::new(),
                operations: sub.verbs.clone(),
            };
            (sub_ar, sub_caps)
        })
        .collect();

    let capabilities = ApiCapabilities {
        scope,
        subresources,
        operations: res.verbs.clone(),
    };

    let api_base_path = if res.group.is_empty() {
        format!("/api/{}/{}", res.version, res.api_name)
    } else {
        format!("/apis/{}/{}/{}", res.group, res.version, res.api_name)
    };

    ResolvedApiResource {
        api_resource,
        capabilities,
        api_base_path,
    }
}

fn build_static_resolved(
    group: &str,
    version: &str,
    plural: &str,
    kind: &str,
    namespaced: bool,
) -> ResolvedApiResource {
    let gvk = GroupVersionKind::gvk(group, version, kind);
    let api_resource = ApiResource::from_gvk_with_plural(&gvk, plural);
    let capabilities = ApiCapabilities {
        scope: if namespaced {
            Scope::Namespaced
        } else {
            Scope::Cluster
        },
        subresources: Vec::new(),
        operations: vec![
            "get".to_owned(),
            "list".to_owned(),
            "watch".to_owned(),
            "create".to_owned(),
            "update".to_owned(),
            "patch".to_owned(),
            "delete".to_owned(),
        ],
    };
    let api_base_path = if group.is_empty() {
        format!("/api/{version}/{plural}")
    } else {
        format!("/apis/{group}/{version}/{plural}")
    };

    ResolvedApiResource {
        api_resource,
        capabilities,
        api_base_path,
    }
}

fn builtin_k8s_kind_name(kind: &ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Nodes => "Node",
        ResourceKind::Pods => "Pod",
        ResourceKind::Deployments => "Deployment",
        ResourceKind::DaemonSets => "DaemonSet",
        ResourceKind::StatefulSets => "StatefulSet",
        ResourceKind::ReplicaSets => "ReplicaSet",
        ResourceKind::ReplicationControllers => "ReplicationController",
        ResourceKind::Jobs => "Job",
        ResourceKind::CronJobs => "CronJob",
        ResourceKind::ConfigMaps => "ConfigMap",
        ResourceKind::Secrets => "Secret",
        ResourceKind::ResourceQuotas => "ResourceQuota",
        ResourceKind::LimitRanges => "LimitRange",
        ResourceKind::HorizontalPodAutoscalers => "HorizontalPodAutoscaler",
        ResourceKind::VerticalPodAutoscalers => "VerticalPodAutoscaler",
        ResourceKind::PodDisruptionBudgets => "PodDisruptionBudget",
        ResourceKind::PriorityClasses => "PriorityClass",
        ResourceKind::RuntimeClasses => "RuntimeClass",
        ResourceKind::Leases => "Lease",
        ResourceKind::MutatingWebhookConfigurations => "MutatingWebhookConfiguration",
        ResourceKind::ValidatingWebhookConfigurations => "ValidatingWebhookConfiguration",
        ResourceKind::Services => "Service",
        ResourceKind::Endpoints => "Endpoints",
        ResourceKind::Ingresses => "Ingress",
        ResourceKind::IngressClasses => "IngressClass",
        ResourceKind::NetworkPolicies => "NetworkPolicy",
        ResourceKind::PersistentVolumeClaims => "PersistentVolumeClaim",
        ResourceKind::PersistentVolumes => "PersistentVolume",
        ResourceKind::StorageClasses => "StorageClass",
        ResourceKind::Namespaces => "Namespace",
        ResourceKind::Events => "Event",
        ResourceKind::ServiceAccounts => "ServiceAccount",
        ResourceKind::ClusterRoles => "ClusterRole",
        ResourceKind::Roles => "Role",
        ResourceKind::ClusterRoleBindings => "ClusterRoleBinding",
        ResourceKind::RoleBindings => "RoleBinding",
        ResourceKind::PodSecurityPolicies => "PodSecurityPolicy",
        ResourceKind::CustomResourceDefinitions => "CustomResourceDefinition",
        ResourceKind::ClusterOverview
        | ResourceKind::WorkloadsOverview
        | ResourceKind::PortForwarding
        | ResourceKind::HelmCharts
        | ResourceKind::HelmReleases
        | ResourceKind::Custom { .. } => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&million_a),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn sidebar_key_format_matches_kh_core_is_resource_allowed() {
        let mut allowed = HashSet::new();
        allowed.insert(format_sidebar_resource_key("", "nodes"));
        allowed.insert(format_sidebar_resource_key("", "pods"));
        allowed.insert(format_sidebar_resource_key("apps", "deployments"));
        allowed.insert(format_sidebar_resource_key("extensions", "ingresses"));
        allowed.insert(format_sidebar_resource_key("coordination.k8s.io", "leases"));

        assert!(kh_core::is_resource_allowed(&ResourceKind::Nodes, Some(&allowed)));
        assert!(kh_core::is_resource_allowed(&ResourceKind::Pods, Some(&allowed)));
        assert!(kh_core::is_resource_allowed(&ResourceKind::Deployments, Some(&allowed)));
        assert!(kh_core::is_resource_allowed(&ResourceKind::Ingresses, Some(&allowed)));
        assert!(kh_core::is_resource_allowed(&ResourceKind::Leases, Some(&allowed)));
        assert!(!kh_core::is_resource_allowed(&ResourceKind::Secrets, Some(&allowed)));
    }

    #[test]
    fn rbac_resource_rules_reject_resource_names_and_omitted_groups_or_resources() {
        use k8s_openapi::api::authorization::v1::ResourceRule;

        let status = SubjectRulesReviewStatus {
            incomplete: false,
            evaluation_error: None,
            non_resource_rules: Vec::new(),
            resource_rules: vec![
                // Named-object restriction must NEVER grant collection-level LIST
                ResourceRule {
                    api_groups: Some(vec![String::new()]),
                    resources: Some(vec!["secrets".to_owned()]),
                    resource_names: Some(vec!["only-one-secret".to_owned()]),
                    verbs: vec!["get".to_owned(), "list".to_owned(), "*".to_owned()],
                },
                // Omitted `resources` (None) must NOT act as wildcard '*'
                ResourceRule {
                    api_groups: Some(vec!["apps".to_owned()]),
                    resources: None,
                    resource_names: None,
                    verbs: vec!["*".to_owned()],
                },
                // Omitted `apiGroups` (None) must NOT act as wildcard '*'
                ResourceRule {
                    api_groups: None,
                    resources: Some(vec!["pods".to_owned()]),
                    resource_names: None,
                    verbs: vec!["list".to_owned()],
                },
                // Explicit empty resourceNames slice is unconstrained and SHOULD allow
                ResourceRule {
                    api_groups: Some(vec![String::new()]),
                    resources: Some(vec!["configmaps".to_owned()]),
                    resource_names: Some(Vec::new()),
                    verbs: vec!["list".to_owned()],
                },
            ],
        };

        assert!(!resource_rules_allow_list(&status, "", "secrets"));
        assert!(!resource_rules_allow_list(&status, "apps", "deployments"));
        assert!(!resource_rules_allow_list(&status, "", "pods"));
        assert!(resource_rules_allow_list(&status, "", "configmaps"));
    }

    #[test]
    fn api_resolver_custom_normalizes_group_prefixed_version() {
        let resolver = ApiResourceResolver::default();
        let resolved = resolver
            .resolve(&ResourceKind::Custom {
                group: "example.io".to_owned(),
                version: "example.io/v1beta1".to_owned(),
                plural: "widgets".to_owned(),
                kind: "Widget".to_owned(),
                namespaced: true,
            })
            .expect("resolve custom with group/version");
        assert_eq!(resolved.api_base_path, "/apis/example.io/v1beta1/widgets");
        assert_eq!(
            resolved.object_url(Some("ns1"), "w1"),
            "/apis/example.io/v1beta1/namespaces/ns1/widgets/w1"
        );

        // Empty `group` with group-qualified `version: "example.io/v1"` must preserve `example.io`
        // (matching `kh_core::ResourceKind::Custom::default_api_version()`).
        let from_gv = resolver
            .resolve(&ResourceKind::Custom {
                group: String::new(),
                version: "example.io/v1".to_owned(),
                plural: "widgets".to_owned(),
                kind: "Widget".to_owned(),
                namespaced: true,
            })
            .expect("resolve custom with empty group and group/version");
        assert_eq!(from_gv.api_resource.group, "example.io");
        assert_eq!(from_gv.api_resource.version, "v1");
        assert_eq!(from_gv.api_base_path, "/apis/example.io/v1/widgets");
        assert_eq!(
            from_gv.object_url(Some("ns1"), "w2"),
            "/apis/example.io/v1/namespaces/ns1/widgets/w2"
        );
    }
}
