//! High-level Kubernetes CRUD, RFC 6902 JSON Patch, multi-document YAML apply,
//! workload/node/pod operational actions, pod log fetching/streaming, ServiceAccount
//! kubeconfig generation, HNC-aware namespace deletion, and dynamic CRD discovery (Feature F13).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use base64::Engine;
use futures::StreamExt;
use kh_core::{
    CrdSidebarEntry, LogLine, ResourceKind, ResourceSummary, parse_k8s_yaml_documents,
    strip_heavy_metadata,
};
use reqwest::Method;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::error::{KubeError, KubeResult};
use crate::manager::{CancellationToken, ClusterConnectionContext};
use crate::metrics::MetricsClient;
use crate::port_forward::PortForwardManager;
use crate::watch::WatchMultiplexer;

/// Annotation preserving original server `resourceVersion` during YAML editing.
pub const EDIT_RESOURCE_VERSION_ANNOTATION: &str = "k8slens-edit-resource-version";

/// Summary of an object created or updated via [`ClusterClient::apply_yaml_documents`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedObject {
    pub api_version: String,
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub created: bool,
}

/// Options for draining a Kubernetes Node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainNodeOptions {
    pub ignore_daemon_sets: bool,
    pub delete_emptydir_data: bool,
    pub grace_period_seconds: Option<i64>,
}

impl Default for DrainNodeOptions {
    fn default() -> Self {
        Self {
            ignore_daemon_sets: true,
            delete_emptydir_data: false,
            grace_period_seconds: Some(30),
        }
    }
}

/// Query parameters for fetching or streaming Pod logs.
#[derive(Debug, Clone, Default)]
pub struct PodLogQuery {
    pub namespace: String,
    pub pod_name: String,
    pub container: Option<String>,
    pub tail_lines: Option<usize>,
    pub timestamps: bool,
    pub previous: bool,
    pub since_seconds: Option<u64>,
    pub limit_bytes: Option<usize>,
}

/// Metadata for a discovered CustomResourceDefinition printer column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrdPrinterColumn {
    pub name: String,
    pub json_path: String,
    pub col_type: String,
}

/// Parsed CustomResourceDefinition summary ready for sidebar and table views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrdDefinition {
    pub name: String,
    pub group: String,
    pub version: String,
    pub plural: String,
    pub kind: String,
    pub namespaced: bool,
    pub printer_columns: Vec<CrdPrinterColumn>,
}

impl CrdDefinition {
    pub fn to_sidebar_entry(&self) -> CrdSidebarEntry {
        CrdSidebarEntry {
            group: self.group.clone(),
            version: self.version.clone(),
            plural: self.plural.clone(),
            kind: self.kind.clone(),
            namespaced: self.namespaced,
        }
    }

    pub fn to_resource_kind(&self) -> ResourceKind {
        ResourceKind::Custom {
            group: self.group.clone(),
            version: self.version.clone(),
            plural: self.plural.clone(),
            kind: self.kind.clone(),
            namespaced: self.namespaced,
        }
    }
}

/// Unified client bundle for one connected cluster (`WatchMultiplexer`, CRUD, PortForward, Metrics).
pub struct ClusterClient {
    ctx: Arc<ClusterConnectionContext>,
    watches: Arc<WatchMultiplexer>,
    port_forwards: Arc<PortForwardManager>,
    metrics: Arc<MetricsClient>,
}

impl ClusterClient {
    pub fn new(ctx: Arc<ClusterConnectionContext>) -> Self {
        let watches = Arc::new(WatchMultiplexer::new(Arc::clone(&ctx)));
        let port_forwards = Arc::new(PortForwardManager::new(Arc::clone(&ctx)));
        let metrics = Arc::new(MetricsClient::new(Arc::clone(&ctx)));
        Self {
            ctx,
            watches,
            port_forwards,
            metrics,
        }
    }

    pub fn context(&self) -> &Arc<ClusterConnectionContext> {
        &self.ctx
    }

    pub fn watches(&self) -> &Arc<WatchMultiplexer> {
        &self.watches
    }

    pub fn port_forwards(&self) -> &Arc<PortForwardManager> {
        &self.port_forwards
    }

    pub fn metrics(&self) -> &Arc<MetricsClient> {
        &self.metrics
    }

    pub fn shutdown(&self) {
        self.watches.stop_all();
        self.port_forwards.stop_all();
    }

    fn full_url(&self, path: &str) -> String {
        format!(
            "{}{}",
            self.ctx.api_base_url.trim_end_matches('/'),
            path
        )
    }

    async fn send_json(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        body: Option<&Value>,
    ) -> KubeResult<Value> {
        let mut req = self
            .ctx
            .http_request(method, self.full_url(path))
            .timeout(self.ctx.request_timeout);
        if let Some(ct) = content_type {
            req = req.header(reqwest::header::CONTENT_TYPE, ct);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.map_err(KubeError::Reqwest)?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(KubeError::Reqwest)?;
        if status >= 400 {
            return Err(KubeError::from_http_response(status, &text));
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(KubeError::Json)
    }

    /// Lists compact [`ResourceSummary`] items for a resource view (stripping `managedFields`).
    pub async fn list_resource(
        &self,
        kind: &ResourceKind,
        namespaces: &[String],
    ) -> KubeResult<Vec<Arc<ResourceSummary>>> {
        let resolved = self.ctx.api_resolver.read().resolve(kind)?;
        let scopes: Vec<Option<&str>> = if resolved.capabilities.scope
            == kube::discovery::Scope::Namespaced
            && !namespaces.is_empty()
        {
            namespaces.iter().map(String::as_str).map(Some).collect()
        } else {
            vec![None]
        };

        let mut out = Vec::new();
        for ns in scopes {
            let path = resolved.collection_url(ns);
            let mut val = self.send_json(Method::GET, &path, None, None).await?;
            if let Some(arr) = val.get_mut("items").and_then(Value::as_array_mut) {
                for item in arr.iter_mut() {
                    strip_heavy_metadata(item);
                    if let Some(summary) = ResourceSummary::from_k8s_json(kind.clone(), item) {
                        out.push(Arc::new(summary));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Fetches the full JSON object on demand (used when opening Drawer or Edit Resource tab).
    pub async fn get_raw_object(
        &self,
        kind: &ResourceKind,
        namespace: Option<&str>,
        name: &str,
    ) -> KubeResult<Value> {
        let resolved = self.ctx.api_resolver.read().resolve(kind)?;
        let path = resolved.object_url(namespace, name);
        self.send_json(Method::GET, &path, None, None).await
    }

    /// Fetches full YAML on demand, stashing `resourceVersion` under `k8slens-edit-resource-version`.
    pub async fn get_raw_yaml(
        &self,
        kind: &ResourceKind,
        namespace: Option<&str>,
        name: &str,
    ) -> KubeResult<String> {
        let mut obj = self.get_raw_object(kind, namespace, name).await?;
        if let Some(rv) = obj
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        {
            if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
                let anns = meta
                    .entry("annotations")
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
                if let Some(map) = anns.as_object_mut() {
                    map.entry(EDIT_RESOURCE_VERSION_ANNOTATION.to_string())
                        .or_insert(Value::String(rv));
                }
            }
        }
        serde_saphyr::to_string(&obj).map_err(|e| KubeError::Yaml(e.to_string()))
    }

    /// Applies one or more YAML documents (create if missing, replace/merge if already existing).
    pub async fn apply_yaml_documents(&self, yaml: &str) -> KubeResult<Vec<AppliedObject>> {
        let docs = parse_k8s_yaml_documents(yaml).map_err(|e| KubeError::Yaml(e.to_string()))?;
        let mut results = Vec::with_capacity(docs.len());

        for doc in docs {
            let obj = doc.value;
            let api_version = doc.api_version;
            let kind_str = doc.kind;
            let name = doc.name.unwrap_or_default();
            let ns = doc.namespace;

            let (group, version) = match api_version.split_once('/') {
                Some((g, v)) => (g, v),
                None => ("", api_version.as_str()),
            };

            let resolved = self
                .ctx
                .api_resolver
                .read()
                .known_resources()
                .iter()
                .find(|r| r.group == group && r.kind.eq_ignore_ascii_case(&kind_str))
                .cloned();

            let (plural, namespaced) = if let Some(r) = resolved {
                (r.api_name, r.namespaced)
            } else {
                (guess_plural(&kind_str), ns.is_some())
            };

            let prefix = if group.is_empty() {
                format!("/api/{version}")
            } else {
                format!("/apis/{group}/{version}")
            };
            let target_ns = if namespaced {
                Some(ns.as_deref().unwrap_or("default"))
            } else {
                None
            };
            let coll = match target_ns {
                Some(n) => format!("{prefix}/namespaces/{n}/{plural}"),
                None => format!("{prefix}/{plural}"),
            };
            let obj_path = format!("{coll}/{name}");

            let created = match self
                .send_json(Method::POST, &coll, Some("application/json"), Some(&obj))
                .await
            {
                Ok(_) => true,
                Err(err) if err.status_code() == Some(409) && !name.is_empty() => {
                    self.send_json(
                        Method::PATCH,
                        &obj_path,
                        Some("application/merge-patch+json"),
                        Some(&obj),
                    )
                    .await?;
                    false
                }
                Err(err) => return Err(err),
            };

            results.push(AppliedObject {
                api_version,
                kind: kind_str,
                name,
                namespace: target_ns.map(ToOwned::to_owned),
                created,
            });
        }
        Ok(results)
    }

    /// Computes and applies an RFC 6902 JSON Patch (`application/json-patch+json`).
    pub async fn patch_json_rfc6902(
        &self,
        kind: &ResourceKind,
        namespace: Option<&str>,
        name: &str,
        original: &Value,
        modified: &Value,
    ) -> KubeResult<Value> {
        let mut ops = Vec::new();
        compute_json_patch("", original, modified, &mut ops);
        if ops.is_empty() {
            return Ok(original.clone());
        }
        let resolved = self.ctx.api_resolver.read().resolve(kind)?;
        let path = resolved.object_url(namespace, name);
        let patch_body = Value::Array(ops);
        self.send_json(
            Method::PATCH,
            &path,
            Some("application/json-patch+json"),
            Some(&patch_body),
        )
        .await
    }

    /// Applies an RFC 7396 merge patch (`application/merge-patch+json`).
    pub async fn patch_merge(
        &self,
        kind: &ResourceKind,
        namespace: Option<&str>,
        name: &str,
        patch: &Value,
    ) -> KubeResult<Value> {
        let resolved = self.ctx.api_resolver.read().resolve(kind)?;
        let path = resolved.object_url(namespace, name);
        self.send_json(
            Method::PATCH,
            &path,
            Some("application/merge-patch+json"),
            Some(patch),
        )
        .await
    }

    /// Updates a ConfigMap's `.data` map via merge patch.
    pub async fn update_configmap_data(
        &self,
        namespace: &str,
        name: &str,
        data: BTreeMap<String, String>,
    ) -> KubeResult<Value> {
        let patch = json!({ "data": data });
        self.patch_merge(&ResourceKind::ConfigMaps, Some(namespace), name, &patch)
            .await
    }

    /// Updates a Secret's base64-encoded `.data` map via merge patch.
    pub async fn update_secret_data(
        &self,
        namespace: &str,
        name: &str,
        data_base64: BTreeMap<String, String>,
    ) -> KubeResult<Value> {
        let patch = json!({ "data": data_base64 });
        self.patch_merge(&ResourceKind::Secrets, Some(namespace), name, &patch)
            .await
    }

    /// Deletes a single Kubernetes resource.
    pub async fn delete_resource(
        &self,
        kind: &ResourceKind,
        namespace: Option<&str>,
        name: &str,
    ) -> KubeResult<()> {
        let resolved = self.ctx.api_resolver.read().resolve(kind)?;
        let path = resolved.object_url(namespace, name);
        let _ = self.send_json(Method::DELETE, &path, None, None).await?;
        Ok(())
    }

    /// Bulk-deletes multiple items, returning `(succeeded, errors)`.
    pub async fn bulk_delete_resources(
        &self,
        kind: &ResourceKind,
        items: &[(Option<String>, String)],
    ) -> (usize, Vec<String>) {
        let mut ok_count = 0usize;
        let mut errs = Vec::new();
        for (ns, name) in items {
            let res = if *kind == ResourceKind::Namespaces {
                self.delete_namespace_hnc_aware(name).await
            } else {
                self.delete_resource(kind, ns.as_deref(), name).await
            };
            match res {
                Ok(()) => ok_count += 1,
                Err(e) => errs.push(format!("{name}: {e}")),
            }
        }
        (ok_count, errs)
    }

    /// Deletes a Namespace, removing any HNC `subnamespaceanchors` parent link first if present.
    pub async fn delete_namespace_hnc_aware(&self, name: &str) -> KubeResult<()> {
        if let Ok(ns_obj) = self
            .get_raw_object(&ResourceKind::Namespaces, None, name)
            .await
        {
            if let Some(parent_ns) = ns_obj
                .pointer("/metadata/annotations/hnc.x-k8s.io~1subnamespace-of")
                .and_then(Value::as_str)
            {
                let anchor_path = format!(
                    "/apis/hnc.x-k8s.io/v1alpha2/namespaces/{parent_ns}/subnamespaceanchors/{name}"
                );
                let _ = self.send_json(Method::DELETE, &anchor_path, None, None).await;
            }
        }
        self.delete_resource(&ResourceKind::Namespaces, None, name)
            .await
    }

    /// Scales a `Deployment`, `StatefulSet`, or `ReplicaSet` via `/scale` subresource.
    pub async fn scale_workload(
        &self,
        kind: &ResourceKind,
        namespace: &str,
        name: &str,
        replicas: u32,
    ) -> KubeResult<Value> {
        let resolved = self.ctx.api_resolver.read().resolve(kind)?;
        let scale_path = format!("{}/scale", resolved.object_url(Some(namespace), name));
        let patch = json!({ "spec": { "replicas": replicas } });
        self.send_json(
            Method::PATCH,
            &scale_path,
            Some("application/merge-patch+json"),
            Some(&patch),
        )
        .await
    }

    /// Triggers a rolling restart by setting `kubectl.kubernetes.io/restartedAt`.
    pub async fn restart_workload(
        &self,
        kind: &ResourceKind,
        namespace: &str,
        name: &str,
    ) -> KubeResult<Value> {
        let now = jiff::Timestamp::now().to_string();
        let patch = json!({
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "kubectl.kubernetes.io/restartedAt": now
                        }
                    }
                }
            }
        });
        self.patch_merge(kind, Some(namespace), name, &patch).await
    }

    /// Triggers a manual Job immediately from a CronJob's `jobTemplate`.
    pub async fn trigger_cronjob(
        &self,
        namespace: &str,
        cronjob_name: &str,
        job_name: &str,
    ) -> KubeResult<Value> {
        let cj = self
            .get_raw_object(&ResourceKind::CronJobs, Some(namespace), cronjob_name)
            .await?;
        let job_spec = cj
            .pointer("/spec/jobTemplate/spec")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let job_body = json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": job_name,
                "namespace": namespace,
                "ownerReferences": [{
                    "apiVersion": cj.get("apiVersion").and_then(Value::as_str).unwrap_or("batch/v1"),
                    "kind": "CronJob",
                    "name": cronjob_name,
                    "uid": cj.pointer("/metadata/uid").and_then(Value::as_str).unwrap_or("")
                }]
            },
            "spec": job_spec
        });
        let path = format!("/apis/batch/v1/namespaces/{namespace}/jobs");
        self.send_json(Method::POST, &path, Some("application/json"), Some(&job_body))
            .await
    }

    /// Suspends or resumes a CronJob.
    pub async fn set_cronjob_suspend(
        &self,
        namespace: &str,
        name: &str,
        suspend: bool,
    ) -> KubeResult<Value> {
        let patch = json!({ "spec": { "suspend": suspend } });
        self.patch_merge(&ResourceKind::CronJobs, Some(namespace), name, &patch)
            .await
    }

    /// Cordons (`unschedulable = true`) or uncordons (`false`) a Node.
    pub async fn cordon_node(&self, name: &str, unschedulable: bool) -> KubeResult<Value> {
        let patch = json!({ "spec": { "unschedulable": unschedulable } });
        self.patch_merge(&ResourceKind::Nodes, None, name, &patch)
            .await
    }

    /// Evicts a Pod via `policy/v1` `Eviction` subresource (falling back to HTTP 404 delete).
    pub async fn evict_pod(&self, namespace: &str, name: &str) -> KubeResult<()> {
        let path = format!("/api/v1/namespaces/{namespace}/pods/{name}/eviction");
        let body = json!({
            "apiVersion": "policy/v1",
            "kind": "Eviction",
            "metadata": { "name": name, "namespace": namespace }
        });
        match self
            .send_json(Method::POST, &path, Some("application/json"), Some(&body))
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.status_code() == Some(404) => {
                self.delete_resource(&ResourceKind::Pods, Some(namespace), name)
                    .await
            }
            Err(e) => Err(e),
        }
    }

    /// Cordons a Node and evicts eligible pods running on it, returning `(evicted, errors)`.
    pub async fn drain_node(&self, name: &str, opts: DrainNodeOptions) -> KubeResult<(usize, Vec<String>)> {
        self.cordon_node(name, true).await?;
        let path = format!("/api/v1/pods?fieldSelector=spec.nodeName%3D{name}");
        let list = self.send_json(Method::GET, &path, None, None).await?;

        let mut evicted = 0usize;
        let mut errs = Vec::new();
        if let Some(items) = list.get("items").and_then(Value::as_array) {
            for pod in items {
                let pod_name = pod
                    .pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let pod_ns = pod
                    .pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .unwrap_or("default");
                if pod_name.is_empty() {
                    continue;
                }
                if pod
                    .pointer("/metadata/annotations/kubernetes.io~1config.mirror")
                    .is_some()
                {
                    continue;
                }
                let is_ds = pod
                    .pointer("/metadata/ownerReferences")
                    .and_then(Value::as_array)
                    .is_some_and(|refs| {
                        refs.iter()
                            .any(|r| r.get("kind").and_then(Value::as_str) == Some("DaemonSet"))
                    });
                if is_ds && opts.ignore_daemon_sets {
                    continue;
                }
                let has_emptydir = pod
                    .pointer("/spec/volumes")
                    .and_then(Value::as_array)
                    .is_some_and(|vols| vols.iter().any(|v| v.get("emptyDir").is_some()));
                if has_emptydir && !opts.delete_emptydir_data {
                    errs.push(format!("{pod_ns}/{pod_name}: skipped (uses emptyDir)"));
                    continue;
                }
                match self.evict_pod(pod_ns, pod_name).await {
                    Ok(()) => evicted += 1,
                    Err(e) => errs.push(format!("{pod_ns}/{pod_name}: {e}")),
                }
            }
        }
        Ok((evicted, errs))
    }

    /// Sets the specified IngressClass as default and removes the annotation from others.
    pub async fn set_default_ingress_class(&self, target_name: &str) -> KubeResult<()> {
        let key = "ingressclass.kubernetes.io/is-default-class";
        let classes = self
            .list_resource(&ResourceKind::IngressClasses, &[])
            .await?;
        for ic in classes {
            let val = if ic.name == target_name { "true" } else { "false" };
            let patch = json!({ "metadata": { "annotations": { key: val } } });
            let _ = self
                .patch_merge(&ResourceKind::IngressClasses, None, &ic.name, &patch)
                .await;
        }
        Ok(())
    }

    /// Generates a standalone kubeconfig YAML for a ServiceAccount (via TokenRequest or Secret).
    pub async fn generate_service_account_kubeconfig(
        &self,
        namespace: &str,
        name: &str,
    ) -> KubeResult<String> {
        let token_path = format!("/api/v1/namespaces/{namespace}/serviceaccounts/{name}/token");
        let req_body = json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": { "expirationSeconds": 3600 }
        });

        let token = match self
            .send_json(Method::POST, &token_path, Some("application/json"), Some(&req_body))
            .await
        {
            Ok(resp) => resp
                .pointer("/status/token")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            Err(_) => None,
        };

        let token = match token {
            Some(t) if !t.is_empty() => t,
            _ => {
                // Fallback: look for a service-account-token Secret referencing this SA
                let secrets_path = format!("/api/v1/namespaces/{namespace}/secrets");
                let list = self.send_json(Method::GET, &secrets_path, None, None).await?;
                list.get("items")
                    .and_then(Value::as_array)
                    .and_then(|arr| {
                        arr.iter().find_map(|s| {
                            let typ = s.get("type").and_then(Value::as_str);
                            let sa_ann = s
                                .pointer("/metadata/annotations/kubernetes.io~1service-account.name")
                                .and_then(Value::as_str);
                            if typ == Some("kubernetes.io/service-account-token")
                                && sa_ann == Some(name)
                            {
                                let b64 = s.pointer("/data/token").and_then(Value::as_str)?;
                                let bytes = base64::engine::general_purpose::STANDARD
                                    .decode(b64)
                                    .ok()?;
                                String::from_utf8(bytes).ok()
                            } else {
                                None
                            }
                        })
                    })
                    .ok_or_else(|| {
                        KubeError::Discovery(format!(
                            "could not obtain token for ServiceAccount '{namespace}/{name}'"
                        ))
                    })?
            }
        };

        let server = self.ctx.api_base_url.trim_end_matches('/');
        let cluster_name = &self.ctx.context_name;
        let kc = format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: {cluster_name}\n  cluster:\n    server: {server}\n    insecure-skip-tls-verify: true\nusers:\n- name: {name}\n  user:\n    token: {token}\ncontexts:\n- name: {name}@{cluster_name}\n  context:\n    cluster: {cluster_name}\n    user: {name}\n    namespace: {namespace}\ncurrent-context: {name}@{cluster_name}\n"
        );
        Ok(kc)
    }

    /// Fetches a bounded batch of Pod log lines.
    pub async fn fetch_pod_logs(&self, query: &PodLogQuery) -> KubeResult<Vec<LogLine>> {
        let mut url = format!(
            "{}/api/v1/namespaces/{}/pods/{}/log",
            self.ctx.api_base_url.trim_end_matches('/'),
            query.namespace,
            query.pod_name
        );
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(c) = query.container.as_deref().filter(|s| !s.is_empty()) {
            params.push(("container", c.to_string()));
        }
        if let Some(t) = query.tail_lines {
            params.push(("tailLines", t.to_string()));
        }
        if query.timestamps {
            params.push(("timestamps", "true".to_string()));
        }
        if query.previous {
            params.push(("previous", "true".to_string()));
        }
        if let Some(s) = query.since_seconds {
            params.push(("sinceSeconds", s.to_string()));
        }
        if let Some(lb) = query.limit_bytes {
            params.push(("limitBytes", lb.to_string()));
        }

        let full_url = append_query_params(&url, &params);
        let resp = self
            .ctx
            .http_request(Method::GET, &full_url)
            .timeout(self.ctx.request_timeout)
            .send()
            .await
            .map_err(KubeError::Reqwest)?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(KubeError::Reqwest)?;
        if status >= 400 {
            return Err(KubeError::from_http_response(status, &text));
        }

        url.clear();
        Ok(text.lines().map(parse_log_line).collect())
    }

    /// Streams live Pod logs incrementally over a bounded channel until cancelled or EOF.
    pub fn stream_pod_logs(
        &self,
        query: PodLogQuery,
        tx: mpsc::Sender<LogLine>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let ctx = Arc::clone(&self.ctx);
        tokio::spawn(async move {
            let url = format!(
                "{}/api/v1/namespaces/{}/pods/{}/log",
                ctx.api_base_url.trim_end_matches('/'),
                query.namespace,
                query.pod_name
            );
            let mut params: Vec<(&str, String)> = vec![("follow", "true".to_string())];
            if let Some(c) = query.container.as_deref().filter(|s| !s.is_empty()) {
                params.push(("container", c.to_string()));
            }
            if let Some(t) = query.tail_lines {
                params.push(("tailLines", t.to_string()));
            }
            if query.timestamps {
                params.push(("timestamps", "true".to_string()));
            }
            if query.previous {
                params.push(("previous", "true".to_string()));
            }
            let full_url = append_query_params(&url, &params);

            let resp = tokio::select! {
                _ = cancel.cancelled() => return,
                r = ctx.http_request(Method::GET, &full_url).send() => match r {
                    Ok(resp) if resp.status().is_success() => resp,
                    _ => return,
                }
            };

            let mut stream = resp.bytes_stream();
            let mut line_buf: Vec<u8> = Vec::with_capacity(1024);
            const MAX_LOG_LINE_BYTES: usize = 64 * 1024;
            loop {
                let chunk = tokio::select! {
                    _ = cancel.cancelled() => return,
                    next = stream.next() => match next {
                        Some(Ok(bytes)) => bytes,
                        _ => break,
                    }
                };
                for &b in &chunk {
                    if b == b'\n' {
                        let line_str = String::from_utf8_lossy(&line_buf);
                        if tx.send(parse_log_line(&line_str)).await.is_err() {
                            return;
                        }
                        line_buf.clear();
                    } else if line_buf.len() < MAX_LOG_LINE_BYTES {
                        line_buf.push(b);
                    }
                }
            }
            if !line_buf.is_empty() {
                let line_str = String::from_utf8_lossy(&line_buf);
                let _ = tx.send(parse_log_line(&line_str)).await;
            }
        })
    }

    /// Lists events matching an involved object (`kind`, `name`, optional `namespace`/`uid`).
    pub async fn list_resource_events(
        &self,
        namespace: Option<&str>,
        kind_name: &str,
        name: &str,
    ) -> KubeResult<Vec<Value>> {
        let path = match namespace.filter(|s| !s.is_empty()) {
            Some(ns) => format!(
                "/api/v1/namespaces/{ns}/events?fieldSelector=involvedObject.name%3D{name}"
            ),
            None => format!("/api/v1/events?fieldSelector=involvedObject.name%3D{name}"),
        };
        let list = self.send_json(Method::GET, &path, None, None).await?;
        let mut out = Vec::new();
        if let Some(items) = list.get("items").and_then(Value::as_array) {
            for ev in items {
                let ev_kind = ev
                    .pointer("/involvedObject/kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if kind_name.is_empty() || ev_kind.eq_ignore_ascii_case(kind_name) {
                    out.push(ev.clone());
                }
            }
        }
        Ok(out)
    }

    /// Lists cluster `CustomResourceDefinition`s and extracts sidebar metadata + printer columns.
    pub async fn list_crds(&self) -> KubeResult<Vec<CrdDefinition>> {
        let list = self
            .send_json(
                Method::GET,
                "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
                None,
                None,
            )
            .await?;
        let mut out = Vec::new();
        if let Some(items) = list.get("items").and_then(Value::as_array) {
            for crd in items {
                let name = crd
                    .pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let group = crd
                    .pointer("/spec/group")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let plural = crd
                    .pointer("/spec/names/plural")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let kind = crd
                    .pointer("/spec/names/kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let namespaced = crd
                    .pointer("/spec/scope")
                    .and_then(Value::as_str)
                    .unwrap_or("Namespaced")
                    == "Namespaced";
                let versions = crd.pointer("/spec/versions").and_then(Value::as_array);
                let chosen_ver = versions.and_then(|vs| {
                    vs.iter()
                        .find(|v| v.get("storage").and_then(Value::as_bool) == Some(true))
                        .or_else(|| vs.first())
                });
                let version = chosen_ver
                    .and_then(|v| v.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("v1")
                    .to_string();
                let mut printer_columns = Vec::new();
                if let Some(cols) = chosen_ver
                    .and_then(|v| v.get("additionalPrinterColumns"))
                    .and_then(Value::as_array)
                {
                    for col in cols {
                        if let (Some(cname), Some(jpath)) = (
                            col.get("name").and_then(Value::as_str),
                            col.get("jsonPath").and_then(Value::as_str),
                        ) {
                            printer_columns.push(CrdPrinterColumn {
                                name: cname.to_string(),
                                json_path: jpath.to_string(),
                                col_type: col
                                    .get("type")
                                    .and_then(Value::as_str)
                                    .unwrap_or("string")
                                    .to_string(),
                            });
                        }
                    }
                }
                if !plural.is_empty() && !kind.is_empty() {
                    out.push(CrdDefinition {
                        name,
                        group,
                        version,
                        plural,
                        kind,
                        namespaced,
                        printer_columns,
                    });
                }
            }
        }
        out.sort_by(|a, b| (&a.group, &a.plural).cmp(&(&b.group, &b.plural)));
        Ok(out)
    }
}

/// Evaluates simple Kubernetes CRD `additionalPrinterColumns` JSONPath expressions safely.
pub fn eval_printer_column_jsonpath(obj: &Value, path: &str) -> String {
    let trimmed = path.trim().trim_start_matches('$');
    let mut cur = obj;
    for raw_seg in trimmed.split('.').filter(|s| !s.is_empty()) {
        if let Some((field, rest)) = raw_seg.split_once('[') {
            if !field.is_empty() {
                match cur.get(field) {
                    Some(v) => cur = v,
                    None => return String::new(),
                }
            }
            let idx_str = rest.trim_end_matches(']');
            if idx_str == "*" {
                if let Some(arr) = cur.as_array() {
                    return arr
                        .iter()
                        .map(value_to_display)
                        .collect::<Vec<_>>()
                        .join(", ");
                }
                return String::new();
            }
            if let Ok(idx) = idx_str.parse::<usize>() {
                match cur.get(idx) {
                    Some(v) => cur = v,
                    None => return String::new(),
                }
            } else {
                return String::new();
            }
        } else {
            match cur.get(raw_seg) {
                Some(v) => cur = v,
                None => return String::new(),
            }
        }
    }
    value_to_display(cur)
}

fn value_to_display(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(arr) => arr
            .iter()
            .map(value_to_display)
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(_) => serde_json::to_string(v).unwrap_or_default(),
    }
}

fn parse_log_line(raw: &str) -> LogLine {
    if let Some((ts, rest)) = raw.split_once(' ')
        && ts.len() >= 20
        && ts.as_bytes().get(4) == Some(&b'-')
        && ts.contains('T')
    {
        return LogLine::new(Some(ts.to_string()), rest.to_string());
    }
    LogLine::new(None, raw.to_string())
}

fn guess_plural(kind: &str) -> String {
    let lc = kind.to_ascii_lowercase();
    if lc.ends_with('s') || lc.ends_with('x') {
        format!("{lc}es")
    } else if lc.ends_with('y') && lc.len() > 1 {
        format!("{}ies", &lc[..lc.len() - 1])
    } else {
        format!("{lc}s")
    }
}

fn escape_json_pointer(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

/// Computes RFC 6902 JSON Patch operations transforming `orig` into `modified`.
pub fn compute_json_patch(path: &str, orig: &Value, modified: &Value, ops: &mut Vec<Value>) {
    if orig == modified {
        return;
    }
    match (orig, modified) {
        (Value::Object(a), Value::Object(b)) => {
            let mut keys: HashSet<&String> = HashSet::new();
            keys.extend(a.keys());
            keys.extend(b.keys());
            let mut sorted: Vec<&String> = keys.into_iter().collect();
            sorted.sort();
            for key in sorted {
                let child_path = format!("{path}/{}", escape_json_pointer(key));
                match (a.get(key), b.get(key)) {
                    (Some(_), None) => {
                        ops.push(json!({ "op": "remove", "path": child_path }));
                    }
                    (None, Some(new_v)) => {
                        ops.push(json!({ "op": "add", "path": child_path, "value": new_v }));
                    }
                    (Some(old_v), Some(new_v)) => {
                        compute_json_patch(&child_path, old_v, new_v, ops);
                    }
                    (None, None) => {}
                }
            }
        }
        _ => {
            ops.push(json!({ "op": "replace", "path": path, "value": modified }));
        }
    }
}

pub(crate) fn append_query_params(base: &str, params: &[(&str, String)]) -> String {
    if params.is_empty() {
        return base.to_string();
    }
    let mut out = String::from(base);
    out.push(if base.contains('?') { '&' } else { '?' });
    for (idx, (k, v)) in params.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&pct_encode(k));
        out.push('=');
        out.push_str(&pct_encode(v));
    }
    out
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            let hex = b"0123456789ABCDEF";
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}
