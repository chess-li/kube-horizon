//! Lazy, reference-counted Kubernetes Watch Multiplexer with ingest stripping
//! (`managedFields` and `kubectl.kubernetes.io/last-applied-configuration` removed
//! immediately before storage) and compact [`Arc<ResourceSummary>`] caching (Feature F12).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use kh_core::{ResourceKind, ResourceSummary, strip_heavy_metadata};
use parking_lot::{Mutex, RwLock};
use serde_json::Value;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use crate::discovery::ResolvedApiResource;
use crate::error::{KubeError, KubeResult};
use crate::manager::{CancellationToken, ClusterConnectionContext};

/// Server-side watch timeout requested in query string (`600s`).
pub const WATCH_SERVER_TIMEOUT_SECS: u64 = 600;

/// Client-side idle watchdog timeout (`660s`, strictly above server timeout).
pub const WATCH_CLIENT_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(660);

/// Channel capacity for coalesced [`StoreDelta`] broadcasts per watch key.
pub const WATCH_CHANNEL_CAPACITY: usize = 512;

/// Unique key identifying a shared watch stream (active cluster only).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WatchKey {
    pub kind: ResourceKind,
    /// Sorted, deduplicated namespaces. Empty means cluster-wide / all namespaces.
    pub namespaces: Vec<String>,
}

impl WatchKey {
    pub fn new(kind: ResourceKind, namespaces: impl IntoIterator<Item = String>) -> Self {
        let mut ns: Vec<String> = namespaces
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        ns.sort();
        ns.dedup();
        Self { kind, namespaces: ns }
    }
}

/// Incremental store mutation emitted by [`WatchMultiplexer`].
#[derive(Debug, Clone)]
pub enum StoreDelta {
    /// Complete replacement of the cached slice (initial LIST or `410 Gone` relist).
    Reset(Vec<Arc<ResourceSummary>>),
    /// Single object added or modified.
    Upsert(Arc<ResourceSummary>),
    /// Single object deleted.
    Remove {
        uid: String,
        namespace: Option<String>,
        name: String,
    },
    /// Non-fatal transient error; watcher is backing off and retrying.
    Error(String),
    /// Terminal error (`401`/`403`/`404`); watcher halted until explicitly reopened.
    Halted(String),
}

struct SharedWatchEntry {
    id: u64,
    ref_count: usize,
    cancel: CancellationToken,
    items: Arc<RwLock<BTreeMap<(Option<String>, String), Arc<ResourceSummary>>>>,
    tx: broadcast::Sender<StoreDelta>,
    tasks: Vec<JoinHandle<()>>,
}

struct MultiplexerInner {
    ctx: Arc<ClusterConnectionContext>,
    entries: Mutex<HashMap<WatchKey, SharedWatchEntry>>,
    next_id: AtomicU64,
}

/// Reference-counted handle keeping a watch subscription alive until dropped.
pub struct WatchHandle {
    key: WatchKey,
    entry_id: u64,
    inner: Arc<MultiplexerInner>,
    items: Arc<RwLock<BTreeMap<(Option<String>, String), Arc<ResourceSummary>>>>,
    rx: broadcast::Receiver<StoreDelta>,
}

impl WatchHandle {
    pub fn key(&self) -> &WatchKey {
        &self.key
    }

    /// Returns a cloned snapshot vector of current compact summaries in deterministic order.
    pub fn snapshot(&self) -> Vec<Arc<ResourceSummary>> {
        self.items.read().values().cloned().collect()
    }

    /// Returns the number of cached objects for this watch.
    pub fn len(&self) -> usize {
        self.items.read().len()
    }

    /// Returns `true` if no objects are cached yet.
    pub fn is_empty(&self) -> bool {
        self.items.read().is_empty()
    }

    /// Receives the next [`StoreDelta`] emitted by the watch stream.
    pub async fn recv(&mut self) -> Result<StoreDelta, broadcast::error::RecvError> {
        self.rx.recv().await
    }

    /// Non-blocking receive for UI batch coalescing.
    pub fn try_recv(&mut self) -> Result<StoreDelta, broadcast::error::TryRecvError> {
        self.rx.try_recv()
    }
}

impl Drop for WatchHandle {
    fn drop(&mut self) {
        let to_abort = {
            let mut entries = self.inner.entries.lock();
            if let Some(entry) = entries.get_mut(&self.key)
                && entry.id == self.entry_id
            {
                entry.ref_count = entry.ref_count.saturating_sub(1);
                if entry.ref_count == 0 {
                    let removed = entries.remove(&self.key);
                    removed.map(|e| (e.cancel, e.tasks))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((cancel, tasks)) = to_abort {
            cancel.cancel();
            for task in tasks {
                task.abort();
            }
        }
    }
}

/// Manages lazy, reference-counted Kubernetes list+watch streams for a single connected cluster.
pub struct WatchMultiplexer {
    inner: Arc<MultiplexerInner>,
}

impl WatchMultiplexer {
    pub fn new(ctx: Arc<ClusterConnectionContext>) -> Self {
        Self {
            inner: Arc::new(MultiplexerInner {
                ctx,
                entries: Mutex::new(HashMap::new()),
                next_id: AtomicU64::new(1),
            }),
        }
    }

    /// Number of currently active reference-counted watches.
    pub fn active_watch_count(&self) -> usize {
        self.inner.entries.lock().len()
    }

    /// Stops all active watches immediately and drops all cached summaries.
    pub fn stop_all(&self) {
        let drained: Vec<SharedWatchEntry> = {
            let mut entries = self.inner.entries.lock();
            entries.drain().map(|(_, v)| v).collect()
        };
        for entry in drained {
            entry.cancel.cancel();
            for task in entry.tasks {
                task.abort();
            }
            entry.items.write().clear();
        }
    }

    /// Subscribe to a resource watch. Starts background list+watch tasks lazily on the first
    /// subscriber and reuses the existing stream for subsequent subscribers with the same key.
    pub fn subscribe(
        &self,
        kind: ResourceKind,
        namespaces: impl IntoIterator<Item = String>,
    ) -> WatchHandle {
        let key = WatchKey::new(kind, namespaces);
        let mut entries = self.inner.entries.lock();
        if let Some(entry) = entries.get_mut(&key) {
            entry.ref_count += 1;
            return WatchHandle {
                key,
                entry_id: entry.id,
                inner: Arc::clone(&self.inner),
                items: Arc::clone(&entry.items),
                rx: entry.tx.subscribe(),
            };
        }

        let entry_id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let cancel = self.inner.ctx.cancellation_token.child_token();
        let items = Arc::new(RwLock::new(BTreeMap::new()));
        let (tx, rx) = broadcast::channel(WATCH_CHANNEL_CAPACITY);

        let watch_scopes: Vec<Option<String>> = if key.namespaces.is_empty() {
            vec![None]
        } else {
            key.namespaces.iter().cloned().map(Some).collect()
        };

        let mut tasks = Vec::with_capacity(watch_scopes.len());
        let is_multi_ns = watch_scopes.len() > 1;
        for ns in watch_scopes {
            let ctx = Arc::clone(&self.inner.ctx);
            let kind_clone = key.kind.clone();
            let cancel_clone = cancel.clone();
            let items_clone = Arc::clone(&items);
            let tx_clone = tx.clone();
            let task = tokio::spawn(async move {
                run_watch_loop(
                    ctx,
                    kind_clone,
                    ns,
                    is_multi_ns,
                    cancel_clone,
                    items_clone,
                    tx_clone,
                )
                .await;
            });
            tasks.push(task);
        }

        entries.insert(
            key.clone(),
            SharedWatchEntry {
                id: entry_id,
                ref_count: 1,
                cancel,
                items: Arc::clone(&items),
                tx,
                tasks,
            },
        );

        WatchHandle {
            key,
            entry_id,
            inner: Arc::clone(&self.inner),
            items,
            rx,
        }
    }
}

impl Drop for WatchMultiplexer {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn strip_and_summarize(kind: &ResourceKind, raw: &mut Value) -> Option<Arc<ResourceSummary>> {
    strip_heavy_metadata(raw);
    ResourceSummary::from_k8s_json(kind.clone(), raw).map(Arc::new)
}

async fn run_watch_loop(
    ctx: Arc<ClusterConnectionContext>,
    kind: ResourceKind,
    namespace: Option<String>,
    is_multi_ns: bool,
    cancel: CancellationToken,
    items: Arc<RwLock<BTreeMap<(Option<String>, String), Arc<ResourceSummary>>>>,
    tx: broadcast::Sender<StoreDelta>,
) {
    let resolved = match ctx.api_resolver.read().resolve(&kind) {
        Ok(res) => res,
        Err(err) => {
            let _ = tx.send(StoreDelta::Halted(err.to_string()));
            return;
        }
    };

    let mut backoff_secs = 1u64;
    loop {
        if cancel.is_cancelled() {
            return;
        }

        let rv = match perform_list(
            &ctx,
            &resolved,
            &kind,
            namespace.as_deref(),
            is_multi_ns,
            &items,
            &tx,
        )
        .await
        {
            Ok(rv) => {
                backoff_secs = 1;
                rv
            }
            Err(err) => {
                if err.is_auth_or_not_found() || err.is_forbidden_403() {
                    let _ = tx.send(StoreDelta::Halted(err.to_string()));
                    return;
                }
                let _ = tx.send(StoreDelta::Error(err.to_string()));
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                }
                backoff_secs = (backoff_secs * 2).min(30);
                continue;
            }
        };

        let watch_res =
            stream_watch(&ctx, &resolved, &kind, namespace.as_deref(), rv, &cancel, &items, &tx)
                .await;
        match watch_res {
            WatchExit::Cancelled => return,
            WatchExit::Relist => {
                backoff_secs = 1;
            }
            WatchExit::Halted(msg) => {
                let _ = tx.send(StoreDelta::Halted(msg));
                return;
            }
            WatchExit::Retry(msg) => {
                let _ = tx.send(StoreDelta::Error(msg));
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                }
                backoff_secs = (backoff_secs * 2).min(30);
            }
        }
    }
}

enum WatchExit {
    Cancelled,
    Relist,
    Halted(String),
    Retry(String),
}

fn collection_url(base: &str, resolved: &ResolvedApiResource, namespace: Option<&str>) -> String {
    let ns_arg = if resolved.capabilities.scope == kube::discovery::Scope::Namespaced {
        namespace
    } else {
        None
    };
    format!(
        "{}{}",
        base.trim_end_matches('/'),
        resolved.collection_url(ns_arg)
    )
}

async fn perform_list(
    ctx: &ClusterConnectionContext,
    resolved: &ResolvedApiResource,
    kind: &ResourceKind,
    namespace: Option<&str>,
    is_multi_ns: bool,
    items: &Arc<RwLock<BTreeMap<(Option<String>, String), Arc<ResourceSummary>>>>,
    tx: &broadcast::Sender<StoreDelta>,
) -> KubeResult<Option<String>> {
    let url = collection_url(&ctx.api_base_url, resolved, namespace);
    let resp = ctx
        .http_request(reqwest::Method::GET, &url)
        .timeout(ctx.request_timeout)
        .send()
        .await
        .map_err(KubeError::Reqwest)?;

    let status = resp.status().as_u16();
    let body_text = resp.text().await.map_err(KubeError::Reqwest)?;
    if status >= 400 {
        return Err(KubeError::from_http_response(status, &body_text));
    }

    let mut payload: Value = serde_json::from_str(&body_text).map_err(KubeError::Json)?;
    let resource_version = payload
        .get("metadata")
        .and_then(|m| m.get("resourceVersion"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let mut parsed_batch = Vec::new();
    if let Some(arr) = payload.get_mut("items").and_then(Value::as_array_mut) {
        parsed_batch.reserve(arr.len());
        for obj in arr.iter_mut() {
            if let Some(summary) = strip_and_summarize(kind, obj) {
                parsed_batch.push(summary);
            }
        }
    }

    let snapshot = {
        let mut map = items.write();
        if is_multi_ns {
            map.retain(|(obj_ns, _), _| obj_ns.as_deref() != namespace);
        } else {
            map.clear();
        }
        for summary in parsed_batch {
            map.insert((summary.namespace.clone(), summary.name.clone()), summary);
        }
        map.values().cloned().collect()
    };

    let _ = tx.send(StoreDelta::Reset(snapshot));
    Ok(resource_version)
}

#[allow(clippy::too_many_arguments)]
async fn stream_watch(
    ctx: &ClusterConnectionContext,
    resolved: &ResolvedApiResource,
    kind: &ResourceKind,
    namespace: Option<&str>,
    mut resource_version: Option<String>,
    cancel: &CancellationToken,
    items: &Arc<RwLock<BTreeMap<(Option<String>, String), Arc<ResourceSummary>>>>,
    tx: &broadcast::Sender<StoreDelta>,
) -> WatchExit {
    let base_url = collection_url(&ctx.api_base_url, resolved, namespace);
    let mut url = format!("{base_url}?watch=true&allowWatchBookmarks=true&timeoutSeconds={WATCH_SERVER_TIMEOUT_SECS}");
    if let Some(rv) = resource_version.as_deref()
        && !rv.is_empty()
    {
        url.push_str("&resourceVersion=");
        url.push_str(rv);
    }

    let resp = tokio::select! {
        _ = cancel.cancelled() => return WatchExit::Cancelled,
        res = ctx.http_request(reqwest::Method::GET, &url).send() => match res {
            Ok(r) => r,
            Err(e) => return WatchExit::Retry(e.to_string()),
        }
    };

    let status = resp.status().as_u16();
    if status == 410 {
        return WatchExit::Relist;
    }
    if status >= 400 {
        let body = resp.text().await.unwrap_or_default();
        let err = KubeError::from_http_response(status, &body);
        if err.is_auth_or_not_found() || err.is_forbidden_403() {
            return WatchExit::Halted(err.to_string());
        }
        return WatchExit::Retry(err.to_string());
    }

    let mut byte_stream = resp.bytes_stream();
    let mut line_buf: Vec<u8> = Vec::with_capacity(4096);
    const MAX_WATCH_LINE_BYTES: usize = 32 * 1024 * 1024;

    loop {
        let next_chunk = tokio::select! {
            _ = cancel.cancelled() => return WatchExit::Cancelled,
            res = tokio::time::timeout(WATCH_CLIENT_WATCHDOG_TIMEOUT, byte_stream.next()) => {
                match res {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => return WatchExit::Relist,
                    Err(_) => return WatchExit::Relist,
                }
            }
        };

        let chunk = match next_chunk {
            Ok(c) => c,
            Err(e) => return WatchExit::Retry(e.to_string()),
        };

        for &b in &chunk {
            if b == b'\n' {
                if !line_buf.is_empty() {
                    if let Some(exit) =
                        process_watch_line(&line_buf, kind, &mut resource_version, items, tx)
                    {
                        return exit;
                    }
                    line_buf.clear();
                }
            } else {
                if line_buf.len() >= MAX_WATCH_LINE_BYTES {
                    return WatchExit::Retry("watch event exceeded 32 MiB line cap".to_string());
                }
                line_buf.push(b);
            }
        }
    }
}

fn process_watch_line(
    line: &[u8],
    kind: &ResourceKind,
    resource_version: &mut Option<String>,
    items: &Arc<RwLock<BTreeMap<(Option<String>, String), Arc<ResourceSummary>>>>,
    tx: &broadcast::Sender<StoreDelta>,
) -> Option<WatchExit> {
    let mut event: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(_) => return None,
    };

    let event_type = event
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    if let Some(obj) = event.get_mut("object") {
        if event_type == "ERROR" {
            let code = obj.get("code").and_then(Value::as_u64).unwrap_or(0);
            let msg = obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("watch error")
                .to_string();
            if code == 410 {
                return Some(WatchExit::Relist);
            }
            if matches!(code, 401 | 403 | 404) {
                return Some(WatchExit::Halted(msg));
            }
            return Some(WatchExit::Retry(msg));
        }

        if let Some(rv) = obj
            .get("metadata")
            .and_then(|m| m.get("resourceVersion"))
            .and_then(Value::as_str)
        {
            *resource_version = Some(rv.to_string());
        }

        match event_type.as_str() {
            "BOOKMARK" => {}
            "ADDED" | "MODIFIED" => {
                if let Some(summary) = strip_and_summarize(kind, obj) {
                    items
                        .write()
                        .insert((summary.namespace.clone(), summary.name.clone()), Arc::clone(&summary));
                    let _ = tx.send(StoreDelta::Upsert(summary));
                }
            }
            "DELETED" => {
                let meta = obj.get("metadata");
                let name = meta
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let namespace = meta
                    .and_then(|m| m.get("namespace"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let uid = meta
                    .and_then(|m| m.get("uid"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if !name.is_empty() {
                    items.write().remove(&(namespace.clone(), name.clone()));
                    let _ = tx.send(StoreDelta::Remove {
                        uid,
                        namespace,
                        name,
                    });
                }
            }
            _ => {}
        }
    }

    None
}
