//! Real-time kubeconfig directory and single-file synchronization service using `notify 9.0.1`
//! (Feature F09).
//!
//! Enforces OpenLens upstream guards:
//! - Non-recursive (`depth = 0`) directory watches (avoiding `~/.kube/cache/`).
//! - Parent-directory watching for explicit single-file entries so atomic-rename saves survive
//!   indefinitely on Linux `inotify`, plus ref-counted symlink-target parent directory watching.
//! - `EventKindMask::CORE` + defensive `EventKind::Access(_)` ignore (preventing read-loops).
//! - Bounded internal notify channel with overflow rescan flag (memory ceiling under event storms).
//! - Folder ignore filter: `*.lock`, `*.swp`, `.DS_Store`, `.tmp*`.
//! - TOCTOU-safe size caps: `< 2 MiB` for folder sync, `< 32 MiB` for explicit single-file sync.
//! - Strict UTF-8 validation (`std::str::from_utf8`) offloaded to `spawn_blocking`.
//! - Reference-counted multi-source ownership deduplication by canonical `ClusterId` with
//!   deterministic batch reconciliation (`InternalFolder` > `DefaultKubeFolder` > `UserFolder` > `UserFile`).

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kh_core::{ClusterId, KUBECONFIGS_DIR_NAME, KubeconfigSyncEntry, default_kube_dir};
use notify::{Config as NotifyConfig, Event, EventKindMask, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::error::{KubeError, KubeResult};
use crate::kubeconfig::{
    ClusterSpec, absolutize_dir, canonicalize_or_normalize_abs, replace_home_with_tilde,
    split_kubeconfig_with_internal,
};
use crate::manager::CancellationToken;

/// Maximum kubeconfig file size permitted during folder synchronization (`2 MiB`, exclusive).
pub const FOLDER_SYNC_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum kubeconfig file size permitted during explicit single-file synchronization (`32 MiB`, exclusive).
pub const FILE_SYNC_MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Default filesystem event debounce duration in milliseconds.
pub const DEFAULT_SYNC_DEBOUNCE_MS: u64 = 150;

/// Bounded capacity of the internal raw `notify` event channel.
const NOTIFY_CHANNEL_CAPACITY: usize = 1024;

/// Maximum symlink traversal hops when resolving dangling or inaccessible chains
/// (matches Linux `SYMLOOP_MAX`).
const MAX_SYMLINK_HOPS: usize = 40;

/// Configuration for [`KubeconfigSyncService`].
#[derive(Debug, Clone)]
pub struct KubeconfigSyncConfig {
    /// Root application config directory (`<config_dir>/kubeconfigs` is always watched).
    pub config_dir: PathBuf,
    /// When `true`, skips auto-watching `~/.kube` (used by `--disable-default-kube-sync` and tests).
    pub disable_default_kube_sync: bool,
    /// Optional override for `~/.kube` (useful in isolated tests without mutating `$HOME`).
    pub default_kube_dir_override: Option<PathBuf>,
    /// User-configured additional kubeconfig files or directories to watch.
    pub sync_entries: Vec<KubeconfigSyncEntry>,
    /// Coalescing debounce interval for rapid filesystem notifications.
    pub debounce_ms: u64,
}

impl KubeconfigSyncConfig {
    /// Construct a default sync configuration rooted at `config_dir`.
    pub fn new(config_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            disable_default_kube_sync: false,
            default_kube_dir_override: None,
            sync_entries: Vec::new(),
            debounce_ms: DEFAULT_SYNC_DEBOUNCE_MS,
        }
    }
}

/// Real-time cluster discovery/removal event emitted by [`KubeconfigSyncService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEvent {
    /// A cluster context was discovered or its specification changed.
    Upsert(ClusterSpec),
    /// A cluster context was removed, its backing file deleted/invalidated, or its last watch root removed.
    Remove(ClusterId),
}

enum SyncCommand {
    UpdateEntries {
        entries: Vec<KubeconfigSyncEntry>,
        reply: oneshot::Sender<KubeResult<()>>,
    },
    Rescan {
        reply: oneshot::Sender<KubeResult<()>>,
    },
    Stop {
        reply: oneshot::Sender<()>,
    },
}

/// Logical watch root key ordered strictly by deterministic reconciliation priority:
/// `InternalFolder` > `DefaultKubeFolder` > `UserFolder` > `UserFile`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum WatchRootKey {
    InternalFolder(PathBuf),
    DefaultKubeFolder(PathBuf),
    UserFolder(PathBuf),
    UserFile(PathBuf),
}

impl WatchRootKey {
    fn is_internal(&self) -> bool {
        matches!(self, Self::InternalFolder(_))
    }

    fn is_folder(&self) -> bool {
        !matches!(self, Self::UserFile(_))
    }

    fn max_file_bytes(&self) -> u64 {
        if self.is_folder() {
            FOLDER_SYNC_MAX_FILE_BYTES
        } else {
            FILE_SYNC_MAX_FILE_BYTES
        }
    }

    /// Directory to register with `notify::Watcher` (`NonRecursive`).
    fn watch_dir(&self) -> Option<PathBuf> {
        match self {
            Self::InternalFolder(p) | Self::DefaultKubeFolder(p) | Self::UserFolder(p) => {
                Some(p.clone())
            }
            Self::UserFile(file) => file.parent().map(Path::to_path_buf),
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirIdentity {
    exists: bool,
}

fn current_dir_identity(dir: &Path) -> Option<DirIdentity> {
    let meta = fs::metadata(dir).ok()?;
    if !meta.is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(DirIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(DirIdentity { exists: true })
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct WatchedDirState {
    refs: usize,
    watching: bool,
    watched_identity: Option<DirIdentity>,
}

struct FileEvalOutcome {
    root: WatchRootKey,
    logical_path: PathBuf,
    symlink_target: Option<PathBuf>,
    specs: HashMap<ClusterId, ClusterSpec>,
}

struct FolderScanOutcome {
    root: WatchRootKey,
    present_files: HashSet<PathBuf>,
    files: Vec<FileEvalOutcome>,
}

struct BatchScanOutcome {
    folders: Vec<FolderScanOutcome>,
    files: Vec<FileEvalOutcome>,
}

/// Background kubeconfig synchronization service watching `<config_dir>/kubeconfigs`,
/// optional `~/.kube`, and dynamic user sync entries.
pub struct KubeconfigSyncService {
    cmd_tx: mpsc::UnboundedSender<SyncCommand>,
    stop_token: CancellationToken,
    task: parking_lot::Mutex<Option<JoinHandle<()>>>,
}

impl KubeconfigSyncService {
    /// Start watching configured kubeconfig roots and return the service handle plus
    /// the stream of [`SyncEvent`]s.
    ///
    /// Must be invoked inside an active Tokio runtime.
    pub fn start(config: KubeconfigSyncConfig) -> KubeResult<(Self, mpsc::Receiver<SyncEvent>)> {
        let raw_internal_dir = config.config_dir.join(KUBECONFIGS_DIR_NAME);
        fs::create_dir_all(&raw_internal_dir).map_err(|e| KubeError::io(&raw_internal_dir, e))?;
        let internal_dir = normalize_watch_path(&raw_internal_dir);

        let (notify_tx, notify_rx) = mpsc::channel::<Event>(NOTIFY_CHANNEL_CAPACITY);
        let notify_overflow = Arc::new(AtomicBool::new(false));
        let overflow_cb = Arc::clone(&notify_overflow);

        let notify_config = NotifyConfig::default().with_event_kinds(EventKindMask::CORE);
        let watcher = RecommendedWatcher::new(
            move |res: notify::Result<Event>| match res {
                Ok(event) => {
                    if event.kind.is_access() {
                        return;
                    }
                    if let Err(mpsc::error::TrySendError::Full(_)) = notify_tx.try_send(event) {
                        overflow_cb.store(true, Ordering::Release);
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "kubeconfig file watcher error");
                }
            },
            notify_config,
        )?;

        let (event_tx, event_rx) = mpsc::channel::<SyncEvent>(1024);
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<SyncCommand>();
        let stop_token = CancellationToken::new();

        let mut worker = SyncWorker::new(
            config,
            internal_dir,
            watcher,
            event_tx,
            stop_token.clone(),
            notify_overflow,
        );
        worker.configure_initial_roots()?;

        let handle = tokio::spawn(async move {
            worker.run(notify_rx, cmd_rx).await;
        });

        Ok((
            Self {
                cmd_tx,
                stop_token,
                task: parking_lot::Mutex::new(Some(handle)),
            },
            event_rx,
        ))
    }

    /// Dynamically replace the set of user `sync_entries` while keeping `<config_dir>/kubeconfigs`
    /// (and default `~/.kube` if enabled) active.
    pub async fn update_sync_entries(&self, entries: Vec<KubeconfigSyncEntry>) -> KubeResult<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SyncCommand::UpdateEntries {
                entries,
                reply: reply_tx,
            })
            .map_err(|_| KubeError::Sync("kubeconfig sync service is stopped".to_owned()))?;
        reply_rx
            .await
            .map_err(|_| KubeError::Sync("kubeconfig sync worker terminated unexpectedly".to_owned()))?
    }

    /// Force an immediate full rescan of all active watch roots, emitting any resulting
    /// `Upsert`/`Remove` diffs.
    pub async fn rescan(&self) -> KubeResult<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SyncCommand::Rescan { reply: reply_tx })
            .map_err(|_| KubeError::Sync("kubeconfig sync service is stopped".to_owned()))?;
        reply_rx
            .await
            .map_err(|_| KubeError::Sync("kubeconfig sync worker terminated unexpectedly".to_owned()))?
    }

    /// Stop watching all directories, close the OS watcher cleanly, and terminate the worker task.
    ///
    /// Guaranteed never to deadlock even when the `SyncEvent` receiver channel is completely full.
    pub async fn stop(&self) {
        self.stop_token.cancel();
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.cmd_tx.send(SyncCommand::Stop { reply: reply_tx }).is_ok() {
            let _ = reply_rx.await;
        }
        let handle = self.task.lock().take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

impl Drop for KubeconfigSyncService {
    fn drop(&mut self) {
        self.stop_token.cancel();
        let (reply_tx, _reply_rx) = oneshot::channel();
        let _ = self.cmd_tx.send(SyncCommand::Stop { reply: reply_tx });
        if let Some(handle) = self.task.lock().take() {
            handle.abort();
        }
    }
}

struct SyncWorker {
    config: KubeconfigSyncConfig,
    internal_dir: PathBuf,
    watcher: RecommendedWatcher,
    event_tx: mpsc::Sender<SyncEvent>,
    stop_token: CancellationToken,
    notify_overflow: Arc<AtomicBool>,
    /// Active logical watch roots.
    active_roots: HashSet<WatchRootKey>,
    /// Reference-counted directory watch state (tracks whether `watcher.watch` succeeded and
    /// which directory inode is currently watched).
    watched_dirs: HashMap<PathBuf, WatchedDirState>,
    /// For symlinked folder roots, tracks the watched parent directory so live symlink
    /// retargeting triggers immediate re-attachment and rescan.
    folder_symlink_parents: HashMap<WatchRootKey, PathBuf>,
    /// For symlinked `(root, logical_file_path)` entries, maps to the canonical target file path
    /// whose parent directory is also ref-counted in `watched_dirs`.
    symlink_targets: HashMap<(WatchRootKey, PathBuf), PathBuf>,
    /// Reverse index `canonical_target_file_path -> {(root, logical_file_path)}` so edits on
    /// real symlink targets trigger live re-evaluation of every referencing root.
    target_to_logical: HashMap<PathBuf, HashSet<(WatchRootKey, PathBuf)>>,
    /// Per `(root, logical_file_path)` -> map of `ClusterId -> ClusterSpec` extracted from that file.
    per_root: HashMap<WatchRootKey, HashMap<PathBuf, HashMap<ClusterId, ClusterSpec>>>,
    /// Multi-source reference-counted ownership table: `ClusterId -> {(root, logical_file_path)}`.
    owners: HashMap<ClusterId, HashSet<(WatchRootKey, PathBuf)>>,
    /// Currently emitted canonical `ClusterSpec` per `ClusterId` (deduplication guard).
    emitted: HashMap<ClusterId, ClusterSpec>,
}

impl SyncWorker {
    fn new(
        config: KubeconfigSyncConfig,
        internal_dir: PathBuf,
        watcher: RecommendedWatcher,
        event_tx: mpsc::Sender<SyncEvent>,
        stop_token: CancellationToken,
        notify_overflow: Arc<AtomicBool>,
    ) -> Self {
        Self {
            config,
            internal_dir,
            watcher,
            event_tx,
            stop_token,
            notify_overflow,
            active_roots: HashSet::new(),
            watched_dirs: HashMap::new(),
            folder_symlink_parents: HashMap::new(),
            symlink_targets: HashMap::new(),
            target_to_logical: HashMap::new(),
            per_root: HashMap::new(),
            owners: HashMap::new(),
            emitted: HashMap::new(),
        }
    }

    fn desired_fixed_roots(&self) -> HashSet<WatchRootKey> {
        let mut roots = HashSet::new();
        roots.insert(WatchRootKey::InternalFolder(self.internal_dir.clone()));

        if !self.config.disable_default_kube_sync {
            let kube_dir = self
                .config
                .default_kube_dir_override
                .clone()
                .or_else(default_kube_dir);
            if let Some(dir) = kube_dir {
                roots.insert(WatchRootKey::DefaultKubeFolder(normalize_watch_path(&dir)));
            }
        }
        roots
    }

    fn desired_user_roots(entries: &[KubeconfigSyncEntry]) -> HashSet<WatchRootKey> {
        let mut roots = HashSet::new();
        for entry in entries {
            let trimmed = entry.file_path.trim();
            if trimmed.is_empty() {
                continue;
            }
            let expanded = expand_tilde(trimmed);
            let norm = normalize_watch_path(&expanded);
            let is_dir = fs::metadata(&norm).is_ok_and(|m| m.is_dir());
            if is_dir {
                roots.insert(WatchRootKey::UserFolder(norm));
            } else {
                roots.insert(WatchRootKey::UserFile(norm));
            }
        }
        roots
    }

    fn configure_initial_roots(&mut self) -> KubeResult<()> {
        let mut desired = self.desired_fixed_roots();
        desired.extend(Self::desired_user_roots(&self.config.sync_entries));
        for root in desired {
            self.add_root(root);
        }
        Ok(())
    }

    fn retain_watch_dir(&mut self, dir: &Path) {
        let (should_attach, should_unwatch, current_id) = {
            let state = self.watched_dirs.entry(dir.to_path_buf()).or_default();
            state.refs += 1;
            let current_id = current_dir_identity(dir);
            match current_id {
                Some(id) if !state.watching || state.watched_identity != Some(id) => {
                    (true, state.watching, Some(id))
                }
                None if state.watching => (false, true, None),
                _ => (false, false, current_id),
            }
        };

        if should_unwatch {
            let _ = self.watcher.unwatch(dir);
            if let Some(st) = self.watched_dirs.get_mut(dir) {
                st.watching = false;
                st.watched_identity = None;
            }
        }

        if should_attach && let Some(id) = current_id {
            match self.watcher.watch(dir, RecursiveMode::NonRecursive) {
                Ok(()) => {
                    if let Some(st) = self.watched_dirs.get_mut(dir) {
                        st.watching = true;
                        st.watched_identity = Some(id);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        dir = %dir.display(),
                        error = %err,
                        "failed to watch kubeconfig directory"
                    );
                }
            }
        }
    }

    fn release_watch_dir(&mut self, dir: &Path) {
        let mut should_remove = false;
        let mut should_unwatch = false;
        if let Some(state) = self.watched_dirs.get_mut(dir) {
            state.refs = state.refs.saturating_sub(1);
            if state.refs == 0 {
                should_remove = true;
                should_unwatch = state.watching;
            }
        }
        if should_remove {
            self.watched_dirs.remove(dir);
            if should_unwatch {
                let _ = self.watcher.unwatch(dir);
            }
        }
    }

    fn sync_folder_symlink_parent(&mut self, root: &WatchRootKey) {
        let desired_parent = match root {
            WatchRootKey::InternalFolder(dir)
            | WatchRootKey::DefaultKubeFolder(dir)
            | WatchRootKey::UserFolder(dir) => match fs::symlink_metadata(dir) {
                Ok(m) if m.file_type().is_symlink() => dir
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty() && *p != dir.as_path())
                    .map(Path::to_path_buf),
                Ok(m) if m.is_dir() => None,
                Ok(_) | Err(_) => self.folder_symlink_parents.get(root).cloned(),
            },
            WatchRootKey::UserFile(_) => None,
        };

        if self.folder_symlink_parents.get(root) == desired_parent.as_ref() {
            return;
        }
        let old_parent = self.folder_symlink_parents.remove(root);
        if let Some(new_parent) = desired_parent {
            self.retain_watch_dir(&new_parent);
            self.folder_symlink_parents.insert(root.clone(), new_parent);
        }
        if let Some(old_parent) = old_parent {
            self.release_watch_dir(&old_parent);
        }
    }

    /// Reconcile every referenced directory watch against its current filesystem identity (`dev`,
    /// `ino`) and the OS watcher's active watch table, cleanly detaching vanished directories and
    /// re-attaching newly created, recreated, renamed, or symlink-retargeted directories.
    ///
    /// Returns every directory whose watch state transitioned (detached, newly attached,
    /// re-attached after OS drop, or rebound to a new directory identity).
    fn sync_watched_dirs(&mut self) -> HashSet<PathBuf> {
        let mut transitioned_dirs = HashSet::new();

        let roots: Vec<WatchRootKey> = self.active_roots.iter().cloned().collect();
        for root in &roots {
            if root.is_folder() {
                self.sync_folder_symlink_parent(root);
            }
        }

        let active_os_watches: Option<HashSet<PathBuf>> = self
            .watcher
            .watched_paths()
            .ok()
            .map(|paths| paths.into_iter().map(|wp| wp.path).collect());

        let dirs: Vec<(PathBuf, bool, Option<DirIdentity>)> = self
            .watched_dirs
            .iter()
            .filter(|(_, st)| st.refs > 0)
            .map(|(dir, st)| (dir.clone(), st.watching, st.watched_identity))
            .collect();

        for (dir, was_watching, old_id) in dirs {
            let current_id = current_dir_identity(&dir);
            match current_id {
                None => {
                    if was_watching {
                        let _ = self.watcher.unwatch(&dir);
                        transitioned_dirs.insert(dir.clone());
                    }
                    if let Some(st) = self.watched_dirs.get_mut(&dir) {
                        st.watching = false;
                        st.watched_identity = None;
                    }
                }
                Some(id) => {
                    let os_still_watching = active_os_watches
                        .as_ref()
                        .is_none_or(|set| set.contains(&dir));
                    if !was_watching || !os_still_watching || old_id != Some(id) {
                        if was_watching {
                            let _ = self.watcher.unwatch(&dir);
                        }
                        match self.watcher.watch(&dir, RecursiveMode::NonRecursive) {
                            Ok(()) => {
                                if let Some(st) = self.watched_dirs.get_mut(&dir) {
                                    st.watching = true;
                                    st.watched_identity = Some(id);
                                }
                                transitioned_dirs.insert(dir);
                            }
                            Err(err) => {
                                if let Some(st) = self.watched_dirs.get_mut(&dir) {
                                    st.watching = false;
                                    st.watched_identity = None;
                                }
                                if was_watching {
                                    transitioned_dirs.insert(dir.clone());
                                }
                                tracing::warn!(
                                    dir = %dir.display(),
                                    error = %err,
                                    "failed to attach kubeconfig directory watcher"
                                );
                            }
                        }
                    }
                }
            }
        }

        transitioned_dirs
    }

    fn add_root(&mut self, root: WatchRootKey) {
        if !self.active_roots.insert(root.clone()) {
            return;
        }
        if let Some(dir) = root.watch_dir() {
            self.retain_watch_dir(&dir);
        }
        if root.is_folder() {
            self.sync_folder_symlink_parent(&root);
        }
    }

    fn remove_root(&mut self, root: &WatchRootKey, dirty_ids: &mut BTreeSet<ClusterId>) {
        if !self.active_roots.remove(root) {
            return;
        }
        if let Some(old_parent) = self.folder_symlink_parents.remove(root) {
            self.release_watch_dir(&old_parent);
        }
        if let Some(dir) = root.watch_dir() {
            self.release_watch_dir(&dir);
        }

        // Release any symlink-target watches tracked under this root.
        let tracked_links: Vec<PathBuf> = self
            .symlink_targets
            .keys()
            .filter(|(r, _)| r == root)
            .map(|(_, lp)| lp.clone())
            .collect();
        for lp in tracked_links {
            self.update_symlink_target(root, &lp, None);
        }

        if let Some(files) = self.per_root.remove(root) {
            for (file_path, clusters) in files {
                for id in clusters.into_keys() {
                    self.detach_owner(&id, root, &file_path, dirty_ids);
                }
            }
        }
    }

    fn update_symlink_target(
        &mut self,
        root: &WatchRootKey,
        logical_path: &Path,
        new_target: Option<&Path>,
    ) {
        let key = (root.clone(), logical_path.to_path_buf());
        let current = self.symlink_targets.get(&key).map(PathBuf::as_path);
        if current == new_target {
            return;
        }

        // Retain the replacement target's parent directory BEFORE releasing the old target's
        // parent so same-parent retargets (`ext/a.yaml -> ext/b.yaml`) keep `watched_dirs[ext].refs >= 1`
        // (`1 -> 2 -> 1`, never `0`) and preserve the active kernel watch descriptor across
        // `0o311`, `0o111`, `0o000`, and `0o755`.
        let old_target = self.symlink_targets.remove(&key);

        if let Some(target) = new_target {
            let target_buf = target.to_path_buf();
            if let Some(parent) = target_buf.parent() {
                self.retain_watch_dir(parent);
            }
            self.symlink_targets.insert(key.clone(), target_buf.clone());
            self.target_to_logical
                .entry(target_buf)
                .or_default()
                .insert(key.clone());
        }

        if let Some(old_target) = old_target {
            let remove_rev = if let Some(set) = self.target_to_logical.get_mut(&old_target) {
                set.remove(&key);
                set.is_empty()
            } else {
                false
            };
            if remove_rev {
                self.target_to_logical.remove(&old_target);
            }
            if let Some(old_parent) = old_target.parent() {
                self.release_watch_dir(old_parent);
            }
        }
    }

    fn drain_pending_try_send(&self, pending_events: &mut VecDeque<SyncEvent>) -> bool {
        while let Some(ev) = pending_events.pop_front() {
            match self.event_tx.try_send(ev) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(ev)) => {
                    pending_events.push_front(ev);
                    return true;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    pending_events.clear();
                    return false;
                }
            }
        }
        true
    }

    async fn run(
        mut self,
        mut notify_rx: mpsc::Receiver<Event>,
        mut cmd_rx: mpsc::UnboundedReceiver<SyncCommand>,
    ) {
        let stop_token = self.stop_token.clone();
        let event_tx = self.event_tx.clone();
        let mut pending_events: VecDeque<SyncEvent> = VecDeque::new();

        // Initial scan of all active roots right after watchers are registered.
        let initial_events = tokio::select! {
            biased;
            _ = stop_token.cancelled() => return,
            events = self.scan_all_roots() => events,
        };
        pending_events.extend(initial_events);
        if !self.drain_pending_try_send(&mut pending_events) {
            return;
        }

        let debounce = Duration::from_millis(self.config.debounce_ms.max(10));
        let max_coalesce = debounce.saturating_mul(4).max(Duration::from_millis(400));

        let mut pending_paths: HashSet<PathBuf> = HashSet::new();
        let mut pending_full_rescan = false;
        let mut first_pending_at: Option<Instant> = None;
        let mut flush_deadline: Option<Instant> = None;

        loop {
            tokio::select! {
                biased;

                _ = stop_token.cancelled() => {
                    while let Ok(cmd) = cmd_rx.try_recv() {
                        if let SyncCommand::Stop { reply } = cmd {
                            let _ = reply.send(());
                        }
                    }
                    break;
                }

                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(SyncCommand::UpdateEntries { entries, reply }) => {
                            let events = self.apply_updated_entries(entries).await;
                            pending_events.extend(events);
                            let send_ok = self.drain_pending_try_send(&mut pending_events);
                            let _ = reply.send(Ok(()));
                            if !send_ok {
                                break;
                            }
                        }
                        Some(SyncCommand::Rescan { reply }) => {
                            pending_paths.clear();
                            pending_full_rescan = false;
                            self.notify_overflow.store(false, Ordering::Release);
                            first_pending_at = None;
                            flush_deadline = None;

                            let events = self.scan_all_roots().await;
                            pending_events.extend(events);
                            let send_ok = self.drain_pending_try_send(&mut pending_events);
                            let _ = reply.send(Ok(()));
                            if !send_ok {
                                break;
                            }
                        }
                        Some(SyncCommand::Stop { reply }) => {
                            let _ = reply.send(());
                            break;
                        }
                        None => break,
                    }
                }

                reserve_res = event_tx.reserve(), if !pending_events.is_empty() => {
                    match reserve_res {
                        Ok(permit) => {
                            if let Some(ev) = pending_events.pop_front() {
                                permit.send(ev);
                            }
                        }
                        Err(_) => break,
                    }
                }

                maybe_event = notify_rx.recv() => {
                    let Some(event) = maybe_event else {
                        break;
                    };
                    if event.need_rescan() || self.notify_overflow.swap(false, Ordering::AcqRel) {
                        pending_full_rescan = true;
                    }
                    for path in event.paths {
                        pending_paths.insert(normalize_watch_path(&path));
                    }
                    let now = Instant::now();
                    let start = *first_pending_at.get_or_insert(now);
                    let target = (now + debounce).min(start + max_coalesce);
                    flush_deadline = Some(target);
                }

                _ = async {
                    if let Some(deadline) = flush_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let overflowed = self.notify_overflow.swap(false, Ordering::AcqRel);
                    let do_full = std::mem::take(&mut pending_full_rescan) || overflowed;
                    let paths: Vec<PathBuf> = pending_paths.drain().collect();
                    first_pending_at = None;
                    flush_deadline = None;

                    let events = tokio::select! {
                        biased;
                        _ = stop_token.cancelled() => break,
                        evs = async {
                            if do_full {
                                self.scan_all_roots().await
                            } else {
                                self.handle_changed_paths(&paths).await
                            }
                        } => evs,
                    };
                    pending_events.extend(events);
                    if !self.drain_pending_try_send(&mut pending_events) {
                        break;
                    }
                }
            }
        }
    }

    /// Re-evaluate configured `sync_entries` against current filesystem metadata so newly created
    /// folder entries promote from `UserFile` -> `UserFolder` and directory-to-file replacements
    /// demote from `UserFolder` -> `UserFile`. Returns any newly added roots (sorted).
    async fn reconcile_user_roots(
        &mut self,
        dirty_ids: &mut BTreeSet<ClusterId>,
    ) -> Vec<WatchRootKey> {
        let entries = self.config.sync_entries.clone();
        let user_roots = if entries.is_empty() {
            HashSet::new()
        } else {
            tokio::task::spawn_blocking(move || Self::desired_user_roots(&entries))
                .await
                .unwrap_or_default()
        };

        let mut desired = self.desired_fixed_roots();
        desired.extend(user_roots);

        let to_remove: Vec<WatchRootKey> = self
            .active_roots
            .iter()
            .filter(|r| !desired.contains(*r))
            .cloned()
            .collect();
        let mut to_add: Vec<WatchRootKey> = desired
            .iter()
            .filter(|r| !self.active_roots.contains(*r))
            .cloned()
            .collect();
        to_add.sort();

        // Add replacement roots before removing old ones (`to_add` and `to_remove` are strictly
        // disjoint) so shared directory watches (e.g., parent dir during `UserFolder <-> UserFile`
        // flips or sibling file swaps) remain ref-counted >= 1 without dropping and re-registering
        // the active kernel watch descriptor.
        for root in &to_add {
            self.add_root(root.clone());
        }
        for root in &to_remove {
            self.remove_root(root, dirty_ids);
        }

        to_add
    }

    async fn apply_updated_entries(
        &mut self,
        entries: Vec<KubeconfigSyncEntry>,
    ) -> Vec<SyncEvent> {
        self.config.sync_entries = entries;
        let mut dirty_ids: BTreeSet<ClusterId> = BTreeSet::new();
        let to_add = self.reconcile_user_roots(&mut dirty_ids).await;
        let _ = self.sync_watched_dirs();

        if !to_add.is_empty() {
            let batch = tokio::task::spawn_blocking(move || scan_roots_blocking(&to_add))
                .await
                .unwrap_or(BatchScanOutcome {
                    folders: Vec::new(),
                    files: Vec::new(),
                });
            self.apply_batch_outcome(batch, &mut dirty_ids);
        }

        self.reconcile_dirty_ids(dirty_ids)
    }

    async fn scan_all_roots(&mut self) -> Vec<SyncEvent> {
        let mut dirty_ids: BTreeSet<ClusterId> = BTreeSet::new();
        let _ = self.reconcile_user_roots(&mut dirty_ids).await;
        let _ = self.sync_watched_dirs();

        let mut roots: Vec<WatchRootKey> = self.active_roots.iter().cloned().collect();
        roots.sort();

        let batch = tokio::task::spawn_blocking(move || scan_roots_blocking(&roots))
            .await
            .unwrap_or(BatchScanOutcome {
                folders: Vec::new(),
                files: Vec::new(),
            });

        self.apply_batch_outcome(batch, &mut dirty_ids);
        self.reconcile_dirty_ids(dirty_ids)
    }

    async fn handle_changed_paths(&mut self, paths: &[PathBuf]) -> Vec<SyncEvent> {
        let mut dirty_ids: BTreeSet<ClusterId> = BTreeSet::new();

        // Detect live UserFile <-> UserFolder flips (e.g., previously missing folder created,
        // or watched folder replaced by a regular file) and reconcile roots automatically.
        let user_root_flipped = self.active_roots.iter().any(|root| match root {
            WatchRootKey::UserFile(p) => fs::metadata(p).is_ok_and(|m| m.is_dir()),
            WatchRootKey::UserFolder(p) => !fs::metadata(p).is_ok_and(|m| m.is_dir()),
            _ => false,
        });
        let added_roots = if user_root_flipped {
            self.reconcile_user_roots(&mut dirty_ids).await
        } else {
            Vec::new()
        };

        // Re-sync directory watches in case a watched directory was deleted, recreated, renamed,
        // chmod'd, or symlink-retargeted.
        let transitioned_dirs = self.sync_watched_dirs();

        let roots: Vec<WatchRootKey> = self.active_roots.iter().cloned().collect();
        let mut folder_rescans: BTreeSet<WatchRootKey> = BTreeSet::new();
        let mut file_checks: BTreeSet<(WatchRootKey, PathBuf)> = BTreeSet::new();

        for root in added_roots {
            match root {
                WatchRootKey::InternalFolder(_)
                | WatchRootKey::DefaultKubeFolder(_)
                | WatchRootKey::UserFolder(_) => {
                    folder_rescans.insert(root);
                }
                WatchRootKey::UserFile(ref target) => {
                    let target_path = target.clone();
                    file_checks.insert((root, target_path));
                }
            }
        }

        if !transitioned_dirs.is_empty() {
            for root in &roots {
                match root {
                    WatchRootKey::InternalFolder(dir)
                    | WatchRootKey::DefaultKubeFolder(dir)
                    | WatchRootKey::UserFolder(dir) => {
                        if transitioned_dirs.contains(dir) {
                            folder_rescans.insert(root.clone());
                        }
                    }
                    WatchRootKey::UserFile(target) => {
                        if target
                            .parent()
                            .is_some_and(|p| transitioned_dirs.contains(p))
                        {
                            file_checks.insert((root.clone(), target.clone()));
                        }
                    }
                }
            }

            for (target_canon, logical_entries) in &self.target_to_logical {
                if target_canon
                    .parent()
                    .is_some_and(|p| transitioned_dirs.contains(p))
                {
                    for entry in logical_entries {
                        file_checks.insert(entry.clone());
                    }
                }
            }
        }

        for path in paths {
            for root in &roots {
                match root {
                    WatchRootKey::InternalFolder(dir)
                    | WatchRootKey::DefaultKubeFolder(dir)
                    | WatchRootKey::UserFolder(dir) => {
                        if path == dir {
                            folder_rescans.insert(root.clone());
                        } else if path.parent() == Some(dir.as_path()) {
                            file_checks.insert((root.clone(), path.clone()));
                        }
                    }
                    WatchRootKey::UserFile(target) => {
                        if path == target || target.parent() == Some(path.as_path()) {
                            file_checks.insert((root.clone(), target.clone()));
                        }
                    }
                }
            }

            // Map events on canonical symlink targets (or their parent dirs) back to every
            // logical root watching a symlink pointing to that target.
            if let Some(logical_entries) = self.target_to_logical.get(path) {
                for entry in logical_entries {
                    file_checks.insert(entry.clone());
                }
            }
            if let Ok(canon) = fs::canonicalize(path)
                && canon != *path
                && let Some(logical_entries) = self.target_to_logical.get(&canon)
            {
                for entry in logical_entries {
                    file_checks.insert(entry.clone());
                }
            }
            for (target_canon, logical_entries) in &self.target_to_logical {
                if target_canon.parent() == Some(path.as_path()) {
                    for entry in logical_entries {
                        file_checks.insert(entry.clone());
                    }
                }
            }
        }

        // Any folder already scheduled for a full `folder_rescans` is authoritative over
        // per-file checks for that root (avoiding duplicate disk I/O and preventing stale
        // `batch.files` entries from resurrecting clusters removed when `read_dir` fails, e.g. `chmod 0o111`).
        let file_list: Vec<(WatchRootKey, PathBuf)> = file_checks
            .into_iter()
            .filter(|(root, _)| !folder_rescans.contains(root))
            .collect();
        let folder_list: Vec<WatchRootKey> = folder_rescans.into_iter().collect();

        let batch = tokio::task::spawn_blocking(move || {
            let mut out = scan_roots_blocking(&folder_list);
            let mut folder_readable_cache: HashMap<WatchRootKey, bool> = HashMap::new();
            for (root, file_path) in file_list {
                let readable = match &root {
                    WatchRootKey::InternalFolder(dir)
                    | WatchRootKey::DefaultKubeFolder(dir)
                    | WatchRootKey::UserFolder(dir) => *folder_readable_cache
                        .entry(root.clone())
                        .or_insert_with(|| fs::read_dir(dir).is_ok()),
                    WatchRootKey::UserFile(_) => true,
                };
                if readable {
                    out.files.push(evaluate_root_file_blocking(&root, &file_path));
                } else {
                    out.files.push(FileEvalOutcome {
                        root,
                        logical_path: file_path,
                        symlink_target: None,
                        specs: HashMap::new(),
                    });
                }
            }
            out
        })
        .await
        .unwrap_or(BatchScanOutcome {
            folders: Vec::new(),
            files: Vec::new(),
        });

        self.apply_batch_outcome(batch, &mut dirty_ids);
        self.reconcile_dirty_ids(dirty_ids)
    }

    fn apply_batch_outcome(
        &mut self,
        batch: BatchScanOutcome,
        dirty_ids: &mut BTreeSet<ClusterId>,
    ) {
        // Retain all incoming symlink-target parent directories BEFORE releasing any stale/None
        // symlink targets across the entire batch (`batch.folders` + `batch.files`) so symlink
        // renames in any lexicographical order (`mv a_link z_link` / `mv z_link a_link`),
        // same-parent retargets, cross-file swaps, and folder rescans keep `refs >= 1` and
        // never destroy active kernel watch descriptors on `0o311`/`0o111`/`0o000` dirs.
        let mut incoming_parents: Vec<PathBuf> = Vec::new();
        for folder in &batch.folders {
            for file_outcome in &folder.files {
                if let Some(parent) = file_outcome
                    .symlink_target
                    .as_deref()
                    .and_then(Path::parent)
                {
                    incoming_parents.push(parent.to_path_buf());
                }
            }
        }
        for file_outcome in &batch.files {
            if let Some(parent) = file_outcome
                .symlink_target
                .as_deref()
                .and_then(Path::parent)
            {
                incoming_parents.push(parent.to_path_buf());
            }
        }
        for parent in &incoming_parents {
            self.retain_watch_dir(parent);
        }

        // Phase 1: apply all `Some(target)` symlink registrations first.
        for folder in &batch.folders {
            for file_outcome in &folder.files {
                if let Some(target) = file_outcome.symlink_target.as_deref() {
                    self.update_symlink_target(
                        &file_outcome.root,
                        &file_outcome.logical_path,
                        Some(target),
                    );
                }
            }
        }
        for file_outcome in &batch.files {
            if let Some(target) = file_outcome.symlink_target.as_deref() {
                self.update_symlink_target(
                    &file_outcome.root,
                    &file_outcome.logical_path,
                    Some(target),
                );
            }
        }

        // Phase 2: release stale/None symlink targets and apply file specs.
        for folder in batch.folders {
            let stale_files: Vec<PathBuf> = self
                .per_root
                .get(&folder.root)
                .map(|m| {
                    m.keys()
                        .filter(|p| !folder.present_files.contains(*p))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();

            for stale in stale_files {
                self.update_symlink_target(&folder.root, &stale, None);
                self.apply_file_specs(&folder.root, &stale, HashMap::new(), dirty_ids);
            }

            // Also clean up any symlink targets for files no longer present in the folder.
            let stale_links: Vec<PathBuf> = self
                .symlink_targets
                .keys()
                .filter(|(r, lp)| r == &folder.root && !folder.present_files.contains(lp))
                .map(|(_, lp)| lp.clone())
                .collect();
            for stale_link in stale_links {
                self.update_symlink_target(&folder.root, &stale_link, None);
            }

            for file_outcome in folder.files {
                if file_outcome.symlink_target.is_none() {
                    self.update_symlink_target(
                        &file_outcome.root,
                        &file_outcome.logical_path,
                        None,
                    );
                }
                self.apply_file_specs(
                    &file_outcome.root,
                    &file_outcome.logical_path,
                    file_outcome.specs,
                    dirty_ids,
                );
            }
        }

        for file_outcome in batch.files {
            if file_outcome.symlink_target.is_none() {
                self.update_symlink_target(
                    &file_outcome.root,
                    &file_outcome.logical_path,
                    None,
                );
            }
            self.apply_file_specs(
                &file_outcome.root,
                &file_outcome.logical_path,
                file_outcome.specs,
                dirty_ids,
            );
        }

        for parent in incoming_parents {
            self.release_watch_dir(&parent);
        }
    }

    fn apply_file_specs(
        &mut self,
        root: &WatchRootKey,
        file_path: &Path,
        new_specs: HashMap<ClusterId, ClusterSpec>,
        dirty_ids: &mut BTreeSet<ClusterId>,
    ) {
        let old_specs = self
            .per_root
            .get_mut(root)
            .and_then(|files| files.remove(file_path))
            .unwrap_or_default();

        if !new_specs.is_empty() {
            self.per_root
                .entry(root.clone())
                .or_default()
                .insert(file_path.to_path_buf(), new_specs.clone());
        } else if let Some(files) = self.per_root.get(root)
            && files.is_empty()
        {
            self.per_root.remove(root);
        }

        // Detach ownership for any context removed from this `(root, file_path)`.
        for old_id in old_specs.keys() {
            if !new_specs.contains_key(old_id) {
                self.detach_owner(old_id, root, file_path, dirty_ids);
            }
        }

        // Register/update ownership for all current contexts in this `(root, file_path)`.
        for id in new_specs.into_keys() {
            self.owners
                .entry(id.clone())
                .or_default()
                .insert((root.clone(), file_path.to_path_buf()));
            dirty_ids.insert(id);
        }
    }

    fn detach_owner(
        &mut self,
        id: &ClusterId,
        root: &WatchRootKey,
        file_path: &Path,
        dirty_ids: &mut BTreeSet<ClusterId>,
    ) {
        let owner_key = (root.clone(), file_path.to_path_buf());
        let became_empty = if let Some(owner_set) = self.owners.get_mut(id) {
            owner_set.remove(&owner_key);
            owner_set.is_empty()
        } else {
            false
        };
        if became_empty {
            self.owners.remove(id);
        }
        dirty_ids.insert(id.clone());
    }

    fn reconcile_dirty_ids(&mut self, dirty_ids: BTreeSet<ClusterId>) -> Vec<SyncEvent> {
        let mut events = Vec::new();
        for id in dirty_ids {
            if let Some(effective) = self.compute_effective_spec(&id) {
                if self.emitted.get(&id) != Some(&effective) {
                    self.emitted.insert(id, effective.clone());
                    events.push(SyncEvent::Upsert(effective));
                }
            } else if self.emitted.remove(&id).is_some() {
                events.push(SyncEvent::Remove(id));
            }
        }
        events
    }

    fn compute_effective_spec(&self, id: &ClusterId) -> Option<ClusterSpec> {
        let owner_set = self.owners.get(id)?;
        let any_internal = owner_set.iter().any(|(root, _)| root.is_internal());

        // Deterministically pick the highest-priority owner (`InternalFolder` < `DefaultKubeFolder`
        // < `UserFolder` < `UserFile`, breaking ties lexicographically by path).
        let (_, winning_spec) = owner_set
            .iter()
            .filter_map(|key @ (root, file_path)| {
                let spec = self
                    .per_root
                    .get(root)
                    .and_then(|files| files.get(file_path))
                    .and_then(|clusters| clusters.get(id))?;
                Some((key, spec))
            })
            .min_by(|(a, _), (b, _)| a.cmp(b))?;

        let mut spec = winning_spec.clone();
        spec.is_internal = any_internal;
        spec.file_label = if any_internal {
            None
        } else {
            Some(replace_home_with_tilde(&spec.kubeconfig_path))
        };
        Some(spec)
    }
}

fn scan_roots_blocking(roots: &[WatchRootKey]) -> BatchScanOutcome {
    let mut folders = Vec::new();
    let mut files = Vec::new();

    for root in roots {
        match root {
            WatchRootKey::InternalFolder(dir)
            | WatchRootKey::DefaultKubeFolder(dir)
            | WatchRootKey::UserFolder(dir) => {
                let mut present_files: HashSet<PathBuf> = HashSet::new();
                if let Ok(read_dir) = fs::read_dir(dir) {
                    for entry in read_dir.flatten() {
                        let path = normalize_watch_path(&entry.path());
                        if is_ignored_folder_path(&path) {
                            continue;
                        }
                        let include = match fs::metadata(&path) {
                            Ok(m) => m.is_file(),
                            // Track dangling symlinks inside watched folders so their target
                            // parent directory stays watched across `start()` and `rescan()`.
                            Err(_) => fs::symlink_metadata(&path)
                                .is_ok_and(|m| m.file_type().is_symlink()),
                        };
                        if include {
                            present_files.insert(path);
                        }
                    }
                }

                let mut sorted_files: Vec<PathBuf> = present_files.iter().cloned().collect();
                sorted_files.sort();
                let evals: Vec<FileEvalOutcome> = sorted_files
                    .iter()
                    .map(|file| evaluate_root_file_blocking(root, file))
                    .collect();

                folders.push(FolderScanOutcome {
                    root: root.clone(),
                    present_files,
                    files: evals,
                });
            }
            WatchRootKey::UserFile(file) => {
                files.push(evaluate_root_file_blocking(root, file));
            }
        }
    }

    BatchScanOutcome { folders, files }
}

fn evaluate_root_file_blocking(root: &WatchRootKey, logical_path: &Path) -> FileEvalOutcome {
    if root.is_folder() && is_ignored_folder_path(logical_path) {
        return FileEvalOutcome {
            root: root.clone(),
            logical_path: logical_path.to_path_buf(),
            symlink_target: None,
            specs: HashMap::new(),
        };
    }

    let symlink_target = resolve_symlink_target_path(logical_path);
    let canonical_path =
        fs::canonicalize(logical_path).unwrap_or_else(|_| normalize_watch_path(logical_path));

    let specs = match read_kubeconfig_bounded(logical_path, root.max_file_bytes()) {
        Some(yaml) => {
            match split_kubeconfig_with_internal(&canonical_path, &yaml, root.is_internal()) {
                Ok(items) => items
                    .into_iter()
                    .map(|item| (item.spec.id.clone(), item.spec))
                    .collect(),
                Err(err) => {
                    tracing::debug!(
                        path = %logical_path.display(),
                        error = %err,
                        "skipping invalid kubeconfig file"
                    );
                    HashMap::new()
                }
            }
        }
        None => HashMap::new(),
    };

    FileEvalOutcome {
        root: root.clone(),
        logical_path: logical_path.to_path_buf(),
        symlink_target,
        specs,
    }
}

/// If `logical_path` resolves (via leaf symlink or symlinked parent directory) to a different
/// canonical target file path, returns that target path so its parent directory can be watched.
///
/// Rejects non-file targets (directories, FIFOs, sockets), explicit directory targets (trailing
/// path separator, `.`, `..`, root), and symlink cycles (`>= MAX_SYMLINK_HOPS`) so unrelated
/// parent directories never leak kernel watches.
fn resolve_symlink_target_path(logical_path: &Path) -> Option<PathBuf> {
    if let Ok(meta) = fs::metadata(logical_path) {
        if !meta.is_file() {
            return None;
        }
        let canon = fs::canonicalize(logical_path).ok()?;
        return (canon != logical_path).then_some(canon);
    }

    // Dangling or inaccessible symlink fallback: follow the symlink chain (bounded by
    // MAX_SYMLINK_HOPS and cycle detection so symlink loops return None without leaking
    // watches) to its final leaf target so recreating or restoring permissions triggers live
    // updates even across multi-hop symlink chains.
    let mut current = logical_path.to_path_buf();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut followed = false;

    for _ in 0..MAX_SYMLINK_HOPS {
        if !visited.insert(current.clone()) {
            return None;
        }
        let Ok(raw_target) = fs::read_link(&current) else {
            break;
        };
        let encoded = raw_target.as_os_str().as_encoded_bytes();
        let ends_with_sep =
            encoded.ends_with(b"/") || (cfg!(windows) && encoded.ends_with(b"\\"));
        // Rust's `Path::components()` silently strips non-leading `.` segments (`../ext/dir/.` and
        // ENOTDIR `../ext/real.yaml/.`), so check raw encoded trailing `.` segments explicitly.
        let ends_with_cur_dir = encoded == b"."
            || encoded.ends_with(b"/.")
            || (cfg!(windows) && encoded.ends_with(b"\\."));
        if encoded.is_empty()
            || ends_with_sep
            || ends_with_cur_dir
            || matches!(
                raw_target.components().next_back(),
                Some(
                    Component::CurDir
                        | Component::ParentDir
                        | Component::RootDir
                        | Component::Prefix(_)
                )
            )
        {
            return None;
        }
        followed = true;
        let joined = if raw_target.is_relative() {
            // Resolve `current.parent()` canonically before joining `raw_target` so `..`
            // components obey POSIX symlink-directory semantics even when the target's
            // parent directory does not yet exist or is `chmod 0o000`.
            current
                .parent()
                .map(|p| canonicalize_or_normalize_abs(p).join(&raw_target))
                .unwrap_or(raw_target)
        } else {
            raw_target
        };
        current = if let Some(parent) = joined.parent()
            && let Some(fname) = joined.file_name()
        {
            canonicalize_or_normalize_abs(parent).join(fname)
        } else {
            normalize_watch_path(&joined)
        };
    }

    if !followed || fs::read_link(&current).is_ok() {
        return None;
    }
    if fs::metadata(&current).is_ok_and(|m| !m.is_file()) {
        return None;
    }
    if current
        .parent()
        .is_some_and(|p| fs::metadata(p).is_ok_and(|m| !m.is_dir()))
    {
        return None;
    }
    (current != logical_path).then_some(current)
}

fn expand_tilde(raw: &str) -> PathBuf {
    let home = || {
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .or_else(|| default_kube_dir().and_then(|p| p.parent().map(Path::to_path_buf)))
    };

    if raw == "~" {
        if let Some(h) = home() {
            return h;
        }
    } else if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(h) = home()
    {
        return h.join(rest);
    }

    PathBuf::from(raw)
}

fn normalize_watch_path(path: &Path) -> PathBuf {
    absolutize_dir(path)
}

fn is_ignored_folder_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    name.ends_with(".lock")
        || name.ends_with(".swp")
        || name == ".DS_Store"
        || name.starts_with(".tmp")
}

/// TOCTOU-safe bounded UTF-8 file reader.
///
/// Rejects directories, non-files, files with length `>= max_bytes`, and invalid UTF-8 bytes.
fn read_kubeconfig_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() >= max_bytes {
        return None;
    }

    let file = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 >= max_bytes {
        return None;
    }

    let text = std::str::from_utf8(&buf).ok()?;
    Some(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_folder_filenames_match_upstream_rules() {
        assert!(is_ignored_folder_path(Path::new("/tmp/.kube/config.lock")));
        assert!(is_ignored_folder_path(Path::new("/tmp/.kube/.config.swp")));
        assert!(is_ignored_folder_path(Path::new("/tmp/.kube/.DS_Store")));
        assert!(is_ignored_folder_path(Path::new("/tmp/.kube/.tmp-kh-123")));
        assert!(!is_ignored_folder_path(Path::new("/tmp/.kube/config")));
        assert!(!is_ignored_folder_path(Path::new("/tmp/.kube/dev.yaml")));
    }

    #[test]
    fn tilde_expansion_handles_bare_and_subpath() {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            assert_eq!(expand_tilde("~"), home);
            assert_eq!(expand_tilde("~/.kube/config"), home.join(".kube/config"));
            assert_eq!(
                expand_tilde("~other/config"),
                PathBuf::from("~other/config")
            );
        }
    }

    #[test]
    fn sync_watched_dirs_reports_only_real_transitions() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let base = std::env::temp_dir().join(format!(
            "kh-sync-unit-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let cfg_dir = base.join("cfg");
        let internal_dir = cfg_dir.join(KUBECONFIGS_DIR_NAME);
        let watched = base.join("watched");
        fs::create_dir_all(&internal_dir).unwrap();
        fs::create_dir_all(&watched).unwrap();
        let _guard = TempDirGuard(base);

        let watcher = RecommendedWatcher::new(|_| {}, NotifyConfig::default()).unwrap();
        let (event_tx, _event_rx) = mpsc::channel(8);
        let mut cfg = KubeconfigSyncConfig::new(&cfg_dir);
        cfg.disable_default_kube_sync = true;

        let mut worker = SyncWorker::new(
            cfg,
            normalize_watch_path(&internal_dir),
            watcher,
            event_tx,
            CancellationToken::new(),
            Arc::new(AtomicBool::new(false)),
        );
        worker.configure_initial_roots().unwrap();

        let watched_norm = normalize_watch_path(&watched);
        worker.add_root(WatchRootKey::UserFolder(watched_norm.clone()));

        // Steady state: zero transitions -> no spurious rescans.
        assert!(worker.sync_watched_dirs().is_empty());

        // Detach transition (true -> false).
        fs::remove_dir(&watched).unwrap();
        let detached = worker.sync_watched_dirs();
        assert_eq!(detached, HashSet::from([watched_norm.clone()]));

        // Persistently missing (false -> false): zero transitions.
        assert!(worker.sync_watched_dirs().is_empty());

        // Re-attach transition (false -> true).
        fs::create_dir(&watched).unwrap();
        let attached = worker.sync_watched_dirs();
        assert_eq!(attached, HashSet::from([watched_norm]));

        // Back in steady state: zero transitions.
        assert!(worker.sync_watched_dirs().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_symlink_target_path_rejects_nonfiles_and_cycles_and_follows_multihop() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::process::Command;

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        struct PermGuard(PathBuf);
        impl Drop for PermGuard {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
        }

        let base = std::env::temp_dir().join(format!(
            "kh-sync-sym-unit-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let watched = base.join("watched");
        let mid = base.join("mid");
        let ext = base.join("ext");
        let ext_dir = ext.join("cache_dir");
        let ext_loop = base.join("ext_loop");
        fs::create_dir_all(&watched).unwrap();
        fs::create_dir_all(&mid).unwrap();
        fs::create_dir_all(&ext_dir).unwrap();
        fs::create_dir_all(&ext_loop).unwrap();
        let _guard = TempDirGuard(base.clone());

        // 1. Directory symlink -> None
        let dir_link = watched.join("cache");
        symlink(&ext_dir, &dir_link).unwrap();
        assert_eq!(resolve_symlink_target_path(&dir_link), None);

        // 2. FIFO symlink -> None
        let fifo_path = ext.join("pipe.fifo");
        let status = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed");
        let fifo_link = watched.join("fifo_link");
        symlink(&fifo_path, &fifo_link).unwrap();
        assert_eq!(resolve_symlink_target_path(&fifo_link), None);

        // 3. Cross-directory symlink cycle & self-loop -> None
        let cycle_a = watched.join("cycle_a");
        let cycle_b = ext_loop.join("cycle_b");
        symlink(&cycle_b, &cycle_a).unwrap();
        symlink(&cycle_a, &cycle_b).unwrap();
        assert_eq!(resolve_symlink_target_path(&cycle_a), None);

        let self_loop = watched.join("self_loop");
        symlink("self_loop", &self_loop).unwrap();
        assert_eq!(resolve_symlink_target_path(&self_loop), None);

        // 4. Dangling explicit directory symlinks (trailing `/`, `..`, `/.`, `/./.`, 2-hop `/.`,
        //    and ENOTDIR `real.yaml/.`) -> None
        let trailing_slash = watched.join("dangling_dir_slash");
        symlink("../nonexistent_dir/", &trailing_slash).unwrap();
        assert_eq!(resolve_symlink_target_path(&trailing_slash), None);

        let dotdot_link = watched.join("dangling_dotdot");
        symlink("../nonexistent_dir/..", &dotdot_link).unwrap();
        assert_eq!(resolve_symlink_target_path(&dotdot_link), None);

        let trailing_dot = watched.join("dangling_dot");
        symlink("../ext/missing_dir/.", &trailing_dot).unwrap();
        assert_eq!(resolve_symlink_target_path(&trailing_dot), None);

        let double_dot = watched.join("dangling_dot_dot");
        symlink("../ext/missing/./.", &double_dot).unwrap();
        assert_eq!(resolve_symlink_target_path(&double_dot), None);

        let twohop_dot_mid = mid.join("hop_dot");
        let twohop_dot_watch = watched.join("watch_hop_dot");
        symlink("../ext/missing/.", &twohop_dot_mid).unwrap();
        symlink("../mid/hop_dot", &twohop_dot_watch).unwrap();
        assert_eq!(resolve_symlink_target_path(&twohop_dot_watch), None);

        let real_enotdir_file = ext.join("real_enotdir.yaml");
        fs::write(&real_enotdir_file, "placeholder").unwrap();
        let enotdir_dot = watched.join("enotdir_file_dot");
        symlink("../ext/real_enotdir.yaml/.", &enotdir_dot).unwrap();
        assert_eq!(resolve_symlink_target_path(&enotdir_dot), None);

        // 5. Target file replaced with a directory -> transitions from Some(file) to None
        let target_file = ext.join("target.yaml");
        fs::write(&target_file, "placeholder").unwrap();
        let file_link = watched.join("file_link");
        symlink(&target_file, &file_link).unwrap();
        assert_eq!(
            resolve_symlink_target_path(&file_link),
            Some(fs::canonicalize(&target_file).unwrap())
        );
        fs::remove_file(&target_file).unwrap();
        fs::create_dir(&target_file).unwrap();
        assert_eq!(resolve_symlink_target_path(&file_link), None);
        fs::remove_dir(&target_file).unwrap();

        // 6. 2-hop file symlink (`watched/hop1 -> mid/hop2 -> ext/twohop.yaml`):
        //    resolves to `ext/twohop.yaml` when live, dangling, AND when `ext` is `chmod 0o000`!
        let twohop_target = ext.join("twohop.yaml");
        let mid_hop = mid.join("hop2");
        let watched_hop = watched.join("hop1");
        symlink("../ext/twohop.yaml", &mid_hop).unwrap();
        symlink("../mid/hop2", &watched_hop).unwrap();
        let expected_twohop = fs::canonicalize(&ext).unwrap().join("twohop.yaml");
        // Dangling
        assert_eq!(
            resolve_symlink_target_path(&watched_hop),
            Some(expected_twohop.clone())
        );
        // Existing file
        fs::write(&twohop_target, "ok").unwrap();
        assert_eq!(
            resolve_symlink_target_path(&watched_hop),
            Some(expected_twohop.clone())
        );
        // Target parent `chmod 0o000`
        {
            let _perm = PermGuard(ext.clone());
            fs::set_permissions(&ext, fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(
                resolve_symlink_target_path(&watched_hop),
                Some(expected_twohop.clone())
            );
        }

        // 7. POSIX `..` semantics inside a symlinked directory when target dir is missing or `0o000`
        let deep_ab = base.join("deep/a/b");
        let deep_ext = base.join("deep/ext");
        fs::create_dir_all(&deep_ab).unwrap();
        fs::create_dir_all(&deep_ext).unwrap();
        let sym_sub = watched.join("sub");
        symlink(&deep_ab, &sym_sub).unwrap();
        let deep_link = deep_ab.join("d05_link");
        symlink("../../ext/missing.yaml", &deep_link).unwrap();
        let logical_d05 = sym_sub.join("d05_link");
        let expected_d05 = fs::canonicalize(&deep_ext).unwrap().join("missing.yaml");
        assert_eq!(
            resolve_symlink_target_path(&logical_d05),
            Some(expected_d05.clone())
        );
        {
            let _perm = PermGuard(deep_ext.clone());
            fs::set_permissions(&deep_ext, fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(resolve_symlink_target_path(&logical_d05), Some(expected_d05));
        }

        // 8. Chain exceeding MAX_SYMLINK_HOPS (41 hops) returns None without leaking
        let chain_dir = base.join("chain");
        fs::create_dir_all(&chain_dir).unwrap();
        for i in 0..=MAX_SYMLINK_HOPS {
            symlink(
                chain_dir.join(format!("l{}", i + 1)),
                chain_dir.join(format!("l{i}")),
            )
            .unwrap();
        }
        assert_eq!(resolve_symlink_target_path(&chain_dir.join("l0")), None);
    }
}
