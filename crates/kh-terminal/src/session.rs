//! Live `portable-pty` terminal session with deadlock-free bounded event streaming,
//! guaranteed child kill/reap, exit-code auto-close semantics, and restart (Feature F17.1).

use std::collections::{BTreeMap, VecDeque};
#[cfg(unix)]
use std::collections::BTreeSet;
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(unix)]
use filedescriptor::{
    AsRawSocketDescriptor, Error as FdError, FileDescriptor, POLLERR, POLLHUP, POLLIN, POLLOUT,
    Pipe, poll as fd_poll, pollfd,
};
use kh_core::theme::AnsiPalette;
use parking_lot::{Condvar, Mutex};
use portable_pty::{Child, CommandBuilder, ExitStatus, MasterPty, PtySize, native_pty_system};
use tokio::sync::mpsc;

use crate::env::{
    PreparedShellInit, TempInitDir, TerminalEnvConfig, build_terminal_env,
    collect_prepend_path_dirs, merge_no_proxy_from_env, prepare_shell_init, resolve_shell,
    resolve_shell_with_env, resolve_terminal_cwd, resolve_terminal_cwd_with_env,
};
use crate::error::TerminalError;
use crate::grid::{DEFAULT_SCROLLBACK_LEN, MAX_SCROLLBACK_LEN, TerminalGrid, TerminalGridSnapshot};
use crate::node_shell::{NodeShellConfig, NodeShellPodBackend, NodeShellSession};
use crate::pod_exec::{
    PodAttachConfig, PodExecConfig, build_pod_attach_command_with_tty, build_pod_exec_command,
};

/// Delay (seconds) before the UI auto-closes a terminal tab that exited with a non-zero status.
pub const AUTO_CLOSE_NONZERO_SECS: u64 = 15;

/// Verbatim message printed into the terminal grid when the process exits with a non-zero status
/// (matches upstream OpenLens `shell-session.ts` / Survey 2 EC#18).
pub const AUTO_CLOSE_MESSAGE: &str = "Terminal will auto-close in 15 seconds ...";

/// Default initial PTY column count (`80`).
pub const DEFAULT_TERMINAL_COLS: u16 = 80;

/// Default initial PTY row count (`30`).
pub const DEFAULT_TERMINAL_ROWS: u16 = 30;

/// Bounded capacity for the PTY-to-consumer `tokio::sync::mpsc` event channel.
pub const TERMINAL_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Maximum queued bytes in the bounded PTY writer queue before `write_input` applies backpressure.
const PTY_WRITER_QUEUE_CAPACITY: usize = 16 * 1024;

/// Maximum chunk size drained per write cycle by the dedicated PTY writer thread
/// (non-blocking writes on Unix; `write_all` on blocking fallback).
const PTY_WRITER_CHUNK_SIZE: usize = 4 * 1024;

/// Bounded grace window waiting for the PTY writer thread to exit cleanly during `close()`.
///
/// On Unix, non-blocking I/O + wake pipe exits in `< 1 ms`; `500 ms` eliminates CI jitter false
/// timeouts while remaining strictly bounded for non-Unix blocking fallback.
const PTY_WRITER_JOIN_TIMEOUT: Duration = Duration::from_millis(500);

/// Events streamed from a live [`TerminalSession`] over a bounded `tokio::sync::mpsc::Receiver`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalEvent {
    /// Raw bytes read from the PTY (also already processed into the session's bounded [`TerminalGrid`]).
    Output(Vec<u8>),
    /// The underlying PTY process exited.
    ///
    /// - Exit code `0` produces `code: Some(0), auto_close_after_secs: None` with no countdown banner.
    /// - Non-zero exit or signal termination (`code: None`) writes [`AUTO_CLOSE_MESSAGE`] into the
    ///   grid/output and emits `auto_close_after_secs: Some(AUTO_CLOSE_NONZERO_SECS)`.
    Exited {
        /// Numeric exit status, or `None` if terminated by a signal.
        code: Option<i32>,
        /// Auto-close countdown duration in seconds (`None` on exit `0`, `Some(15)` on non-zero/signal).
        auto_close_after_secs: Option<u64>,
    },
    /// PTY I/O or process monitoring error.
    Error(String),
}

/// Configuration for spawning a local/cluster PTY [`TerminalSession`].
#[derive(Debug, Clone)]
pub struct TerminalSpawnConfig {
    /// Initial PTY columns (defaults to `80`).
    pub cols: u16,
    /// Initial PTY rows (defaults to `30`).
    pub rows: u16,
    /// Scrollback line cap (clamped to [`MAX_SCROLLBACK_LEN`] = `5,000`).
    pub scrollback_len: usize,
    /// Optional isolated cluster temporary `KUBECONFIG` path.
    pub kubeconfig_path: Option<PathBuf>,
    /// Optional directory containing the version-matched `kubectl` binary (prepended to `PATH`).
    pub kubectl_dir: Option<PathBuf>,
    /// Optional directory containing the `helm` binary (prepended to `PATH`).
    pub helm_dir: Option<PathBuf>,
    /// Additional directories to prepend to `PATH`.
    pub extra_path_dirs: Vec<PathBuf>,
    /// Optional HTTPS proxy URL (`HTTPS_PROXY`).
    pub https_proxy: Option<String>,
    /// Optional configured working directory (`terminal_cwd`; supports `~` expansion + fallback).
    pub cwd: Option<String>,
    /// Optional explicit shell path override (highest priority).
    pub shell_override: Option<String>,
    /// Optional user preference shell (`UserPreferences.shell`).
    pub user_shell: Option<String>,
    /// Optional `TERM_PROGRAM` override (defaults to `"KubeHorizon"`).
    pub term_program: Option<String>,
    /// Optional `TERM_PROGRAM_VERSION` override (defaults to `CRATE_VERSION`).
    pub term_program_version: Option<String>,
    /// Additional caller/extension environment overrides.
    pub extra_env: BTreeMap<String, String>,
    /// Optional injected base environment map (defaults to host `std::env::vars()`).
    pub base_env: Option<BTreeMap<String, String>>,
    /// Optional explicit executable to run instead of a login shell (used for `kubectl exec`/`attach`).
    pub custom_program: Option<PathBuf>,
    /// Arguments passed to `custom_program`.
    pub custom_args: Vec<String>,
    /// Whether to wrap login shells (`bash`/`zsh`/`fish`/`powershell`) with environment-preserving
    /// init scripts (defaults to `true` for local shells).
    pub use_shell_init_wrapper: bool,
}

impl Default for TerminalSpawnConfig {
    fn default() -> Self {
        Self {
            cols: DEFAULT_TERMINAL_COLS,
            rows: DEFAULT_TERMINAL_ROWS,
            scrollback_len: DEFAULT_SCROLLBACK_LEN,
            kubeconfig_path: None,
            kubectl_dir: None,
            helm_dir: None,
            extra_path_dirs: Vec::new(),
            https_proxy: None,
            cwd: None,
            shell_override: None,
            user_shell: None,
            term_program: None,
            term_program_version: None,
            extra_env: BTreeMap::new(),
            base_env: None,
            custom_program: None,
            custom_args: Vec::new(),
            use_shell_init_wrapper: true,
        }
    }
}

#[derive(Debug, Default)]
struct ReaperSignal {
    shutdown_requested: bool,
    /// True once `kh-pty-reader` has dropped its FDs and exited (used for joining).
    reader_exited: bool,
    /// True ONLY when the kernel reported true slave PTY EOF (`POLLHUP`, `EIO`, or `read == 0`),
    /// proving `tty->link->count` reached 0 (`TTY_OTHER_CLOSED`). Never set on forced wake!
    #[cfg(target_os = "linux")]
    pty_kernel_eof: bool,
    #[cfg(unix)]
    fg_pgid: Option<u32>,
    #[cfg(unix)]
    reader_wake_tx: Option<FileDescriptor>,
    #[cfg(target_os = "linux")]
    reaper_terminated_session: bool,
    #[cfg(target_os = "linux")]
    child_reaped_at: Option<Instant>,
    #[cfg(target_os = "linux")]
    post_reap_survivors: Vec<(u32, u64)>,
}

#[derive(Debug, Default)]
struct WriterState {
    queue: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    closed: bool,
    exited: bool,
    finished: bool,
    #[cfg(unix)]
    wake_tx: Option<FileDescriptor>,
}

enum PtyWriter {
    #[cfg(unix)]
    NonBlocking {
        fd: FileDescriptor,
        wake_rx: FileDescriptor,
    },
    Blocking(Box<dyn Write + Send>),
}

enum PtyReader {
    #[cfg(unix)]
    NonBlocking {
        fd: FileDescriptor,
        wake_rx: FileDescriptor,
    },
    Blocking(Box<dyn Read + Send>),
}

struct ReaperContext {
    grid: Arc<Mutex<TerminalGrid>>,
    closed: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    writer_state: Arc<(Mutex<WriterState>, Condvar)>,
    reaper_signal: Arc<(Mutex<ReaperSignal>, Condvar)>,
    tx: mpsc::Sender<TerminalEvent>,
    #[cfg(target_os = "linux")]
    tty_name: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    child_starttime: Option<u64>,
}

/// RAII guard ensuring a spawned PTY child is killed and reaped if setup fails before
/// the reaper thread takes ownership.
struct SpawnChildGuard {
    child: Option<Box<dyn Child + Send + Sync>>,
}

impl SpawnChildGuard {
    fn new(child: Box<dyn Child + Send + Sync>) -> Self {
        Self { child: Some(child) }
    }

    fn take(&mut self) -> Option<Box<dyn Child + Send + Sync>> {
        self.child.take()
    }
}

impl Drop for SpawnChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct TeardownCompleteGuard<'a>(&'a (Mutex<bool>, Condvar));

impl Drop for TeardownCompleteGuard<'_> {
    fn drop(&mut self) {
        let (lock, cvar) = self.0;
        let mut done = lock.lock();
        *done = true;
        cvar.notify_all();
    }
}

struct SessionRuntime {
    grid: Arc<Mutex<TerminalGrid>>,
    closed: Arc<AtomicBool>,
    #[cfg(unix)]
    reader_stop: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    writer_state: Arc<(Mutex<WriterState>, Condvar)>,
    writer_handle: Mutex<Option<JoinHandle<()>>>,
    master: Mutex<Option<Box<dyn MasterPty + Send>>>,
    child_pid: Option<u32>,
    #[cfg(target_os = "linux")]
    child_starttime: Option<u64>,
    #[cfg(target_os = "linux")]
    tty_name: Option<PathBuf>,
    reaper_signal: Arc<(Mutex<ReaperSignal>, Condvar)>,
    reaper_handle: Mutex<Option<JoinHandle<()>>>,
    reader_handle: Mutex<Option<JoinHandle<()>>>,
    teardown_done: Arc<(Mutex<bool>, Condvar)>,
    temp_init_dir: Mutex<Option<TempInitDir>>,
    init_file_path: Option<PathBuf>,
    size: Mutex<(u16, u16)>,
}

impl SessionRuntime {
    fn spawn(
        config: &TerminalSpawnConfig,
    ) -> Result<(Self, mpsc::Receiver<TerminalEvent>), TerminalError> {
        let cols = config.cols.max(1);
        let rows = config.rows.max(1);
        let scrollback_len = config.scrollback_len.min(MAX_SCROLLBACK_LEN);

        let prepend_dirs = collect_prepend_path_dirs(
            config.kubectl_dir.as_deref(),
            config.helm_dir.as_deref(),
            &config.extra_path_dirs,
        );

        let (program, args, shell_path_for_env, prepared_init): (
            String,
            Vec<String>,
            Option<String>,
            Option<PreparedShellInit>,
        ) = if let Some(custom_prog) = &config.custom_program {
            (
                custom_prog.to_string_lossy().into_owned(),
                config.custom_args.clone(),
                None,
                None,
            )
        } else {
            let (shell_path, shell_kind) = match &config.base_env {
                Some(base) => resolve_shell_with_env(
                    config.shell_override.as_deref(),
                    config.user_shell.as_deref(),
                    |key| base.get(key).cloned(),
                ),
                None => resolve_shell(
                    config.shell_override.as_deref(),
                    config.user_shell.as_deref(),
                ),
            };

            if config.use_shell_init_wrapper {
                let merged_no_proxy = merge_no_proxy_from_env(config.base_env.as_ref());
                let prepared = prepare_shell_init(
                    shell_kind,
                    &prepend_dirs,
                    config.kubeconfig_path.as_deref(),
                    &merged_no_proxy,
                )?;
                let shell_args = prepared.args.clone();
                (
                    shell_path.clone(),
                    shell_args,
                    Some(shell_path),
                    Some(prepared),
                )
            } else {
                (shell_path.clone(), Vec::new(), Some(shell_path), None)
            }
        };

        let zsh_init_dir = prepared_init.as_ref().and_then(|p| p.zsh_init_dir.clone());
        let init_file_path = prepared_init
            .as_ref()
            .and_then(|p| p.init_file_path.clone());
        let temp_init_dir = prepared_init.and_then(|p| p.temp_dir);

        let env_config = TerminalEnvConfig {
            base_env: config.base_env.clone(),
            kubeconfig_path: config.kubeconfig_path.clone(),
            kubectl_dir: config.kubectl_dir.clone(),
            helm_dir: config.helm_dir.clone(),
            extra_path_dirs: config.extra_path_dirs.clone(),
            https_proxy: config.https_proxy.clone(),
            shell_path: shell_path_for_env,
            zsh_init_dir,
            term_program: config.term_program.clone(),
            term_program_version: config.term_program_version.clone(),
            extra_env: config.extra_env.clone(),
            windows_env: None,
        };
        let sanitized_env = build_terminal_env(&env_config);

        let resolved_cwd = match &config.base_env {
            Some(base) => resolve_terminal_cwd_with_env(config.cwd.as_deref(), |key| {
                base.get(key).cloned()
            }),
            None => resolve_terminal_cwd(config.cwd.as_deref()),
        };

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|err| TerminalError::Pty(format!("failed to allocate PTY pair: {err}")))?;

        let mut cmd = CommandBuilder::new(&program);
        cmd.args(&args);
        cmd.cwd(&resolved_cwd);
        // CRITICAL: CommandBuilder::new snapshots ALL host env vars (including KUBECONFIG*);
        // clear completely and repopulate strictly from `sanitized_env`.
        cmd.env_clear();
        for (key, value) in &sanitized_env {
            cmd.env(key, value);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|err| TerminalError::Pty(format!("failed to spawn `{program}`: {err}")))?;

        // CRITICAL: Immediately drop parent slave fd so master reader receives EOF/EIO on child exit!
        drop(pair.slave);

        let child_pid = child.process_id();
        let child_guard = SpawnChildGuard::new(child);

        // Capture `child_starttime` while `child_guard` exclusively pins `child` unreaped so
        // every descendant in `session == child_pid` satisfies `stat.starttime >= child_starttime`.
        #[cfg(target_os = "linux")]
        let child_starttime = child_pid.and_then(|pid| {
            let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            parse_linux_proc_stat(pid, &raw).map(|s| s.starttime)
        });

        #[cfg(target_os = "linux")]
        let tty_name = pair.master.tty_name();

        #[cfg(unix)]
        let (reader, writer, writer_wake_tx, reader_wake_tx) =
            if let Some(raw_fd) = pair.master.as_raw_fd() {
                let mut writer_fd = FileDescriptor::dup(&raw_fd).map_err(|err| {
                    TerminalError::Pty(format!("failed to dup PTY writer fd: {err}"))
                })?;
                writer_fd.set_non_blocking(true).map_err(|err| {
                    TerminalError::Pty(format!(
                        "failed to enable non-blocking PTY master I/O: {err}"
                    ))
                })?;
                let reader_fd = FileDescriptor::dup(&raw_fd).map_err(|err| {
                    TerminalError::Pty(format!("failed to dup PTY reader fd: {err}"))
                })?;

                let mut writer_pipe = Pipe::new().map_err(|err| {
                    TerminalError::Pty(format!("failed to create writer wake pipe: {err}"))
                })?;
                let _ = writer_pipe.write.set_non_blocking(true);

                let mut reader_pipe = Pipe::new().map_err(|err| {
                    TerminalError::Pty(format!("failed to create reader wake pipe: {err}"))
                })?;
                let _ = reader_pipe.write.set_non_blocking(true);

                (
                    PtyReader::NonBlocking {
                        fd: reader_fd,
                        wake_rx: reader_pipe.read,
                    },
                    PtyWriter::NonBlocking {
                        fd: writer_fd,
                        wake_rx: writer_pipe.read,
                    },
                    Some(writer_pipe.write),
                    Some(reader_pipe.write),
                )
            } else {
                let reader = pair.master.try_clone_reader().map_err(|err| {
                    TerminalError::Pty(format!("failed to clone PTY reader: {err}"))
                })?;
                let writer = pair.master.take_writer().map_err(|err| {
                    TerminalError::Pty(format!("failed to take PTY writer: {err}"))
                })?;
                (
                    PtyReader::Blocking(reader),
                    PtyWriter::Blocking(writer),
                    None,
                    None,
                )
            };

        #[cfg(not(unix))]
        let (reader, writer) = {
            let reader = pair
                .master
                .try_clone_reader()
                .map_err(|err| TerminalError::Pty(format!("failed to clone PTY reader: {err}")))?;
            let writer = pair
                .master
                .take_writer()
                .map_err(|err| TerminalError::Pty(format!("failed to take PTY writer: {err}")))?;
            (PtyReader::Blocking(reader), PtyWriter::Blocking(writer))
        };

        let grid = Arc::new(Mutex::new(TerminalGrid::new(cols, rows, scrollback_len)));
        let closed = Arc::new(AtomicBool::new(false));
        #[cfg(unix)]
        let reader_stop = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let writer_state = Arc::new((
            Mutex::new(WriterState {
                #[cfg(unix)]
                wake_tx: writer_wake_tx,
                ..WriterState::default()
            }),
            Condvar::new(),
        ));
        let reaper_signal = Arc::new((
            Mutex::new(ReaperSignal {
                #[cfg(unix)]
                reader_wake_tx,
                ..ReaperSignal::default()
            }),
            Condvar::new(),
        ));
        let teardown_done = Arc::new((Mutex::new(false), Condvar::new()));
        let (tx, rx) = mpsc::channel(TERMINAL_EVENT_CHANNEL_CAPACITY);

        let writer_handle = spawn_writer_thread(writer, Arc::clone(&writer_state))?;

        let reader_handle = match spawn_reader_thread(
            reader,
            Arc::clone(&grid),
            Arc::clone(&closed),
            #[cfg(unix)]
            Arc::clone(&reader_stop),
            Arc::clone(&reaper_signal),
            tx.clone(),
        ) {
            Ok(handle) => handle,
            Err(err) => {
                closed.store(true, Ordering::Release);
                signal_writer_closed(&writer_state);
                #[cfg(unix)]
                signal_reader_closed(&reaper_signal, &reader_stop);
                drop(child_guard);
                drop(pair.master);
                wait_and_join_writer(&writer_state, Some(writer_handle));
                return Err(err);
            }
        };

        let reaper_ctx = ReaperContext {
            grid: Arc::clone(&grid),
            closed: Arc::clone(&closed),
            exited: Arc::clone(&exited),
            writer_state: Arc::clone(&writer_state),
            reaper_signal: Arc::clone(&reaper_signal),
            tx,
            #[cfg(target_os = "linux")]
            tty_name: tty_name.clone(),
            #[cfg(target_os = "linux")]
            child_starttime,
        };
        let reaper_handle = match spawn_reaper_thread(child_guard, reaper_ctx) {
            Ok(handle) => handle,
            Err(err) => {
                closed.store(true, Ordering::Release);
                signal_writer_closed(&writer_state);
                #[cfg(unix)]
                signal_reader_closed(&reaper_signal, &reader_stop);
                let reader_exited =
                    wait_for_reader_exit(&reaper_signal, Duration::from_millis(500));
                if reader_exited {
                    let _ = reader_handle.join();
                }
                drop(pair.master);
                wait_and_join_writer(&writer_state, Some(writer_handle));
                return Err(err);
            }
        };

        Ok((
            Self {
                grid,
                closed,
                #[cfg(unix)]
                reader_stop,
                exited,
                writer_state,
                writer_handle: Mutex::new(Some(writer_handle)),
                master: Mutex::new(Some(pair.master)),
                child_pid,
                #[cfg(target_os = "linux")]
                child_starttime,
                #[cfg(target_os = "linux")]
                tty_name,
                reaper_signal,
                reaper_handle: Mutex::new(Some(reaper_handle)),
                reader_handle: Mutex::new(Some(reader_handle)),
                teardown_done,
                temp_init_dir: Mutex::new(temp_init_dir),
                init_file_path,
                size: Mutex::new((cols, rows)),
            },
            rx,
        ))
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            // Another thread is performing or has completed teardown; block until child termination
            // and reaping finishes before returning.
            let (lock, cvar) = &*self.teardown_done;
            let mut done = lock.lock();
            while !*done {
                cvar.wait(&mut done);
            }
            return;
        }
        let _teardown_guard = TeardownCompleteGuard(&self.teardown_done);

        // 1. Immediately unblock any concurrent `write_input()` callers, wake `kh-pty-writer` via
        //    its self-pipe, and close the writer wake-pipe write-end FD.
        signal_writer_closed(&self.writer_state);

        // 2. Capture foreground PTY process group leader on Unix BEFORE dropping `master`.
        #[cfg(unix)]
        let fg_pgid = {
            let guard = self.master.lock();
            guard
                .as_ref()
                .and_then(|m| m.process_group_leader())
                .and_then(|pgid| (pgid > 1).then(|| u32::try_from(pgid).ok()).flatten())
        };

        // 3. Signal Reaper thread to terminate child + session process groups (`SIGHUP` -> `SIGKILL`)
        //    and reap `child` (Reaper is sole owner of `Child`, preventing any PID-reuse hazard).
        {
            let (lock, cvar) = &*self.reaper_signal;
            let mut sig = lock.lock();
            sig.shutdown_requested = true;
            #[cfg(unix)]
            {
                sig.fg_pgid = fg_pgid;
            }
            cvar.notify_all();
        }

        // 4. Join Reaper thread (bounded: escalates SIGHUP -> SIGKILL after 200ms and calls `wait()`).
        if let Some(handle) = self.reaper_handle.lock().take() {
            let _ = handle.join();
        }

        // 5. Post-reap orphan cleanup (Linux): if the direct child already exited and was reaped
        //    by `kh-pty-reaper` earlier while background jobs stayed alive (or held `/dev/pts/N`
        //    open or within the bounded post-reap window), verify PID-reuse immunity while
        //    `master` STILL pins `/dev/pts/N`, then terminate survivors (`SIGHUP` -> `SIGKILL`)
        //    before waiting on `kh-pty-reader`.
        #[cfg(target_os = "linux")]
        {
            let (reaper_terminated_session, pty_eof, post_reap_survivors, child_reaped_at) = {
                let (lock, _) = &*self.reaper_signal;
                let sig = lock.lock();
                (
                    sig.reaper_terminated_session,
                    sig.pty_kernel_eof,
                    sig.post_reap_survivors.clone(),
                    sig.child_reaped_at,
                )
            };
            let within_post_reap_window = is_within_post_reap_proof_window(
                self.child_starttime,
                child_reaped_at,
                !post_reap_survivors.is_empty(),
            );
            if !reaper_terminated_session
                && (!post_reap_survivors.is_empty() || !pty_eof || within_post_reap_window)
                && let Some(child_pid) = self.child_pid
            {
                let post_reap_ctx = PostReapContext {
                    child_pid,
                    child_starttime: self.child_starttime,
                    child_reaped_at,
                    tty_name: self.tty_name.as_deref(),
                    post_reap_survivors: &post_reap_survivors,
                    reaper_signal: &self.reaper_signal,
                };
                terminate_post_reap_session_members(&post_reap_ctx);
            }
        }

        // 6. Wait briefly for Reader thread to observe true kernel PTY EOF and exit.
        let mut reader_exited =
            wait_for_reader_exit(&self.reaper_signal, Duration::from_millis(200));

        // 6b. Kernel-verified safety net (Linux): while `self.master` STILL exclusively pins
        //     `/dev/pts/N`, if the kernel has NOT reported slave PTY EOF (`!pty_kernel_eof`) or
        //     `kh-pty-reader` has not exited yet, sweep all live `/dev/pts/N` FD holders (and
        //     Proof-2-verified session members) with `SIGKILL` before waking the reader and
        //     dropping `master`.
        #[cfg(target_os = "linux")]
        {
            let pty_eof = is_pty_kernel_eof(&self.reaper_signal);
            if (!reader_exited || !pty_eof)
                && let Some(tty_path) = self.tty_name.as_deref()
            {
                let signalled_any = terminate_remaining_pty_holders_safety_net(
                    self.child_pid,
                    self.child_starttime,
                    tty_path,
                    &self.reaper_signal,
                );
                if signalled_any {
                    reader_exited =
                        wait_for_reader_exit(&self.reaper_signal, Duration::from_millis(200));
                } else {
                    reader_exited = self.reaper_signal.0.lock().reader_exited;
                }
            }
        }

        // 7. Unconditionally set `reader_stop`, write & drop `reader_wake_tx` on Unix so its pipe
        //    write-end FD is always closed inside `close()` (even before `drop(session)`), and
        //    wake `kh-pty-reader` immediately if it has not observed natural EOF yet.
        #[cfg(unix)]
        {
            signal_reader_closed(&self.reaper_signal, &self.reader_stop);
            if !reader_exited {
                reader_exited =
                    wait_for_reader_exit(&self.reaper_signal, Duration::from_millis(500));
            }
        }
        #[cfg(not(unix))]
        let _ = &mut reader_exited;

        // 8. Join Reader thread once it has dropped its FDs and announced `reader_exited`.
        if let Some(handle) = self.reader_handle.lock().take()
            && reader_exited
        {
            let _ = handle.join();
        }

        // 9. Drop master PTY handle strictly AFTER post-reap `/dev/pts/N` cleanup.
        let _ = self.master.lock().take();

        // 10. Join Writer thread (already exited in `< 1 ms` on Unix via non-blocking wake pipe).
        let writer_handle = self.writer_handle.lock().take();
        wait_and_join_writer(&self.writer_state, writer_handle);

        // 11. Delete private temp shell init directory immediately.
        let _ = self.temp_init_dir.lock().take();

        // 12. Reclaim `vt100::Parser` scrollback & grid heap allocations immediately.
        self.grid.lock().reset_and_release_memory();
    }
}

#[cfg(unix)]
fn trigger_wake_pipe(wake_tx: Option<FileDescriptor>) {
    if let Some(mut tx) = wake_tx {
        // Writing 1 byte before dropping triggers BOTH POLLIN and POLLHUP across Linux `poll(2)`
        // and macOS `select(2)`. Because `wake_tx` was `.take()`n, this runs at most once and
        // immediately closes the write-end FD even if `SessionRuntime` stays alive after `close()`.
        let _ = tx.write(&[1]);
        drop(tx);
    }
}

fn signal_writer_closed(writer_state: &(Mutex<WriterState>, Condvar)) {
    #[cfg(unix)]
    let wake_tx = {
        let (lock, cvar) = writer_state;
        let mut state = lock.lock();
        state.closed = true;
        state.queue.clear();
        state.queued_bytes = 0;
        let wake = state.wake_tx.take();
        cvar.notify_all();
        wake
    };
    #[cfg(unix)]
    trigger_wake_pipe(wake_tx);

    #[cfg(not(unix))]
    {
        let (lock, cvar) = writer_state;
        let mut state = lock.lock();
        state.closed = true;
        state.queue.clear();
        state.queued_bytes = 0;
        cvar.notify_all();
    }
}

fn signal_writer_exited(writer_state: &(Mutex<WriterState>, Condvar)) {
    #[cfg(unix)]
    let wake_tx = {
        let (lock, cvar) = writer_state;
        let mut state = lock.lock();
        state.exited = true;
        state.queue.clear();
        state.queued_bytes = 0;
        let wake = state.wake_tx.take();
        cvar.notify_all();
        wake
    };
    #[cfg(unix)]
    trigger_wake_pipe(wake_tx);

    #[cfg(not(unix))]
    {
        let (lock, cvar) = writer_state;
        let mut state = lock.lock();
        state.exited = true;
        state.queue.clear();
        state.queued_bytes = 0;
        cvar.notify_all();
    }
}

#[cfg(unix)]
fn signal_reader_closed(
    reaper_signal: &(Mutex<ReaperSignal>, Condvar),
    reader_stop: &AtomicBool,
) {
    reader_stop.store(true, Ordering::Release);
    let wake_tx = {
        let (lock, cvar) = reaper_signal;
        let mut sig = lock.lock();
        let wake = sig.reader_wake_tx.take();
        cvar.notify_all();
        wake
    };
    trigger_wake_pipe(wake_tx);
}

#[cfg(unix)]
fn poll_retry_eintr(
    pollfds: &mut [pollfd],
    timeout: Option<Duration>,
) -> filedescriptor::Result<usize> {
    loop {
        match fd_poll(pollfds, timeout) {
            Err(FdError::Poll(ref err) | FdError::Io(ref err))
                if err.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            other => return other,
        }
    }
}

#[cfg(unix)]
fn write_chunk_nonblocking(
    fd: &mut FileDescriptor,
    wake_rx: &FileDescriptor,
    chunk: &[u8],
    writer_state: &(Mutex<WriterState>, Condvar),
) -> bool {
    let mut offset = 0usize;
    let mut consecutive_would_block = 0u32;

    while offset < chunk.len() {
        {
            let state = writer_state.0.lock();
            if state.closed || state.exited {
                return false;
            }
        }
        match fd.write(&chunk[offset..]) {
            Ok(0) => return false,
            Ok(n) => {
                offset += n;
                consecutive_would_block = 0;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                consecutive_would_block = consecutive_would_block.saturating_add(1);
                if consecutive_would_block > 1 {
                    // Guard against hypothetical spurious POLLOUT spin while waking instantly on close/exit.
                    let (lock, cvar) = writer_state;
                    let mut state = lock.lock();
                    if state.closed || state.exited {
                        return false;
                    }
                    cvar.wait_for(&mut state, Duration::from_millis(1));
                    if state.closed || state.exited {
                        return false;
                    }
                }
                let mut pollfds = [
                    pollfd {
                        fd: fd.as_socket_descriptor(),
                        events: POLLOUT,
                        revents: 0,
                    },
                    pollfd {
                        fd: wake_rx.as_socket_descriptor(),
                        events: POLLIN,
                        revents: 0,
                    },
                ];
                match poll_retry_eintr(&mut pollfds, None) {
                    Ok(0) => continue,
                    Ok(_) => {
                        if pollfds[1].revents != 0 {
                            return false;
                        }
                        let revents = pollfds[0].revents;
                        if revents & (POLLHUP | POLLERR) != 0
                            || (revents != 0 && revents & POLLOUT == 0)
                        {
                            return false;
                        }
                    }
                    Err(_) => return false,
                }
            }
            Err(_) => return false,
        }
    }
    true
}

fn wait_and_join_writer(
    writer_state: &(Mutex<WriterState>, Condvar),
    writer_handle: Option<JoinHandle<()>>,
) {
    let Some(handle) = writer_handle else {
        return;
    };
    let finished = {
        let (lock, cvar) = writer_state;
        let mut state = lock.lock();
        let deadline = Instant::now() + PTY_WRITER_JOIN_TIMEOUT;
        while !state.finished {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            cvar.wait_for(&mut state, deadline.saturating_duration_since(now));
        }
        state.finished
    };
    if finished {
        let _ = handle.join();
    }
}

fn wait_for_reader_exit(reaper_signal: &(Mutex<ReaperSignal>, Condvar), timeout: Duration) -> bool {
    let (lock, cvar) = reaper_signal;
    let mut sig = lock.lock();
    let deadline = Instant::now() + timeout;
    while !sig.reader_exited {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        cvar.wait_for(&mut sig, deadline.saturating_duration_since(now));
    }
    sig.reader_exited
}

fn spawn_writer_thread(
    mut writer: PtyWriter,
    writer_state: Arc<(Mutex<WriterState>, Condvar)>,
) -> Result<JoinHandle<()>, TerminalError> {
    thread::Builder::new()
        .name("kh-pty-writer".to_string())
        .spawn(move || {
            let (lock, cvar) = &*writer_state;
            loop {
                let chunk = {
                    let mut state = lock.lock();
                    while state.queue.is_empty() && !state.closed && !state.exited {
                        cvar.wait(&mut state);
                    }
                    if state.closed || state.exited {
                        break;
                    }
                    if let Some(chunk) = state.queue.pop_front() {
                        state.queued_bytes = state.queued_bytes.saturating_sub(chunk.len());
                        cvar.notify_all();
                        chunk
                    } else {
                        continue;
                    }
                };

                let wrote_ok = match &mut writer {
                    #[cfg(unix)]
                    PtyWriter::NonBlocking { fd, wake_rx } => {
                        write_chunk_nonblocking(fd, wake_rx, &chunk, &writer_state)
                    }
                    PtyWriter::Blocking(blocking) => {
                        blocking.write_all(&chunk).is_ok() && blocking.flush().is_ok()
                    }
                };
                if !wrote_ok {
                    break;
                }
            }

            // Drop the PTY master writer FD and wake pipe read-end BEFORE announcing completion.
            drop(writer);
            #[cfg(unix)]
            let wake_tx = {
                let mut state = lock.lock();
                state.finished = true;
                state.queue.clear();
                state.queued_bytes = 0;
                let wake = state.wake_tx.take();
                cvar.notify_all();
                wake
            };
            #[cfg(unix)]
            drop(wake_tx);

            #[cfg(not(unix))]
            {
                let mut state = lock.lock();
                state.finished = true;
                state.queue.clear();
                state.queued_bytes = 0;
                cvar.notify_all();
            }
        })
        .map_err(|err| TerminalError::Pty(format!("failed to spawn PTY writer thread: {err}")))
}

fn wait_on_reaper_signal_briefly(
    reaper_signal: &(Mutex<ReaperSignal>, Condvar),
    duration: Duration,
) {
    let (lock, cvar) = reaper_signal;
    let mut sig = lock.lock();
    if !sig.shutdown_requested {
        cvar.wait_for(&mut sig, duration);
    }
}

fn send_event_non_deadlocking(
    tx: &mpsc::Sender<TerminalEvent>,
    mut event: TerminalEvent,
    closed: &AtomicBool,
    reaper_signal: &(Mutex<ReaperSignal>, Condvar),
    max_spins: usize,
) {
    for _ in 0..max_spins {
        if closed.load(Ordering::Acquire) {
            return;
        }
        match tx.try_send(event) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return,
            Err(mpsc::error::TrySendError::Full(returned)) => {
                event = returned;
                wait_on_reaper_signal_briefly(reaper_signal, Duration::from_millis(5));
            }
        }
    }
    // Consumer stalled on full bounded channel: drop notification rather than deadlocking the PTY
    // reader; the bounded `TerminalGrid` has already absorbed the bytes so `snapshot()` is intact.
}

/// Reliably delivers critical lifecycle events (auto-close banner & [`TerminalEvent::Exited`])
/// under channel backpressure until a slot opens, the receiver drops, or `close()` is called.
fn send_event_until_delivered_or_closed(
    tx: &mpsc::Sender<TerminalEvent>,
    mut event: TerminalEvent,
    closed: &AtomicBool,
    reaper_signal: &(Mutex<ReaperSignal>, Condvar),
) -> bool {
    loop {
        if closed.load(Ordering::Acquire) {
            return false;
        }
        match tx.try_send(event) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
            Err(mpsc::error::TrySendError::Full(returned)) => {
                event = returned;
                wait_on_reaper_signal_briefly(reaper_signal, Duration::from_millis(5));
            }
        }
    }
}

fn spawn_reader_thread(
    reader: PtyReader,
    grid: Arc<Mutex<TerminalGrid>>,
    closed: Arc<AtomicBool>,
    #[cfg(unix)] reader_stop: Arc<AtomicBool>,
    reaper_signal: Arc<(Mutex<ReaperSignal>, Condvar)>,
    tx: mpsc::Sender<TerminalEvent>,
) -> Result<JoinHandle<()>, TerminalError> {
    thread::Builder::new()
        .name("kh-pty-reader".to_string())
        .spawn(move || {
            let mut buf = [0u8; 8192];
            #[cfg(target_os = "linux")]
            let mut observed_kernel_eof = false;

            match reader {
                #[cfg(unix)]
                PtyReader::NonBlocking { mut fd, wake_rx } => {
                    'outer: loop {
                        if reader_stop.load(Ordering::Acquire) {
                            break;
                        }
                        let mut pollfds = [
                            pollfd {
                                fd: fd.as_socket_descriptor(),
                                events: POLLIN,
                                revents: 0,
                            },
                            pollfd {
                                fd: wake_rx.as_socket_descriptor(),
                                events: POLLIN,
                                revents: 0,
                            },
                        ];
                        match poll_retry_eintr(&mut pollfds, None) {
                            Ok(0) => continue,
                            Ok(_) => {
                                if reader_stop.load(Ordering::Acquire) || pollfds[1].revents != 0 {
                                    break;
                                }
                                let revents = pollfds[0].revents;
                                if closed.load(Ordering::Acquire) {
                                    // Drain-to-EOF mode: session is closing, so discard incoming
                                    // bytes without touching `grid` or `tx`, and set
                                    // `observed_kernel_eof = true` ONLY when the kernel reports
                                    // true slave PTY EOF (`POLLHUP`, `read == 0`, or `EIO`).
                                    if revents & POLLHUP != 0 {
                                        #[cfg(target_os = "linux")]
                                        {
                                            observed_kernel_eof = true;
                                        }
                                        break 'outer;
                                    }
                                    if revents & POLLIN != 0 {
                                        for _ in 0..16 {
                                            if reader_stop.load(Ordering::Acquire) {
                                                break 'outer;
                                            }
                                            match fd.read(&mut buf) {
                                                Ok(0) => {
                                                    #[cfg(target_os = "linux")]
                                                    {
                                                        observed_kernel_eof = true;
                                                    }
                                                    break 'outer;
                                                }
                                                Ok(_) => {}
                                                Err(err)
                                                    if err.kind()
                                                        == std::io::ErrorKind::Interrupted =>
                                                {
                                                    continue;
                                                }
                                                Err(err)
                                                    if err.kind()
                                                        == std::io::ErrorKind::WouldBlock =>
                                                {
                                                    break;
                                                }
                                                Err(err) => {
                                                    let is_normal_pty_eof =
                                                        err.raw_os_error() == Some(5);
                                                    #[cfg(target_os = "linux")]
                                                    if is_normal_pty_eof {
                                                        observed_kernel_eof = true;
                                                    }
                                                    #[cfg(not(target_os = "linux"))]
                                                    let _ = is_normal_pty_eof;
                                                    break 'outer;
                                                }
                                            }
                                        }
                                    } else if revents != 0 {
                                        // Bare POLLERR/POLLNVAL without POLLHUP: exit without
                                        // asserting true kernel PTY EOF.
                                        break 'outer;
                                    }
                                    continue;
                                }

                                if revents & (POLLIN | POLLHUP) != 0 {
                                    loop {
                                        if reader_stop.load(Ordering::Acquire) {
                                            break 'outer;
                                        }
                                        if closed.load(Ordering::Acquire) {
                                            // Transition into Drain-to-EOF mode on the next poll
                                            // without poisoning `pty_kernel_eof`.
                                            break;
                                        }
                                        match fd.read(&mut buf) {
                                            Ok(0) => {
                                                #[cfg(target_os = "linux")]
                                                {
                                                    observed_kernel_eof = true;
                                                }
                                                break 'outer;
                                            }
                                            Ok(n) => {
                                                if reader_stop.load(Ordering::Acquire) {
                                                    break 'outer;
                                                }
                                                if closed.load(Ordering::Acquire) {
                                                    break;
                                                }
                                                let chunk = buf[..n].to_vec();
                                                grid.lock().process(&chunk);
                                                send_event_non_deadlocking(
                                                    &tx,
                                                    TerminalEvent::Output(chunk),
                                                    &closed,
                                                    &reaper_signal,
                                                    4,
                                                );
                                            }
                                            Err(err)
                                                if err.kind() == std::io::ErrorKind::Interrupted =>
                                            {
                                                continue;
                                            }
                                            Err(err)
                                                if err.kind() == std::io::ErrorKind::WouldBlock =>
                                            {
                                                if revents & POLLHUP != 0 {
                                                    #[cfg(target_os = "linux")]
                                                    {
                                                        observed_kernel_eof = true;
                                                    }
                                                    break 'outer;
                                                }
                                                if revents & POLLERR != 0 {
                                                    break 'outer;
                                                }
                                                break;
                                            }
                                            Err(err) => {
                                                // EIO (5) on Unix indicates slave PTY closed normally.
                                                let is_normal_pty_eof =
                                                    err.raw_os_error() == Some(5);
                                                #[cfg(target_os = "linux")]
                                                if is_normal_pty_eof {
                                                    observed_kernel_eof = true;
                                                }
                                                if !closed.load(Ordering::Acquire)
                                                    && !is_normal_pty_eof
                                                {
                                                    send_event_non_deadlocking(
                                                        &tx,
                                                        TerminalEvent::Error(err.to_string()),
                                                        &closed,
                                                        &reaper_signal,
                                                        20,
                                                    );
                                                }
                                                break 'outer;
                                            }
                                        }
                                    }
                                } else if revents != 0 {
                                    break 'outer;
                                }
                            }
                            Err(err) => {
                                if !closed.load(Ordering::Acquire) {
                                    send_event_non_deadlocking(
                                        &tx,
                                        TerminalEvent::Error(err.to_string()),
                                        &closed,
                                        &reaper_signal,
                                        20,
                                    );
                                }
                                break 'outer;
                            }
                        }
                    }
                    // Explicitly drop BOTH FDs BEFORE signaling `reader_exited` so `close()`
                    // observes zero residual FDs immediately upon wakeup.
                    drop(fd);
                    drop(wake_rx);
                }
                PtyReader::Blocking(mut blocking) => {
                    loop {
                        if closed.load(Ordering::Acquire) {
                            break;
                        }
                        match blocking.read(&mut buf) {
                            Ok(0) => {
                                #[cfg(target_os = "linux")]
                                {
                                    observed_kernel_eof = true;
                                }
                                break;
                            }
                            Ok(n) => {
                                if closed.load(Ordering::Acquire) {
                                    break;
                                }
                                let chunk = buf[..n].to_vec();
                                grid.lock().process(&chunk);
                                send_event_non_deadlocking(
                                    &tx,
                                    TerminalEvent::Output(chunk),
                                    &closed,
                                    &reaper_signal,
                                    4,
                                );
                            }
                            Err(err) => {
                                // EIO (5) on Unix indicates slave PTY closed normally.
                                let is_normal_pty_eof = err.raw_os_error() == Some(5);
                                #[cfg(target_os = "linux")]
                                if is_normal_pty_eof {
                                    observed_kernel_eof = true;
                                }
                                if !closed.load(Ordering::Acquire) && !is_normal_pty_eof {
                                    send_event_non_deadlocking(
                                        &tx,
                                        TerminalEvent::Error(err.to_string()),
                                        &closed,
                                        &reaper_signal,
                                        20,
                                    );
                                }
                                break;
                            }
                        }
                    }
                    drop(blocking);
                }
            }

            #[cfg(unix)]
            let reader_wake_tx = {
                let (lock, cvar) = &*reaper_signal;
                let mut sig = lock.lock();
                #[cfg(target_os = "linux")]
                if observed_kernel_eof {
                    sig.pty_kernel_eof = true;
                }
                sig.reader_exited = true;
                let wake = sig.reader_wake_tx.take();
                cvar.notify_all();
                wake
            };
            #[cfg(unix)]
            drop(reader_wake_tx);

            #[cfg(not(unix))]
            {
                let (lock, cvar) = &*reaper_signal;
                let mut sig = lock.lock();
                sig.reader_exited = true;
                cvar.notify_all();
            }
        })
        .map_err(|err| TerminalError::Pty(format!("failed to spawn PTY reader thread: {err}")))
}

fn emit_exit_events(
    status: ExitStatus,
    grid: &Arc<Mutex<TerminalGrid>>,
    tx: &mpsc::Sender<TerminalEvent>,
    closed: &AtomicBool,
    reaper_signal: &(Mutex<ReaperSignal>, Condvar),
) {
    let (code, auto_close_after_secs) = if status.success() {
        (Some(0), None)
    } else {
        let exit_code = if status.signal().is_some() {
            None
        } else {
            Some(status.exit_code() as i32)
        };
        let banner = format!("\r\n{AUTO_CLOSE_MESSAGE}\r\n");
        let banner_bytes = banner.into_bytes();
        grid.lock().process(&banner_bytes);
        let _ = send_event_until_delivered_or_closed(
            tx,
            TerminalEvent::Output(banner_bytes),
            closed,
            reaper_signal,
        );
        (exit_code, Some(AUTO_CLOSE_NONZERO_SECS))
    };

    let _ = send_event_until_delivered_or_closed(
        tx,
        TerminalEvent::Exited {
            code,
            auto_close_after_secs,
        },
        closed,
        reaper_signal,
    );
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct LinuxProcStat {
    pid: u32,
    state: char,
    pgrp: u32,
    session: u32,
    starttime: u64,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct LinuxSessionScan {
    pgids: BTreeSet<u32>,
    live_pids: BTreeSet<u32>,
    pty_fd_only_pids: BTreeSet<u32>,
    survivor_identities: Vec<(u32, u64)>,
    any_live: bool,
    proc_available: bool,
    matched_session: bool,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct LinuxSelfIdentity {
    pid: u32,
    pgrp: Option<u32>,
    session: Option<u32>,
}

#[cfg(target_os = "linux")]
impl LinuxSelfIdentity {
    fn current() -> Self {
        let pid = std::process::id();
        let (pgrp, session) = std::fs::read_to_string("/proc/self/stat")
            .ok()
            .and_then(|raw| parse_linux_proc_stat(pid, &raw))
            .map_or((None, None), |stat| (Some(stat.pgrp), Some(stat.session)));
        Self { pid, pgrp, session }
    }

    fn is_safe_session_pgid(self, pgid: u32) -> bool {
        pgid > 1 && pgid != self.pid && self.pgrp != Some(pgid)
    }

    fn is_safe_child_session(self, child_pid: u32) -> bool {
        self.is_safe_session_pgid(child_pid) && self.session != Some(child_pid)
    }

    fn is_safe_escaped_pgid(self, stat: LinuxProcStat) -> bool {
        if !self.is_safe_session_pgid(stat.pgrp) {
            return false;
        }
        match self.session {
            Some(my_sid) => stat.session != my_sid,
            None => stat.pgrp == stat.pid && stat.session == stat.pid,
        }
    }
}

#[cfg(target_os = "linux")]
const POST_REAP_BASE_PROOF_WINDOW: Duration = Duration::from_millis(250);
#[cfg(target_os = "linux")]
const POST_REAP_SURVIVOR_EXTENDED_WINDOW: Duration = Duration::from_secs(2);
#[cfg(target_os = "linux")]
const MIN_PID_MAX_FOR_BASE_WINDOW: u32 = 32_768;
#[cfg(target_os = "linux")]
const MIN_PID_MAX_FOR_EXTENDED_WINDOW: u32 = 1_048_576;

#[cfg(target_os = "linux")]
fn parse_linux_proc_stat(pid: u32, raw: &str) -> Option<LinuxProcStat> {
    let close_paren = raw.rfind(')')?;
    let after = raw.get(close_paren + 1..)?.trim_start();
    let mut fields = after.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let _ppid = fields.next()?;
    let pgrp = fields.next()?.parse::<u32>().ok()?;
    let session = fields.next()?.parse::<u32>().ok()?;
    // Fields 7..=21 are 15 tokens; `nth(15)` skips 15 tokens and yields field 22 (`starttime`).
    let starttime = fields.nth(15)?.parse::<u64>().ok()?;
    Some(LinuxProcStat {
        pid,
        state,
        pgrp,
        session,
        starttime,
    })
}

#[cfg(target_os = "linux")]
fn linux_pid_max() -> Option<u32> {
    std::fs::read_to_string("/proc/sys/kernel/pid_max")
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
}

#[cfg(target_os = "linux")]
fn is_pty_kernel_eof(reaper_signal: &(Mutex<ReaperSignal>, Condvar)) -> bool {
    reaper_signal.0.lock().pty_kernel_eof
}

#[cfg(target_os = "linux")]
fn is_within_post_reap_proof_window(
    child_starttime: Option<u64>,
    child_reaped_at: Option<Instant>,
    has_survivors: bool,
) -> bool {
    if child_starttime.is_none() {
        return false;
    }
    let Some(reaped_at) = child_reaped_at else {
        return false;
    };
    let Some(pid_max) = linux_pid_max() else {
        return false;
    };
    if pid_max < MIN_PID_MAX_FOR_BASE_WINDOW {
        return false;
    }
    let window = if has_survivors && pid_max >= MIN_PID_MAX_FOR_EXTENDED_WINDOW {
        POST_REAP_SURVIVOR_EXTENDED_WINDOW
    } else {
        POST_REAP_BASE_PROOF_WINDOW
    };
    reaped_at.elapsed() < window
}

#[cfg(target_os = "linux")]
fn proc_has_open_fd_to_path(pid: u32, tty_path: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    for entry in entries.flatten() {
        if std::fs::read_link(entry.path()).ok().as_deref() == Some(tty_path) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn collect_linux_session_members(
    session_id: u32,
    min_starttime: Option<u64>,
    self_id: LinuxSelfIdentity,
    tty_name: Option<&Path>,
    check_pty_fds: bool,
) -> LinuxSessionScan {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        // Fallback: signal `any_live = true` with `proc_available = false` so unreaped teardown
        // still escalates `SIGKILL` on known PGIDs while post-reap skips unverified signalling.
        return LinuxSessionScan {
            any_live: true,
            proc_available: false,
            ..LinuxSessionScan::default()
        };
    };

    let mut scan = LinuxSessionScan {
        proc_available: true,
        ..LinuxSessionScan::default()
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        if pid <= 1 || pid == self_id.pid {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(stat) = parse_linux_proc_stat(pid, &raw) else {
            continue;
        };
        if stat.session == session_id && min_starttime.is_none_or(|min| stat.starttime >= min) {
            if self_id.is_safe_session_pgid(stat.pgrp) {
                scan.pgids.insert(stat.pgrp);
            }
            if stat.state != 'Z' && stat.state != 'X' {
                scan.any_live = true;
                scan.live_pids.insert(stat.pid);
                scan.survivor_identities.push((stat.pid, stat.starttime));
            }
        } else if check_pty_fds
            && stat.state != 'Z'
            && stat.state != 'X'
            && tty_name.is_some_and(|tty| proc_has_open_fd_to_path(pid, tty))
        {
            scan.any_live = true;
            scan.pty_fd_only_pids.insert(stat.pid);
            if self_id.is_safe_escaped_pgid(stat) {
                scan.pgids.insert(stat.pgrp);
            }
        }
    }

    scan
}

#[cfg(target_os = "linux")]
fn collect_linux_pty_fd_holders(
    self_id: LinuxSelfIdentity,
    tty_path: &Path,
    expected_session: Option<u32>,
    min_starttime: Option<u64>,
) -> LinuxSessionScan {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return LinuxSessionScan {
            any_live: true,
            proc_available: false,
            ..LinuxSessionScan::default()
        };
    };

    let mut scan = LinuxSessionScan {
        proc_available: true,
        ..LinuxSessionScan::default()
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        if pid <= 1 || pid == self_id.pid {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(stat) = parse_linux_proc_stat(pid, &raw) else {
            continue;
        };
        if stat.state != 'Z' && stat.state != 'X' && proc_has_open_fd_to_path(pid, tty_path) {
            scan.any_live = true;
            scan.pty_fd_only_pids.insert(stat.pid);
            if expected_session == Some(stat.session)
                && min_starttime.is_none_or(|min| stat.starttime >= min)
            {
                scan.matched_session = true;
            }
            if self_id.is_safe_escaped_pgid(stat) {
                scan.pgids.insert(stat.pgrp);
            }
        }
    }

    scan
}

#[cfg(target_os = "linux")]
fn verify_linux_session_still_ours(
    child_pid: u32,
    child_starttime: Option<u64>,
    child_reaped_at: Option<Instant>,
    tty_name: Option<&Path>,
    post_reap_survivors: &[(u32, u64)],
    self_id: LinuxSelfIdentity,
) -> bool {
    // Proof 1: A survivor captured at reap time still exists with identical `(pid, starttime)` and
    // `session == child_pid`, proving Linux's `PIDTYPE_SID` refcount on `child_pid` never hit 0.
    for &(pid, expected_start) in post_reap_survivors {
        if pid <= 1 || pid == self_id.pid {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            && let Some(stat) = parse_linux_proc_stat(pid, &raw)
            && stat.state != 'Z'
            && stat.state != 'X'
            && stat.starttime == expected_start
            && stat.session == child_pid
        {
            return true;
        }
    }

    // Proof 2: A live member of `session == child_pid` (started at/after `child_starttime`)
    // currently holds an open FD to our exclusively pinned PTY slave path (`/dev/pts/N`).
    if let Some(tty_path) = tty_name {
        let scan =
            collect_linux_session_members(child_pid, child_starttime, self_id, None, false);
        if scan.proc_available {
            for pid in scan.live_pids {
                if proc_has_open_fd_to_path(pid, tty_path) {
                    return true;
                }
            }
        }
    }

    // Proof 3: Bounded post-reap window + leader-absence proof.
    is_within_post_reap_proof_window(
        child_starttime,
        child_reaped_at,
        !post_reap_survivors.is_empty(),
    ) && !Path::new(&format!("/proc/{child_pid}")).exists()
}

#[cfg(target_os = "linux")]
struct PostReapContext<'a> {
    child_pid: u32,
    child_starttime: Option<u64>,
    child_reaped_at: Option<Instant>,
    tty_name: Option<&'a Path>,
    post_reap_survivors: &'a [(u32, u64)],
    reaper_signal: &'a (Mutex<ReaperSignal>, Condvar),
}

#[cfg(target_os = "linux")]
fn scan_post_reap_targets(
    ctx: &PostReapContext<'_>,
    self_id: LinuxSelfIdentity,
    session_verified: &mut bool,
    pty_eof: bool,
) -> Option<LinuxSessionScan> {
    if *session_verified {
        Some(collect_linux_session_members(
            ctx.child_pid,
            ctx.child_starttime,
            self_id,
            ctx.tty_name,
            !pty_eof,
        ))
    } else if !pty_eof {
        let tty = ctx.tty_name?;
        let scan = collect_linux_pty_fd_holders(
            self_id,
            tty,
            Some(ctx.child_pid),
            ctx.child_starttime,
        );
        if scan.matched_session {
            // Self-healing Proof 2 promotion: immediately re-scan the full verified session
            // so any closed-FD siblings in `session == child_pid` are captured in this pass.
            *session_verified = true;
            return Some(collect_linux_session_members(
                ctx.child_pid,
                ctx.child_starttime,
                self_id,
                ctx.tty_name,
                true,
            ));
        }
        Some(scan)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn terminate_post_reap_session_members(ctx: &PostReapContext<'_>) {
    let self_id = LinuxSelfIdentity::current();
    if !self_id.is_safe_child_session(ctx.child_pid) {
        return;
    }

    let mut session_verified = verify_linux_session_still_ours(
        ctx.child_pid,
        ctx.child_starttime,
        ctx.child_reaped_at,
        ctx.tty_name,
        ctx.post_reap_survivors,
        self_id,
    );

    let pty_eof = is_pty_kernel_eof(ctx.reaper_signal);
    let Some(mut initial) = scan_post_reap_targets(ctx, self_id, &mut session_verified, pty_eof)
    else {
        return;
    };
    if !initial.proc_available {
        return;
    }

    // When `!pty_eof`, NEVER return early: fall through into SIGHUP -> grace -> SIGKILL.
    if !initial.any_live && is_pty_kernel_eof(ctx.reaper_signal) {
        if session_verified {
            let _ = send_unix_signal("KILL", &[format!("-{}", ctx.child_pid)]);
            thread::sleep(Duration::from_millis(10));
            let pty_eof_after = is_pty_kernel_eof(ctx.reaper_signal);
            let Some(confirm) =
                scan_post_reap_targets(ctx, self_id, &mut session_verified, pty_eof_after)
            else {
                return;
            };
            if is_pty_kernel_eof(ctx.reaper_signal) && confirm.proc_available && !confirm.any_live {
                return;
            }
            initial = confirm;
        } else {
            return;
        }
    }

    let send_hup_for_scan = |scan: &LinuxSessionScan, verified: bool| -> bool {
        let mut hup_targets: Vec<String> =
            scan.pgids.iter().map(|pgid| format!("-{pgid}")).collect();
        for &pid in &scan.pty_fd_only_pids {
            if !scan.pgids.contains(&pid) {
                hup_targets.push(pid.to_string());
            }
        }
        if hup_targets.is_empty() {
            for &pid in &scan.live_pids {
                hup_targets.push(pid.to_string());
            }
        }
        if hup_targets.is_empty() && verified {
            hup_targets.push(format!("-{}", ctx.child_pid));
        }
        if hup_targets.is_empty() {
            false
        } else {
            let _ = send_unix_signal("HUP", &hup_targets);
            true
        }
    };

    // Preserve exact `R2` semantics: send `SIGHUP` first before any `SIGKILL` escalation.
    let mut hup_sent = false;
    if initial.any_live {
        hup_sent = send_hup_for_scan(&initial, session_verified);
    } else if session_verified {
        let _ = send_unix_signal("HUP", &[format!("-{}", ctx.child_pid)]);
    }

    let grace_deadline = Instant::now() + Duration::from_millis(200);
    let mut still_alive = true;
    let mut consecutive_empty = 0u8;
    while Instant::now() < grace_deadline {
        let pty_eof = is_pty_kernel_eof(ctx.reaper_signal);
        let Some(scan) = scan_post_reap_targets(ctx, self_id, &mut session_verified, pty_eof)
        else {
            still_alive = false;
            break;
        };
        if !scan.proc_available {
            still_alive = false;
            break;
        }
        if scan.any_live && !hup_sent {
            hup_sent = send_hup_for_scan(&scan, session_verified);
        }
        if pty_eof && !scan.any_live {
            consecutive_empty = consecutive_empty.saturating_add(1);
            if consecutive_empty >= 2 {
                still_alive = false;
                break;
            }
        } else {
            consecutive_empty = 0;
        }
        let remaining = grace_deadline.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }

    // Early-exit atomic `SIGKILL` guard: eradicate any hidden `pgrp == child_pid` chain before
    // skipping full `SIGKILL` + settle.
    if !still_alive && session_verified {
        let _ = send_unix_signal("KILL", &[format!("-{}", ctx.child_pid)]);
        thread::sleep(Duration::from_millis(10));
        let pty_eof = is_pty_kernel_eof(ctx.reaper_signal);
        if let Some(confirm) = scan_post_reap_targets(ctx, self_id, &mut session_verified, pty_eof)
        {
            if !is_pty_kernel_eof(ctx.reaper_signal) || !confirm.proc_available || confirm.any_live
            {
                still_alive = true;
            }
        } else if !is_pty_kernel_eof(ctx.reaper_signal) {
            still_alive = true;
        }
    }

    if still_alive {
        let pty_eof = is_pty_kernel_eof(ctx.reaper_signal);
        let Some(fresh) = scan_post_reap_targets(ctx, self_id, &mut session_verified, pty_eof)
        else {
            return;
        };
        if !fresh.proc_available {
            return;
        }

        let mut kill_targets: Vec<String> = Vec::new();
        let mut kill_pgids = BTreeSet::new();
        if session_verified {
            kill_pgids.insert(ctx.child_pid);
        }
        kill_pgids.extend(&fresh.pgids);
        for pgid in &kill_pgids {
            kill_targets.push(format!("-{pgid}"));
        }
        for pid in fresh.live_pids.union(&fresh.pty_fd_only_pids) {
            kill_targets.push(pid.to_string());
        }
        if !kill_targets.is_empty() {
            let _ = send_unix_signal("KILL", &kill_targets);
        }

        let settle_deadline = Instant::now() + Duration::from_millis(200);
        let mut consecutive_empty = 0u8;
        while Instant::now() < settle_deadline {
            let pty_eof = is_pty_kernel_eof(ctx.reaper_signal);
            let Some(post) = scan_post_reap_targets(ctx, self_id, &mut session_verified, pty_eof)
            else {
                break;
            };
            if !post.proc_available {
                break;
            }
            if pty_eof && !post.any_live {
                consecutive_empty = consecutive_empty.saturating_add(1);
                if consecutive_empty >= 2 {
                    break;
                }
            } else {
                consecutive_empty = 0;
                if post.any_live {
                    let mut retry_targets: Vec<String> = Vec::new();
                    let mut retry_pgids = BTreeSet::new();
                    if session_verified {
                        retry_pgids.insert(ctx.child_pid);
                    }
                    retry_pgids.extend(&post.pgids);
                    for pgid in &retry_pgids {
                        retry_targets.push(format!("-{pgid}"));
                    }
                    for pid in post.live_pids.union(&post.pty_fd_only_pids) {
                        retry_targets.push(pid.to_string());
                    }
                    let _ = send_unix_signal("KILL", &retry_targets);
                }
            }
            let remaining = settle_deadline.saturating_duration_since(Instant::now());
            thread::sleep(remaining.min(Duration::from_millis(5)));
        }
    }
}

#[cfg(target_os = "linux")]
fn terminate_remaining_pty_holders_safety_net(
    child_pid: Option<u32>,
    child_starttime: Option<u64>,
    tty_path: &Path,
    reaper_signal: &(Mutex<ReaperSignal>, Condvar),
) -> bool {
    let self_id = LinuxSelfIdentity::current();
    let safe_child_pid = child_pid.filter(|&pid| self_id.is_safe_child_session(pid));
    let mut session_verified = false;
    let mut signalled_any = false;
    let deadline = Instant::now() + Duration::from_millis(300);

    while Instant::now() < deadline {
        if is_pty_kernel_eof(reaper_signal) {
            if session_verified && let Some(cpid) = safe_child_pid {
                let _ = send_unix_signal("KILL", &[format!("-{cpid}")]);
                signalled_any = true;
            }
            break;
        }

        let pty_scan =
            collect_linux_pty_fd_holders(self_id, tty_path, safe_child_pid, child_starttime);
        if !pty_scan.proc_available {
            break;
        }
        if pty_scan.matched_session {
            session_verified = true;
        }

        let mut kill_pgids: BTreeSet<u32> = BTreeSet::new();
        let mut kill_pids: BTreeSet<u32> = BTreeSet::new();
        kill_pgids.extend(&pty_scan.pgids);
        kill_pids.extend(&pty_scan.pty_fd_only_pids);

        if session_verified && let Some(cpid) = safe_child_pid {
            kill_pgids.insert(cpid);
            let session_scan = collect_linux_session_members(
                cpid,
                child_starttime,
                self_id,
                Some(tty_path),
                true,
            );
            if session_scan.proc_available {
                kill_pgids.extend(&session_scan.pgids);
                kill_pids.extend(&session_scan.live_pids);
                kill_pids.extend(&session_scan.pty_fd_only_pids);
            }
        }

        let mut kill_targets: Vec<String> =
            kill_pgids.iter().map(|pgid| format!("-{pgid}")).collect();
        for pid in &kill_pids {
            kill_targets.push(pid.to_string());
        }

        if !kill_targets.is_empty() {
            let _ = send_unix_signal("KILL", &kill_targets);
            signalled_any = true;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(Duration::from_millis(5)));
    }

    signalled_any
}

#[cfg(target_os = "linux")]
fn merge_survivor_identities(dest: &mut Vec<(u32, u64)>, incoming: &[(u32, u64)]) -> bool {
    let mut added_new = false;
    for &entry in incoming {
        if !dest.contains(&entry) {
            dest.push(entry);
            added_new = true;
        }
    }
    added_new
}

#[cfg(target_os = "linux")]
fn wait_interruptible_reaper(
    reaper_signal: &(Mutex<ReaperSignal>, Condvar),
    duration: Duration,
) -> bool {
    let (lock, cvar) = reaper_signal;
    let mut sig = lock.lock();
    let deadline = Instant::now() + duration;
    while !sig.shutdown_requested {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        cvar.wait_for(&mut sig, deadline.saturating_duration_since(now));
    }
    sig.shutdown_requested
}

#[cfg(target_os = "linux")]
fn snapshot_post_reap_survivors(
    child_pid: u32,
    child_starttime: Option<u64>,
    reaper_signal: &(Mutex<ReaperSignal>, Condvar),
) {
    let self_id = LinuxSelfIdentity::current();
    let scan1 = collect_linux_session_members(child_pid, child_starttime, self_id, None, false);
    if !scan1.proc_available {
        return;
    }
    if !scan1.survivor_identities.is_empty() {
        let mut sig = reaper_signal.0.lock();
        merge_survivor_identities(&mut sig.post_reap_survivors, &scan1.survivor_identities);
    }

    // Interruptible 15ms wait (wakes instantaneously on `shutdown_requested`) so actively forking
    // nested subshells settle into their leaf processes before Pass 2.
    if wait_interruptible_reaper(reaper_signal, Duration::from_millis(15)) {
        return;
    }

    let scan2 = collect_linux_session_members(child_pid, child_starttime, self_id, None, false);
    if !scan2.proc_available {
        return;
    }
    let added_in_pass2 = if !scan2.survivor_identities.is_empty() {
        let mut sig = reaper_signal.0.lock();
        merge_survivor_identities(&mut sig.post_reap_survivors, &scan2.survivor_identities)
    } else {
        false
    };

    if added_in_pass2 {
        if wait_interruptible_reaper(reaper_signal, Duration::from_millis(15)) {
            return;
        }
        let scan3 =
            collect_linux_session_members(child_pid, child_starttime, self_id, None, false);
        if scan3.proc_available && !scan3.survivor_identities.is_empty() {
            let mut sig = reaper_signal.0.lock();
            merge_survivor_identities(&mut sig.post_reap_survivors, &scan3.survivor_identities);
        }
    }
}

#[cfg(target_os = "linux")]
fn refresh_post_reap_survivors_once(
    child_pid: u32,
    child_starttime: Option<u64>,
    reaper_signal: &(Mutex<ReaperSignal>, Condvar),
) {
    let self_id = LinuxSelfIdentity::current();
    let scan = collect_linux_session_members(child_pid, child_starttime, self_id, None, false);
    if scan.proc_available && !scan.survivor_identities.is_empty() {
        let mut sig = reaper_signal.0.lock();
        merge_survivor_identities(&mut sig.post_reap_survivors, &scan.survivor_identities);
    }
}

#[cfg(unix)]
fn send_unix_signal(signal: &str, targets: &[String]) -> bool {
    if targets.is_empty() {
        return true;
    }
    let kill_bin = if std::path::Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else {
        "kill"
    };
    std::process::Command::new(kill_bin)
        .arg("-s")
        .arg(signal)
        .arg("--")
        .args(targets)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
}

/// Terminates and reaps an unreaped PTY child and all processes belonging to its PTY session /
/// process group (`SIGHUP` -> 200ms grace -> `SIGKILL` -> settle -> `wait()`).
///
/// Keeps `child` unreaped throughout `/proc` scanning and signalling so `child_pid` stays pinned
/// in the OS process table and can NEVER be reused while signalling, even if `child` has already
/// transitioned to a zombie while a background job remains alive.
fn terminate_and_reap_child(
    child: &mut Box<dyn Child + Send + Sync>,
    #[cfg(unix)] fg_pgid: Option<u32>,
    #[cfg(target_os = "linux")] tty_name: Option<&Path>,
    #[cfg(target_os = "linux")] child_starttime: Option<u64>,
    #[cfg(target_os = "linux")] reaper_signal: &(Mutex<ReaperSignal>, Condvar),
) {
    #[cfg(target_os = "linux")]
    {
        let self_id = LinuxSelfIdentity::current();

        if let Some(child_pid) = child.process_id()
            && self_id.is_safe_child_session(child_pid)
        {
            let mut initial = collect_linux_session_members(
                child_pid,
                child_starttime,
                self_id,
                tty_name,
                true,
            );

            // Fast path: NEVER take while `!pty_kernel_eof`. Even when `pty_kernel_eof` is true
            // and `initial` sees no live members (`child` is already `'Z'`), issue an atomic
            // kernel `kill(-child_pid, SIGKILL)` + 10ms settle + confirming scan while `child` is
            // still unreaped so arbitrarily deep closed-FD fork-and-exit chains cannot escape.
            if is_pty_kernel_eof(reaper_signal) && initial.proc_available && !initial.any_live {
                let _ = send_unix_signal("KILL", &[format!("-{child_pid}")]);
                thread::sleep(Duration::from_millis(10));
                let confirm = collect_linux_session_members(
                    child_pid,
                    child_starttime,
                    self_id,
                    tty_name,
                    true,
                );
                if is_pty_kernel_eof(reaper_signal)
                    && confirm.proc_available
                    && !confirm.any_live
                    && matches!(child.try_wait(), Ok(Some(_)))
                {
                    return;
                }
                initial = confirm;
            }

            let mut pgids = BTreeSet::new();
            pgids.insert(child_pid);
            if let Some(fg) = fg_pgid
                && self_id.is_safe_session_pgid(fg)
            {
                pgids.insert(fg);
            }
            pgids.extend(&initial.pgids);

            let mut hup_targets: Vec<String> = pgids.iter().map(|pgid| format!("-{pgid}")).collect();
            for &pid in &initial.pty_fd_only_pids {
                if !pgids.contains(&pid) {
                    hup_targets.push(pid.to_string());
                }
            }

            if !send_unix_signal("HUP", &hup_targets) {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }

            // Give processes in the PTY session up to 200ms to handle SIGHUP cleanly while keeping
            // `child_pid` pinned (unreaped) until all session members are handled. Require BOTH
            // `pty_kernel_eof` AND two consecutive empty `/proc` scans before skipping `SIGKILL`.
            let grace_deadline = Instant::now() + Duration::from_millis(200);
            let mut still_alive = true;
            let mut consecutive_empty = 0u8;
            while Instant::now() < grace_deadline {
                let pty_eof = is_pty_kernel_eof(reaper_signal);
                let scan = collect_linux_session_members(
                    child_pid,
                    child_starttime,
                    self_id,
                    tty_name,
                    true,
                );
                if pty_eof && scan.proc_available && !scan.any_live {
                    consecutive_empty = consecutive_empty.saturating_add(1);
                    if consecutive_empty >= 2 {
                        still_alive = false;
                        break;
                    }
                } else {
                    consecutive_empty = 0;
                }
                let remaining = grace_deadline.saturating_duration_since(Instant::now());
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }

            // Pre-reap atomic `SIGKILL` guard when grace loop broke early (`!still_alive`):
            // `child` is still unreaped, so `kill(-child_pid, SIGKILL)` is 100% PID-reuse-safe
            // and atomically eradicates any hidden closed-FD fork chain in `pgrp == child_pid`.
            if !still_alive {
                let _ = send_unix_signal("KILL", &[format!("-{child_pid}")]);
                thread::sleep(Duration::from_millis(10));
                let confirm = collect_linux_session_members(
                    child_pid,
                    child_starttime,
                    self_id,
                    tty_name,
                    true,
                );
                if !is_pty_kernel_eof(reaper_signal)
                    || !confirm.proc_available
                    || confirm.any_live
                {
                    still_alive = true;
                }
            }

            if still_alive {
                let fresh = collect_linux_session_members(
                    child_pid,
                    child_starttime,
                    self_id,
                    tty_name,
                    true,
                );
                let mut kill_targets: Vec<String> = Vec::new();
                if fresh.proc_available {
                    // Replace pre-sleep PGIDs with `{child_pid} U fresh.pgids` so stale sub-PGIDs
                    // reaped during the grace window are never signalled.
                    let mut fresh_pgids = BTreeSet::new();
                    fresh_pgids.insert(child_pid);
                    fresh_pgids.extend(&fresh.pgids);
                    for pgid in &fresh_pgids {
                        kill_targets.push(format!("-{pgid}"));
                    }
                    for pid in fresh.live_pids.union(&fresh.pty_fd_only_pids) {
                        kill_targets.push(pid.to_string());
                    }
                } else {
                    for pgid in &pgids {
                        kill_targets.push(format!("-{pgid}"));
                    }
                }

                if !send_unix_signal("KILL", &kill_targets) {
                    let _ = child.kill();
                }

                // Brief post-SIGKILL settle wait: require BOTH `pty_kernel_eof` AND two
                // consecutive empty scans, re-issuing `SIGKILL` on any newly observed survivor.
                let settle_deadline = Instant::now() + Duration::from_millis(200);
                let mut consecutive_empty = 0u8;
                while Instant::now() < settle_deadline {
                    let pty_eof = is_pty_kernel_eof(reaper_signal);
                    let post = collect_linux_session_members(
                        child_pid,
                        child_starttime,
                        self_id,
                        tty_name,
                        true,
                    );
                    if !post.proc_available {
                        break;
                    }
                    if pty_eof && !post.any_live {
                        consecutive_empty = consecutive_empty.saturating_add(1);
                        if consecutive_empty >= 2 {
                            break;
                        }
                    } else {
                        consecutive_empty = 0;
                        if post.any_live {
                            let mut retry_targets: Vec<String> = Vec::new();
                            let mut retry_pgids = BTreeSet::new();
                            retry_pgids.insert(child_pid);
                            retry_pgids.extend(&post.pgids);
                            for pgid in &retry_pgids {
                                retry_targets.push(format!("-{pgid}"));
                            }
                            for pid in post.live_pids.union(&post.pty_fd_only_pids) {
                                retry_targets.push(pid.to_string());
                            }
                            if !send_unix_signal("KILL", &retry_targets) {
                                let _ = child.kill();
                            }
                        }
                    }
                    let remaining = settle_deadline.saturating_duration_since(Instant::now());
                    thread::sleep(remaining.min(Duration::from_millis(5)));
                }
            }

            let _ = child.wait();
            return;
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let self_pid = std::process::id();
        if let Some(child_pid) = child.process_id()
            && child_pid > 1
            && child_pid != self_pid
        {
            let mut pgids = BTreeSet::new();
            pgids.insert(child_pid);
            if let Some(fg) = fg_pgid
                && fg > 1
                && fg != self_pid
            {
                pgids.insert(fg);
            }

            let hup_targets: Vec<String> = pgids.iter().map(|pgid| format!("-{pgid}")).collect();
            if !send_unix_signal("HUP", &hup_targets) {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }

            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }

            thread::sleep(Duration::from_millis(200));
            let kill_targets: Vec<String> = pgids.iter().map(|pgid| format!("-{pgid}")).collect();
            if !send_unix_signal("KILL", &kill_targets) {
                let _ = child.kill();
            }
            let _ = child.wait();
            return;
        }
    }

    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn spawn_reaper_thread(
    mut child_guard: SpawnChildGuard,
    ctx: ReaperContext,
) -> Result<JoinHandle<()>, TerminalError> {
    thread::Builder::new()
        .name("kh-pty-reaper".to_string())
        .spawn(move || {
            let Some(mut child) = child_guard.take() else {
                return;
            };
            #[cfg(target_os = "linux")]
            let child_pid = child.process_id();

            loop {
                #[cfg(unix)]
                let (shutdown, fg_pgid) = {
                    let (lock, _) = &*ctx.reaper_signal;
                    let sig = lock.lock();
                    (sig.shutdown_requested, sig.fg_pgid)
                };
                #[cfg(not(unix))]
                let shutdown = {
                    let (lock, _) = &*ctx.reaper_signal;
                    lock.lock().shutdown_requested
                };

                if shutdown {
                    terminate_and_reap_child(
                        &mut child,
                        #[cfg(unix)]
                        fg_pgid,
                        #[cfg(target_os = "linux")]
                        ctx.tty_name.as_deref(),
                        #[cfg(target_os = "linux")]
                        ctx.child_starttime,
                        #[cfg(target_os = "linux")]
                        &ctx.reaper_signal,
                    );
                    #[cfg(target_os = "linux")]
                    {
                        ctx.reaper_signal.0.lock().reaper_terminated_session = true;
                    }
                    ctx.exited.store(true, Ordering::Release);
                    signal_writer_exited(&ctx.writer_state);
                    break;
                }

                match child.try_wait() {
                    Ok(Some(status)) => {
                        // Immediately record reap timestamp and run multi-pass interruptible
                        // survivor capture so `close()` has PID-reuse-proof witnesses even if
                        // a nested subshell was mid-fork at reap time.
                        #[cfg(target_os = "linux")]
                        {
                            ctx.reaper_signal.0.lock().child_reaped_at = Some(Instant::now());
                            if let Some(pid) = child_pid {
                                snapshot_post_reap_survivors(
                                    pid,
                                    ctx.child_starttime,
                                    &ctx.reaper_signal,
                                );
                            }
                        }

                        // Wait briefly for the Reader thread to finish draining final kernel PTY
                        // bytes so output events strictly precede the auto-close banner & `Exited`.
                        let wait_deadline = Instant::now() + Duration::from_millis(500);
                        let was_shutdown = {
                            let (lock, cvar) = &*ctx.reaper_signal;
                            let mut sig = lock.lock();
                            while !sig.reader_exited && !sig.shutdown_requested {
                                let now = Instant::now();
                                if now >= wait_deadline {
                                    break;
                                }
                                cvar.wait_for(
                                    &mut sig,
                                    wait_deadline.saturating_duration_since(now),
                                );
                            }
                            sig.shutdown_requested
                        };

                        #[cfg(target_os = "linux")]
                        if !was_shutdown
                            && let Some(pid) = child_pid
                        {
                            refresh_post_reap_survivors_once(
                                pid,
                                ctx.child_starttime,
                                &ctx.reaper_signal,
                            );
                        }

                        ctx.exited.store(true, Ordering::Release);
                        signal_writer_exited(&ctx.writer_state);
                        if !was_shutdown && !ctx.closed.load(Ordering::Acquire) {
                            emit_exit_events(
                                status,
                                &ctx.grid,
                                &ctx.tx,
                                &ctx.closed,
                                &ctx.reaper_signal,
                            );
                        }
                        break;
                    }
                    Ok(None) => {
                        let (lock, cvar) = &*ctx.reaper_signal;
                        let mut sig = lock.lock();
                        if !sig.shutdown_requested {
                            cvar.wait_for(&mut sig, Duration::from_millis(25));
                        }
                    }
                    Err(err) => {
                        ctx.exited.store(true, Ordering::Release);
                        signal_writer_exited(&ctx.writer_state);
                        if !ctx.closed.load(Ordering::Acquire) {
                            send_event_non_deadlocking(
                                &ctx.tx,
                                TerminalEvent::Error(format!(
                                    "failed waiting on PTY child: {err}"
                                )),
                                &ctx.closed,
                                &ctx.reaper_signal,
                                40,
                            );
                        }
                        break;
                    }
                }
            }
        })
        .map_err(|err| TerminalError::Pty(format!("failed to spawn PTY reaper thread: {err}")))
}

/// Interactive PTY terminal session backed by `portable-pty` and a hard-bounded `vt100` grid.
///
/// Dropping or calling [`Self::close`] guarantees immediate child & process-group termination
/// (`SIGHUP` -> `SIGKILL`), process reaping (zero zombies, zero orphaned grandchildren), PTY
/// descriptor closure, temporary init-file deletion, and immediate `vt100` parser memory reclamation.
pub struct TerminalSession {
    spawn_config: TerminalSpawnConfig,
    runtime: SessionRuntime,
}

impl std::fmt::Debug for TerminalSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalSession")
            .field("child_pid", &self.child_pid())
            .field("is_closed", &self.is_closed())
            .field("has_exited", &self.has_exited())
            .field("size", &self.size())
            .finish()
    }
}

impl TerminalSession {
    /// Spawns a local or cluster-scoped login shell PTY session.
    pub fn spawn_local(
        config: TerminalSpawnConfig,
    ) -> Result<(Self, mpsc::Receiver<TerminalEvent>), TerminalError> {
        let (runtime, rx) = SessionRuntime::spawn(&config)?;
        Ok((
            Self {
                spawn_config: config,
                runtime,
            },
            rx,
        ))
    }

    /// Spawns an interactive `kubectl exec` PTY session targeting a Pod container (Feature F18.2).
    pub fn spawn_pod_exec(
        config: PodExecConfig,
    ) -> Result<(Self, mpsc::Receiver<TerminalEvent>), TerminalError> {
        let args = build_pod_exec_command(
            &config.namespace,
            &config.pod,
            config.container.as_deref(),
            config.shell_override.as_deref(),
        )?;
        let spawn_config = TerminalSpawnConfig {
            cols: config.cols,
            rows: config.rows,
            scrollback_len: config.scrollback_len,
            kubeconfig_path: config.kubeconfig_path,
            https_proxy: config.https_proxy,
            extra_env: config.extra_env,
            base_env: config.base_env,
            custom_program: Some(config.kubectl_path),
            custom_args: args,
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        Self::spawn_local(spawn_config)
    }

    /// Spawns an interactive `kubectl attach` PTY session targeting a Pod container (Feature F18.2).
    pub fn spawn_pod_attach(
        config: PodAttachConfig,
    ) -> Result<(Self, mpsc::Receiver<TerminalEvent>), TerminalError> {
        let args = build_pod_attach_command_with_tty(
            &config.namespace,
            &config.pod,
            config.container.as_deref(),
            config.tty,
        )?;
        let spawn_config = TerminalSpawnConfig {
            cols: config.cols,
            rows: config.rows,
            scrollback_len: config.scrollback_len,
            kubeconfig_path: config.kubeconfig_path,
            https_proxy: config.https_proxy,
            extra_env: config.extra_env,
            base_env: config.base_env,
            custom_program: Some(config.kubectl_path),
            custom_args: args,
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        Self::spawn_local(spawn_config)
    }

    /// Spawns a NodeShell session backed by [`crate::KubectlNodeShellBackend`] (Feature F18.1).
    pub async fn spawn_node_shell(
        config: NodeShellConfig,
    ) -> Result<(NodeShellSession, mpsc::Receiver<TerminalEvent>), TerminalError> {
        NodeShellSession::start_with_kubectl(config).await
    }

    /// Spawns a NodeShell session backed by a custom [`NodeShellPodBackend`] implementation.
    pub async fn spawn_node_shell_with_backend(
        config: NodeShellConfig,
        backend: Arc<dyn NodeShellPodBackend>,
    ) -> Result<(NodeShellSession, mpsc::Receiver<TerminalEvent>), TerminalError> {
        NodeShellSession::start(config, backend).await
    }

    /// Writes raw input bytes to the PTY via the bounded non-deadlocking writer queue.
    ///
    /// If the PTY child is not reading stdin and the bounded queue fills, this method wakes
    /// immediately and returns `Err(TerminalError::Closed)` as soon as [`Self::close`] is called
    /// or the child process exits.
    pub fn write_input(&self, data: &[u8]) -> Result<(), TerminalError> {
        if self.is_closed() || self.has_exited() {
            return Err(TerminalError::Closed);
        }
        if data.is_empty() {
            return Ok(());
        }

        let (lock, cvar) = &*self.runtime.writer_state;
        for chunk in data.chunks(PTY_WRITER_CHUNK_SIZE) {
            let mut state = lock.lock();
            loop {
                if state.closed
                    || state.exited
                    || state.finished
                    || self.is_closed()
                    || self.has_exited()
                {
                    return Err(TerminalError::Closed);
                }
                if state.queued_bytes + chunk.len() <= PTY_WRITER_QUEUE_CAPACITY
                    || state.queue.is_empty()
                {
                    state.queue.push_back(chunk.to_vec());
                    state.queued_bytes += chunk.len();
                    cvar.notify_all();
                    break;
                }
                cvar.wait(&mut state);
            }
        }
        Ok(())
    }

    /// Sends a command followed by carriage return (`\r`) to execute it in the PTY.
    pub fn send_command(&self, command: &str) -> Result<(), TerminalError> {
        self.send_command_with_enter(command, true)
    }

    /// Sends a command string to the PTY, optionally appending carriage return (`\r`).
    pub fn send_command_with_enter(&self, command: &str, enter: bool) -> Result<(), TerminalError> {
        if enter {
            let mut payload = Vec::with_capacity(command.len() + 1);
            payload.extend_from_slice(command.as_bytes());
            payload.push(b'\r');
            self.write_input(&payload)
        } else {
            self.write_input(command.as_bytes())
        }
    }

    /// Resizes both the underlying PTY (`SIGWINCH`) and the bounded `vt100` grid.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), TerminalError> {
        if self.is_closed() {
            return Err(TerminalError::Closed);
        }
        let cols = cols.max(1);
        let rows = rows.max(1);
        {
            let guard = self.runtime.master.lock();
            let master = guard.as_ref().ok_or(TerminalError::Closed)?;
            master
                .resize(PtySize {
                    rows,
                    cols,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(|err| TerminalError::Pty(format!("failed to resize PTY: {err}")))?;
        }
        self.runtime.grid.lock().resize(cols, rows);
        *self.runtime.size.lock() = (cols, rows);
        Ok(())
    }

    /// Returns current `(cols, rows)` dimensions.
    #[must_use]
    pub fn size(&self) -> (u16, u16) {
        *self.runtime.size.lock()
    }

    /// Clears scrollback history (`Cmd+K`) and snaps viewport to the bottom.
    pub fn clear_scrollback(&self) {
        self.runtime.grid.lock().clear_scrollback();
    }

    /// Sets the scrollback viewport offset (`0` = live bottom).
    pub fn set_scrollback(&self, offset: usize) {
        self.runtime.grid.lock().set_scrollback(offset);
    }

    /// Scrolls viewport by `delta` rows (positive = up into history, negative = down).
    pub fn scroll_by(&self, delta: isize) {
        self.runtime.grid.lock().scroll_by(delta);
    }

    /// Snaps viewport back to the live bottom (`offset = 0`).
    pub fn scroll_to_bottom(&self) {
        self.runtime.grid.lock().scroll_to_bottom();
    }

    /// Returns a render-ready [`TerminalGridSnapshot`] resolved through `palette`.
    #[must_use]
    pub fn snapshot(&self, palette: &AnsiPalette) -> TerminalGridSnapshot {
        self.runtime.grid.lock().snapshot(palette)
    }

    /// Restarts the PTY process with the saved spawn configuration and current `(cols, rows)`.
    ///
    /// Cleanly terminates and reaps the previous child process and cleans up its temporary init
    /// files before starting the replacement session.
    pub fn restart(&mut self) -> Result<mpsc::Receiver<TerminalEvent>, TerminalError> {
        let (cols, rows) = self.size();
        self.spawn_config.cols = cols;
        self.spawn_config.rows = rows;
        self.runtime.close();
        let (new_runtime, rx) = SessionRuntime::spawn(&self.spawn_config)?;
        self.runtime = new_runtime;
        Ok(rx)
    }

    /// Idempotently closes the session, killing and reaping the child process, removing temporary
    /// init files, and freeing parser memory.
    pub fn close(&self) {
        self.runtime.close();
    }

    /// Returns `true` if [`Self::close`] has been invoked.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.runtime.closed.load(Ordering::Acquire)
    }

    /// Returns `true` if the child process has exited or been reaped.
    #[must_use]
    pub fn has_exited(&self) -> bool {
        self.runtime.exited.load(Ordering::Acquire)
    }

    /// Returns the OS process ID of the spawned PTY child, if available.
    #[must_use]
    pub fn child_pid(&self) -> Option<u32> {
        self.runtime.child_pid
    }

    /// Returns the path of the temporary shell init script created for this session, if any.
    #[must_use]
    pub fn init_file_path(&self) -> Option<&std::path::Path> {
        self.runtime.init_file_path.as_deref()
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        self.runtime.close();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn parse_linux_proc_stat_extracts_starttime_and_handles_adversarial_comm() {
        let self_raw = std::fs::read_to_string("/proc/self/stat").expect("read /proc/self/stat");
        let self_stat =
            parse_linux_proc_stat(std::process::id(), &self_raw).expect("parse /proc/self/stat");
        assert_eq!(self_stat.pid, std::process::id());
        assert!(self_stat.pgrp > 0);
        assert!(self_stat.session > 0);
        assert!(self_stat.starttime > 0);

        // Synthetic `/proc/<pid>/stat` with nested parens and whitespace inside `comm`:
        // field 3=S, 4=1, 5=555 (pgrp), 6=555 (session), 7..21 = 15 numeric fields, 22=987654.
        let adversarial = "12345 (((a) Z 1 1 1)) S 1 555 555 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 987654 1024 10";
        let parsed = parse_linux_proc_stat(12345, adversarial).expect("parse adversarial stat");
        assert_eq!(parsed.pid, 12345);
        assert_eq!(parsed.state, 'S');
        assert_eq!(parsed.pgrp, 555);
        assert_eq!(parsed.session, 555);
        assert_eq!(parsed.starttime, 987_654);
    }
}
