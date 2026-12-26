//! Live `portable-pty` integration tests covering F17.1 shell spawning, env hygiene inside
//! real shells, `--init-file` wrapper cleanup, resize, exit-0 vs non-zero auto-close behavior,
//! restart, SIGHUP-trapping kill+reap, and deadlock-free drop during stdout floods.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use kh_core::theme::AnsiPalette;
use kh_terminal::{
    AUTO_CLOSE_MESSAGE, AUTO_CLOSE_NONZERO_SECS, TempInitDir, TerminalEvent, TerminalSession,
    TerminalSpawnConfig,
};
use tokio::sync::mpsc;

async fn collect_until_substring(
    rx: &mut mpsc::Receiver<TerminalEvent>,
    needle: &str,
    timeout: Duration,
) -> String {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut collected = String::new();
    while !collected.contains(needle) {
        let now = tokio::time::Instant::now();
        assert!(
            now < deadline,
            "timed out waiting for `{needle}`; collected so far:\n{collected}"
        );
        let remaining = deadline.saturating_duration_since(now);
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Some(TerminalEvent::Output(bytes))) => {
                collected.push_str(&String::from_utf8_lossy(&bytes));
            }
            Ok(Some(TerminalEvent::Exited { code, .. })) => {
                panic!(
                    "PTY exited unexpectedly with code {code:?} while waiting for `{needle}`; collected:\n{collected}"
                );
            }
            Ok(Some(TerminalEvent::Error(err))) => {
                panic!("PTY error `{err}` while waiting for `{needle}`; collected:\n{collected}");
            }
            Ok(None) => {
                panic!("PTY channel closed while waiting for `{needle}`; collected:\n{collected}");
            }
            Err(_) => {
                panic!("timed out waiting for `{needle}`; collected so far:\n{collected}");
            }
        }
    }
    collected
}

async fn collect_until_exit(
    rx: &mut mpsc::Receiver<TerminalEvent>,
    timeout: Duration,
) -> (String, Option<i32>, Option<u64>) {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut collected = String::new();
    loop {
        let now = tokio::time::Instant::now();
        assert!(
            now < deadline,
            "timed out waiting for Exited event; collected so far:\n{collected}"
        );
        let remaining = deadline.saturating_duration_since(now);
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Some(TerminalEvent::Output(bytes))) => {
                collected.push_str(&String::from_utf8_lossy(&bytes));
            }
            Ok(Some(TerminalEvent::Exited {
                code,
                auto_close_after_secs,
            })) => {
                return (collected, code, auto_close_after_secs);
            }
            Ok(Some(TerminalEvent::Error(err))) => {
                panic!("unexpected PTY error `{err}`; collected:\n{collected}");
            }
            Ok(None) => {
                panic!("channel closed without Exited event; collected:\n{collected}");
            }
            Err(_) => {
                panic!("timed out waiting for Exited event; collected so far:\n{collected}");
            }
        }
    }
}

#[tokio::test]
async fn live_bash_init_wrapper_preserves_sanitized_env_and_cleans_up_temp_file() {
    let temp = TempInitDir::new("live-bash").expect("create temp dir");
    let spaced_bin_dir = temp.path().join("my kubectl bin");
    fs::create_dir_all(&spaced_bin_dir).expect("create spaced bin dir");
    let isolated_home = temp.path().join("fake_home");
    fs::create_dir_all(&isolated_home).expect("create fake home");
    // Simulate a user ~/.bash_profile that tries to overwrite KUBECONFIG and prepend its own PATH.
    fs::write(
        isolated_home.join(".bash_profile"),
        "export KUBECONFIG=/leaked/from/profile\nexport PATH=/usr/local/sbin:$PATH\n",
    )
    .expect("write .bash_profile");

    let base_env = BTreeMap::from([
        ("HOME".to_string(), isolated_home.to_string_lossy().into_owned()),
        ("PATH".to_string(), "/usr/bin:/bin".to_string()),
        ("KUBECONFIG".to_string(), "/host/default".to_string()),
        ("kubeconfig".to_string(), "/host/lower".to_string()),
        ("kUbeconfig".to_string(), "/host/mixed".to_string()),
        ("KUBECONFIG_EXTRA".to_string(), "/host/extra".to_string()),
        ("DEBUG".to_string(), "1".to_string()),
        ("NO_PROXY".to_string(), "localhost,10.0.0.0/8,127.0.0.1".to_string()),
    ]);

    let config = TerminalSpawnConfig {
        shell_override: Some("/bin/bash".to_string()),
        kubeconfig_path: Some(PathBuf::from("/tmp/kh-isolated-cluster.yaml")),
        kubectl_dir: Some(spaced_bin_dir.clone()),
        https_proxy: Some("http://proxy.test:3128".to_string()),
        cwd: Some(isolated_home.to_string_lossy().into_owned()),
        base_env: Some(base_env),
        use_shell_init_wrapper: true,
        ..TerminalSpawnConfig::default()
    };

    let (session, mut rx) = TerminalSession::spawn_local(config).expect("spawn bash PTY");
    let init_file = session
        .init_file_path()
        .expect("bash init wrapper file should exist")
        .to_path_buf();
    assert!(init_file.is_file(), "init file must exist while session is active");

    session
        .send_command(
            "printf 'KC=%s|DBG=%s|NP=%s|HP=%s|TERM=%s|TP=%s|PATH=%s|KCOUNT=%s|%s%s\\n' \
             \"$KUBECONFIG\" \"${DEBUG:-UNSET}\" \"$NO_PROXY\" \"$HTTPS_PROXY\" \"$TERM\" \
             \"$TERM_PROGRAM\" \"$PATH\" \"$(env | grep -ci '^kubeconfig')\" \"BASH_ENV\" \"_DONE\"",
        )
        .expect("send env inspection command");

    let out = collect_until_substring(&mut rx, "|BASH_ENV_DONE", Duration::from_secs(5)).await;
    assert!(
        out.contains("KC=/tmp/kh-isolated-cluster.yaml|"),
        "expected isolated KUBECONFIG preserved past .bash_profile, got:\n{out}"
    );
    assert!(out.contains("DBG=UNSET|"), "DEBUG must be stripped, got:\n{out}");
    assert!(
        out.contains("NP=localhost,127.0.0.1,10.0.0.0/8|"),
        "NO_PROXY must be deduplicated, got:\n{out}"
    );
    assert!(
        out.contains("HP=http://proxy.test:3128|"),
        "HTTPS_PROXY must be set, got:\n{out}"
    );
    assert!(out.contains("TERM=xterm-256color|"), "TERM mismatch:\n{out}");
    assert!(
        out.contains("TP=KubeHorizon|"),
        "TERM_PROGRAM mismatch:\n{out}"
    );
    assert!(
        out.contains(&format!("PATH={}:", spaced_bin_dir.display())),
        "prepended spaced kubectl_dir must be first in PATH, got:\n{out}"
    );
    assert!(
        out.contains("|KCOUNT=1|"),
        "exactly one KUBECONFIG* env var should exist inside child shell, got:\n{out}"
    );

    session.close();
    assert!(
        !init_file.exists(),
        "bash temp init file must be removed immediately on close()"
    );
}

#[tokio::test]
async fn live_sh_interactive_resize_snapshot_and_clear_scrollback() {
    let config = TerminalSpawnConfig {
        cols: 80,
        rows: 30,
        shell_override: Some("/bin/sh".to_string()),
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };

    let (session, mut rx) = TerminalSession::spawn_local(config).expect("spawn /bin/sh PTY");
    assert_eq!(session.size(), (80, 30));

    session.resize(100, 40).expect("resize PTY");
    assert_eq!(session.size(), (100, 40));

    session
        .send_command("stty size; printf '%s%s\\n' MARKER_SIZE _OK")
        .expect("send stty size");
    let out = collect_until_substring(&mut rx, "MARKER_SIZE_OK", Duration::from_secs(5)).await;
    assert!(
        out.contains("40 100"),
        "expected child tty dimensions `40 100`, got:\n{out}"
    );

    let snap = session.snapshot(&AnsiPalette::dark());
    assert_eq!(snap.cols, 100);
    assert_eq!(snap.rows, 40);

    // Produce scrollback and clear it cleanly.
    session
        .send_command(
            "i=0; while [ $i -lt 60 ]; do echo \"scroll-$i\"; i=$((i+1)); done; printf '%s%s\\n' SCROLL _DONE",
        )
        .expect("generate scrollback");
    let _ = collect_until_substring(&mut rx, "SCROLL_DONE", Duration::from_secs(5)).await;
    assert!(session.snapshot(&AnsiPalette::dark()).scrollback_len > 0);

    session.clear_scrollback();
    assert_eq!(session.snapshot(&AnsiPalette::dark()).scrollback_len, 0);

    session.close();
}

#[tokio::test]
async fn exit_zero_has_no_auto_close_banner_and_nonzero_emits_15s_auto_close() {
    // 1. Exit code 0 -> auto_close_after_secs == None, NO countdown banner.
    let zero_cfg = TerminalSpawnConfig {
        custom_program: Some(PathBuf::from("/bin/sh")),
        custom_args: vec!["-c".to_string(), "echo CLEAN_ZERO_EXIT; exit 0".to_string()],
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };
    let (session_zero, mut rx_zero) = TerminalSession::spawn_local(zero_cfg).expect("spawn exit 0");
    let (out_zero, code_zero, auto_close_zero) =
        collect_until_exit(&mut rx_zero, Duration::from_secs(5)).await;

    assert!(out_zero.contains("CLEAN_ZERO_EXIT"));
    assert!(!out_zero.contains(AUTO_CLOSE_MESSAGE));
    assert_eq!(code_zero, Some(0));
    assert_eq!(auto_close_zero, None);
    let snap_zero = session_zero.snapshot(&AnsiPalette::dark());
    let grid_text_zero: String = snap_zero
        .lines
        .iter()
        .map(|row| row.plain_text())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!grid_text_zero.contains(AUTO_CLOSE_MESSAGE));
    session_zero.close();

    // 2. Non-zero exit (42) -> auto_close_after_secs == Some(15) + verbatim banner in output & grid.
    let err_cfg = TerminalSpawnConfig {
        custom_program: Some(PathBuf::from("/bin/sh")),
        custom_args: vec!["-c".to_string(), "echo BOOM_ERR_EXIT; exit 42".to_string()],
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };
    let (session_err, mut rx_err) = TerminalSession::spawn_local(err_cfg).expect("spawn exit 42");
    let (out_err, code_err, auto_close_err) =
        collect_until_exit(&mut rx_err, Duration::from_secs(5)).await;

    assert!(out_err.contains("BOOM_ERR_EXIT"));
    assert!(out_err.contains(AUTO_CLOSE_MESSAGE));
    assert_eq!(code_err, Some(42));
    assert_eq!(auto_close_err, Some(AUTO_CLOSE_NONZERO_SECS));

    let snap_err = session_err.snapshot(&AnsiPalette::dark());
    let grid_text_err: String = snap_err
        .lines
        .iter()
        .map(|row| row.plain_text())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        grid_text_err.contains(AUTO_CLOSE_MESSAGE),
        "auto-close countdown banner must be rendered in TerminalGrid, got:\n{grid_text_err}"
    );
    session_err.close();
}

#[tokio::test]
async fn restart_spawns_fresh_session_preserving_resized_dimensions() {
    let config = TerminalSpawnConfig {
        cols: 80,
        rows: 24,
        shell_override: Some("/bin/sh".to_string()),
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };
    let (mut session, mut rx1) = TerminalSession::spawn_local(config).expect("spawn initial sh");
    let first_pid = session.child_pid();

    session.resize(96, 32).expect("resize before restart");
    session.send_command("exit 0").expect("exit first shell");
    let (_, code, _) = collect_until_exit(&mut rx1, Duration::from_secs(5)).await;
    assert_eq!(code, Some(0));

    let mut rx2 = session.restart().expect("restart session");
    assert_eq!(session.size(), (96, 32));
    assert_ne!(session.child_pid(), first_pid);

    session
        .send_command("printf '%s%s\\n' RESTARTED_LIVE _OK")
        .expect("send command after restart");
    let out = collect_until_substring(&mut rx2, "RESTARTED_LIVE_OK", Duration::from_secs(5)).await;
    assert!(out.contains("RESTARTED_LIVE_OK"));

    session.close();
}

#[tokio::test]
async fn drop_kills_and_reaps_sighup_trapping_child_without_zombie() {
    let config = TerminalSpawnConfig {
        custom_program: Some(PathBuf::from("/bin/sh")),
        custom_args: vec![
            "-c".to_string(),
            "trap '' HUP; echo TRAP_READY; exec sleep 60".to_string(),
        ],
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };

    let (session, mut rx) = TerminalSession::spawn_local(config).expect("spawn trap child");
    let pid = session.child_pid().expect("child PID should exist");
    let _ = collect_until_substring(&mut rx, "TRAP_READY", Duration::from_secs(5)).await;

    let started = Instant::now();
    drop(session);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "Drop must escalate SIGHUP->SIGKILL and reap promptly, took {elapsed:?}"
    );

    #[cfg(target_os = "linux")]
    {
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        // Verify process is completely reaped (not alive and not a defunct zombie).
        let deadline = Instant::now() + Duration::from_millis(500);
        while proc_dir.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !proc_dir.exists(),
            "child pid {pid} still exists in /proc after Drop (zombie or alive leak!)"
        );
    }
}

#[tokio::test]
async fn drop_does_not_deadlock_during_stdout_flood_with_unread_channel() {
    let config = TerminalSpawnConfig {
        custom_program: Some(PathBuf::from("/bin/sh")),
        custom_args: vec![
            "-c".to_string(),
            "yes KH_TERMINAL_FLOOD_LINE_0123456789".to_string(),
        ],
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };

    let (session, _unread_rx) = TerminalSession::spawn_local(config).expect("spawn flood child");
    let pid = session.child_pid().expect("flood child pid");

    // Deliberately stop reading `_unread_rx` so the bounded 256-slot channel saturates completely.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let started = Instant::now();
    drop(session);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "Drop must never deadlock when bounded channel is full, took {elapsed:?}"
    );

    #[cfg(target_os = "linux")]
    {
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        let deadline = Instant::now() + Duration::from_millis(500);
        while proc_dir.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !proc_dir.exists(),
            "flood child pid {pid} must be killed and reaped after Drop"
        );
    }
}

#[tokio::test]
async fn signal_termination_emits_none_code_and_15s_auto_close() {
    let config = TerminalSpawnConfig {
        custom_program: Some(PathBuf::from("/bin/sh")),
        custom_args: vec!["-c".to_string(), "echo ABOUT_TO_SIGKILL; kill -9 $$".to_string()],
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };

    let (session, mut rx) = TerminalSession::spawn_local(config).expect("spawn sigkill child");
    let (out, code, auto_close) = collect_until_exit(&mut rx, Duration::from_secs(5)).await;
    assert!(out.contains("ABOUT_TO_SIGKILL"));
    assert!(out.contains(AUTO_CLOSE_MESSAGE));
    assert_eq!(code, None);
    assert_eq!(auto_close, Some(AUTO_CLOSE_NONZERO_SECS));
    session.close();
}

#[tokio::test]
async fn concurrent_write_input_256kib_and_close_never_deadlocks() {
    use std::sync::Arc;
    use kh_terminal::TerminalError;

    let config = TerminalSpawnConfig {
        custom_program: Some(PathBuf::from("/bin/sleep")),
        custom_args: vec!["30".to_string()],
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };
    let (session, _rx) = TerminalSession::spawn_local(config).expect("spawn sleep 30");
    let pid = session.child_pid().expect("sleep child pid");
    let session = Arc::new(session);

    let writer_session = Arc::clone(&session);
    let writer_thread = std::thread::spawn(move || {
        let payload = b"0123456789abcdef0123456789abcde\n".repeat(8192); // 256 KiB
        writer_session.write_input(&payload)
    });

    // Give writer time to saturate the kernel PTY buffer + bounded queue.
    tokio::time::sleep(Duration::from_millis(150)).await;

    let started = Instant::now();
    session.close();
    let close_elapsed = started.elapsed();
    assert!(
        close_elapsed < Duration::from_secs(2),
        "close() must not deadlock when write_input() is stalled; took {close_elapsed:?}"
    );

    let write_res = writer_thread
        .join()
        .expect("writer thread should not panic");
    assert!(
        matches!(write_res, Err(TerminalError::Closed)),
        "blocked write_input() must wake and return Err(Closed) on close(), got: {write_res:?}"
    );

    #[cfg(target_os = "linux")]
    {
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        let deadline = Instant::now() + Duration::from_millis(500);
        while proc_dir.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !proc_dir.exists(),
            "sleep child pid {pid} must be terminated and reaped after close()"
        );
    }
}

#[tokio::test]
async fn concurrent_close_from_two_threads_waits_for_teardown_completion() {
    use std::sync::Arc;

    let config = TerminalSpawnConfig {
        custom_program: Some(PathBuf::from("/bin/sh")),
        custom_args: vec![
            "-c".to_string(),
            "trap '' HUP; echo CONC_CLOSE_READY; exec sleep 60".to_string(),
        ],
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };
    let (session, mut rx) = TerminalSession::spawn_local(config).expect("spawn trap child");
    let pid = session.child_pid().expect("child pid");
    let _ = collect_until_substring(&mut rx, "CONC_CLOSE_READY", Duration::from_secs(5)).await;

    let session = Arc::new(session);
    let s1 = Arc::clone(&session);
    let s2 = Arc::clone(&session);

    let t1 = std::thread::spawn(move || s1.close());
    // Let Thread 1 enter the 200ms SIGHUP->SIGKILL grace period before Thread 2 calls close().
    std::thread::sleep(Duration::from_millis(40));

    let t2 = std::thread::spawn(move || {
        s2.close();
        let exited_on_return = s2.has_exited();
        #[cfg(target_os = "linux")]
        let proc_alive_on_return = PathBuf::from(format!("/proc/{pid}")).exists();
        #[cfg(not(target_os = "linux"))]
        let proc_alive_on_return = false;
        (exited_on_return, proc_alive_on_return)
    });

    t1.join().expect("thread 1 join");
    let (exited_on_return, proc_alive_on_return) = t2.join().expect("thread 2 join");
    assert!(
        exited_on_return,
        "second concurrent close() must wait until teardown marks child exited"
    );
    assert!(
        !proc_alive_on_return,
        "child pid {pid} must already be reaped when second concurrent close() returns"
    );
}

#[tokio::test]
async fn exited_event_delivered_reliably_under_channel_backpressure() {
    let config = TerminalSpawnConfig {
        custom_program: Some(PathBuf::from("/bin/bash")),
        custom_args: vec![
            "-c".to_string(),
            "line=$(printf '%04095d' 0); i=0; while [ $i -lt 300 ]; do printf '%s\\n' \"$line\"; i=$((i+1)); done; exit 42".to_string(),
        ],
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };
    let (session, mut rx) = TerminalSession::spawn_local(config).expect("spawn burst child");

    // Wait for child to exit while NOT draining `rx`, then pause 400ms (> old 200ms drop timeout).
    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while !session.has_exited() {
        assert!(
            Instant::now() < wait_deadline,
            "timed out waiting for burst child to exit"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Now drain `rx`: `TerminalEvent::Exited` MUST still be delivered reliably!
    let (out, code, auto_close) = collect_until_exit(&mut rx, Duration::from_secs(5)).await;
    assert_eq!(code, Some(42));
    assert_eq!(auto_close, Some(AUTO_CLOSE_NONZERO_SECS));
    assert!(
        out.contains(AUTO_CLOSE_MESSAGE),
        "auto-close banner should be delivered before Exited even after backpressure"
    );

    let snap = session.snapshot(&AnsiPalette::dark());
    let grid_text: String = snap
        .lines
        .iter()
        .map(|row| row.plain_text())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(grid_text.contains(AUTO_CLOSE_MESSAGE));
    session.close();
}

#[tokio::test]
async fn drop_kills_sighup_trapping_grandchildren_and_background_jobs_without_orphans() {
    let temp = TempInitDir::new("grandchild-reap").expect("temp dir");

    // Variant 1: SIGHUP-trapping child spawning a grandchild `sleep 60` in the same process group.
    let gpid_file_1 = temp.path().join("gpid1");
    let cfg1 = TerminalSpawnConfig {
        custom_program: Some(PathBuf::from("/bin/bash")),
        custom_args: vec![
            "-c".to_string(),
            format!(
                "trap '' HUP; /bin/sh -c 'echo $$ > \"{}\"; echo GPID1_READY; exec sleep 60'; echo done",
                gpid_file_1.display()
            ),
        ],
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };
    let (session1, mut rx1) = TerminalSession::spawn_local(cfg1).expect("spawn variant 1");
    let child_pid_1 = session1.child_pid().expect("child_pid_1");
    let _ = collect_until_substring(&mut rx1, "GPID1_READY", Duration::from_secs(5)).await;
    let gpid1: u32 = fs::read_to_string(&gpid_file_1)
        .expect("read gpid1")
        .trim()
        .parse()
        .expect("parse gpid1");
    assert_ne!(gpid1, child_pid_1);

    // Variant 2: job-control bash (`-m`) placing a SIGHUP-trapping background job in its own PGID
    // inside the same PTY session.
    let gpid_file_2 = temp.path().join("gpid2");
    let cfg2 = TerminalSpawnConfig {
        custom_program: Some(PathBuf::from("/bin/bash")),
        custom_args: vec![
            "-m".to_string(),
            "-c".to_string(),
            format!(
                "(trap '' HUP; /bin/sh -c 'echo $$ > \"{}\"; echo GPID2_READY; exec sleep 60') & wait",
                gpid_file_2.display()
            ),
        ],
        use_shell_init_wrapper: false,
        ..TerminalSpawnConfig::default()
    };
    let (session2, mut rx2) = TerminalSession::spawn_local(cfg2).expect("spawn variant 2");
    let child_pid_2 = session2.child_pid().expect("child_pid_2");
    let _ = collect_until_substring(&mut rx2, "GPID2_READY", Duration::from_secs(5)).await;
    let gpid2: u32 = fs::read_to_string(&gpid_file_2)
        .expect("read gpid2")
        .trim()
        .parse()
        .expect("parse gpid2");
    assert_ne!(gpid2, child_pid_2);

    #[cfg(target_os = "linux")]
    {
        assert!(PathBuf::from(format!("/proc/{gpid1}")).exists());
        assert!(PathBuf::from(format!("/proc/{gpid2}")).exists());
    }

    drop(session1);
    drop(session2);

    #[cfg(target_os = "linux")]
    {
        for pid in [child_pid_1, gpid1, child_pid_2, gpid2] {
            let proc_dir = PathBuf::from(format!("/proc/{pid}"));
            let deadline = Instant::now() + Duration::from_secs(1);
            while proc_dir.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !proc_dir.exists(),
                "process {pid} leaked (still exists in /proc after Drop!)"
            );
        }
    }
}

#[test]
fn consecutive_spawn_and_drop_leaks_zero_fds_threads_or_temp_files() {
    #[cfg(target_os = "linux")]
    fn count_entries(dir: &str) -> usize {
        fs::read_dir(dir).map(|rd| rd.count()).unwrap_or(0)
    }

    // Warm up once so any one-time std/locale initialization settles.
    {
        let cfg = TerminalSpawnConfig {
            shell_override: Some("/bin/sh".to_string()),
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("warmup spawn");
        session.close();
    }

    #[cfg(target_os = "linux")]
    let baseline_fds = count_entries("/proc/self/fd");
    #[cfg(target_os = "linux")]
    let baseline_threads = count_entries("/proc/self/task");

    for _ in 0..8 {
        let cfg = TerminalSpawnConfig {
            shell_override: Some("/bin/bash".to_string()),
            use_shell_init_wrapper: true,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn bash");
        let init_path = session
            .init_file_path()
            .expect("bash init file path")
            .to_path_buf();
        assert!(init_path.is_file());
        session.send_command("echo PING").expect("send_command");
        std::thread::sleep(Duration::from_millis(15));
        drop(session);
        assert!(
            !init_path.exists(),
            "temp init file must be removed immediately on drop"
        );
    }

    #[cfg(target_os = "linux")]
    {
        let after_fds = count_entries("/proc/self/fd");
        let after_threads = count_entries("/proc/self/task");
        assert_eq!(
            after_fds, baseline_fds,
            "FD leak across 8 spawn+drop cycles: before={baseline_fds}, after={after_fds}"
        );
        assert_eq!(
            after_threads, baseline_threads,
            "OS thread leak across 8 spawn+drop cycles: before={baseline_threads}, after={after_threads}"
        );
    }
}

#[cfg(target_os = "linux")]
fn snapshot_linux_process_resources() -> (usize, usize, usize, Vec<String>) {
    let mut total_fds = 0usize;
    let mut ptmx_fds = 0usize;
    if let Ok(entries) = fs::read_dir("/proc/self/fd") {
        for entry in entries.flatten() {
            total_fds += 1;
            if let Ok(target) = fs::read_link(entry.path())
                && target.to_string_lossy().contains("ptmx")
            {
                ptmx_fds += 1;
            }
        }
    }

    let mut total_threads = 0usize;
    let mut kh_threads = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            total_threads += 1;
            if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
                let name = comm.trim();
                if name.starts_with("kh-pty-") {
                    kh_threads.push(name.to_string());
                }
            }
        }
    }

    (total_fds, ptmx_fds, total_threads, kh_threads)
}

#[cfg(target_os = "linux")]
fn assert_zero_resource_leaks(
    context: &str,
    baseline: (usize, usize, usize, Vec<String>),
) {
    let (base_fds, base_ptmx, base_threads, _) = baseline;
    // Allow tiny scheduler settle for recently joined thread entries in `/proc/self/task`.
    let settle_deadline = Instant::now() + Duration::from_millis(250);
    let mut current = snapshot_linux_process_resources();
    while (current.0 != base_fds
        || current.1 != base_ptmx
        || current.2 != base_threads
        || !current.3.is_empty())
        && Instant::now() < settle_deadline
    {
        std::thread::sleep(Duration::from_millis(10));
        current = snapshot_linux_process_resources();
    }

    assert_eq!(
        current.0, base_fds,
        "{context}: FD leak detected (baseline={base_fds}, current={})",
        current.0
    );
    assert_eq!(
        current.1, base_ptmx,
        "{context}: /dev/ptmx FD leak detected (baseline={base_ptmx}, current={})",
        current.1
    );
    assert_eq!(
        current.2, base_threads,
        "{context}: OS thread leak detected (baseline={base_threads}, current={}, kh_threads={:?})",
        current.2, current.3
    );
    assert!(
        current.3.is_empty(),
        "{context}: residual kh-pty-* threads remained: {:?}",
        current.3
    );
}

#[test]
fn stalled_256kib_writes_and_slow_drain_leak_zero_fds_ptmx_or_threads() {
    use std::sync::Arc;
    use kh_terminal::TerminalError;

    // Warm up one session so one-time runtime/locale initialization settles before baseline.
    {
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/sh")),
            custom_args: vec!["-c".to_string(), "exit 0".to_string()],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("warmup spawn");
        session.close();
    }

    #[cfg(target_os = "linux")]
    let baseline = snapshot_linux_process_resources();

    let payload_256k = b"0123456789abcdef0123456789abcde\n".repeat(8_192);
    assert_eq!(payload_256k.len(), 256 * 1024);

    // 1. 3x raw-mode non-reading child (`stty raw -echo; exec sleep 30`) + 256 KiB write + close().
    for cycle in 0..3 {
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/sh")),
            custom_args: vec![
                "-c".to_string(),
                "stty raw -echo; exec sleep 30".to_string(),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn raw sleep");
        let pid = session.child_pid().expect("raw sleep pid");
        let session = Arc::new(session);
        let writer_session = Arc::clone(&session);
        let data = payload_256k.clone();
        let writer_thread = std::thread::spawn(move || writer_session.write_input(&data));

        std::thread::sleep(Duration::from_millis(150));
        let started = Instant::now();
        session.close();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "raw-mode cycle {cycle} close() took {:?}",
            started.elapsed()
        );
        let write_res = writer_thread.join().expect("join raw writer");
        assert!(
            matches!(write_res, Err(TerminalError::Closed)),
            "expected Err(Closed) on raw cycle {cycle}, got: {write_res:?}"
        );

        #[cfg(target_os = "linux")]
        {
            assert!(
                !PathBuf::from(format!("/proc/{pid}")).exists(),
                "raw sleep pid {pid} must be reaped"
            );
            // Verify zero leaks IMMEDIATELY after `session.close()`, BEFORE `drop(session)`!
            if cycle == 0 {
                assert_zero_resource_leaks("raw-mode after close() before drop()", baseline.clone());
            }
        }
        drop(session);
    }

    // 2. 3x canonical-mode `/bin/sleep 30` + 256 KiB write + close().
    for cycle in 0..3 {
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/sleep")),
            custom_args: vec!["30".to_string()],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn canonical sleep");
        let session = Arc::new(session);
        let writer_session = Arc::clone(&session);
        let data = payload_256k.clone();
        let writer_thread = std::thread::spawn(move || writer_session.write_input(&data));

        std::thread::sleep(Duration::from_millis(150));
        let started = Instant::now();
        session.close();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "canonical cycle {cycle} close() took {:?}",
            started.elapsed()
        );
        let write_res = writer_thread.join().expect("join canonical writer");
        assert!(
            matches!(write_res, Err(TerminalError::Closed)),
            "expected Err(Closed) on canonical cycle {cycle}, got: {write_res:?}"
        );
        drop(session);
    }

    // 3. Natural exit (`/bin/sleep 0.3`) + concurrent 256 KiB write -> Err(Closed) + close().
    {
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/sleep")),
            custom_args: vec!["0.3".to_string()],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn natural exit sleep");
        let session = Arc::new(session);
        let writer_session = Arc::clone(&session);
        let data = payload_256k.clone();
        let writer_thread = std::thread::spawn(move || writer_session.write_input(&data));

        let write_res = writer_thread.join().expect("join natural exit writer");
        assert!(
            matches!(write_res, Err(TerminalError::Closed)),
            "natural exit stalled write must return Err(Closed), got: {write_res:?}"
        );
        session.close();
        drop(session);
    }

    // 4. 4 concurrent writer threads (64 KiB each) on `stty raw -echo; exec sleep 30` + close().
    {
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/sh")),
            custom_args: vec![
                "-c".to_string(),
                "stty raw -echo; exec sleep 30".to_string(),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn 4-writer sleep");
        let session = Arc::new(session);
        let payload_64k = payload_256k[..64 * 1024].to_vec();
        let mut handles = Vec::new();
        for _ in 0..4 {
            let sw = Arc::clone(&session);
            let data = payload_64k.clone();
            handles.push(std::thread::spawn(move || sw.write_input(&data)));
        }

        std::thread::sleep(Duration::from_millis(150));
        session.close();
        for handle in handles {
            let res = handle.join().expect("join concurrent writer");
            assert!(
                matches!(res, Err(TerminalError::Closed)),
                "concurrent writer must wake with Err(Closed), got: {res:?}"
            );
        }
        drop(session);
    }

    // 5. Slow-draining consumer reading 64 KiB in 4 KiB / 10ms steps: `write_input` returns Ok(())
    //    and every single byte matches verbatim.
    {
        let temp = TempInitDir::new("pty-slow-drain").expect("temp dir");
        let out_file = temp.path().join("drained.bin");
        let script = format!(
            "stty raw -echo; printf 'SLOW_READY\\n'; \
             i=0; while [ $i -lt 16 ]; do \
               dd bs=4096 count=1 iflag=fullblock 2>/dev/null; \
               sleep 0.01; \
               i=$((i+1)); \
             done > \"{}\"",
            out_file.display()
        );
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/sh")),
            custom_args: vec!["-c".to_string(), script],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, mut rx) = TerminalSession::spawn_local(cfg).expect("spawn slow drainer");
        let ready_deadline = Instant::now() + Duration::from_secs(5);
        let mut ready_buf = String::new();
        while !ready_buf.contains("SLOW_READY") {
            assert!(
                Instant::now() < ready_deadline,
                "timed out waiting for SLOW_READY; got: {ready_buf}"
            );
            while let Ok(ev) = rx.try_recv() {
                if let TerminalEvent::Output(bytes) = ev {
                    ready_buf.push_str(&String::from_utf8_lossy(&bytes));
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        let expected = payload_256k[..64 * 1024].to_vec();
        session
            .write_input(&expected)
            .expect("64 KiB write to slow-draining consumer must succeed");

        let exit_deadline = Instant::now() + Duration::from_secs(5);
        while !session.has_exited() {
            assert!(
                Instant::now() < exit_deadline,
                "slow drainer did not exit after receiving 64 KiB"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let received = fs::read(&out_file).expect("read drained.bin");
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        session.close();
    }

    #[cfg(target_os = "linux")]
    assert_zero_resource_leaks("stalled_256kib_writes_and_slow_drain final", baseline);
}

#[test]
fn close_and_drop_reap_background_jobs_after_parent_exit_without_leaking_reader_or_fds() {
    fn wait_for_pid_file(path: &std::path::Path, timeout: Duration) -> u32 {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(raw) = fs::read_to_string(path)
                && let Ok(pid) = raw.trim().parse::<u32>()
            {
                return pid;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for pid file {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    // Warm up one session so one-time initialization settles.
    {
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/sh")),
            custom_args: vec!["-c".to_string(), "exit 0".to_string()],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("warmup spawn");
        session.close();
    }

    #[cfg(target_os = "linux")]
    let baseline = snapshot_linux_process_resources();
    let temp = TempInitDir::new("pty-post-reap-orphans").expect("temp dir");

    // 1. 3x already-reaped parent with SIGHUP-ignoring background job holding PTY slave FD open.
    for cycle in 0..3 {
        let pid_file = temp.path().join(format!("bg_tty_{cycle}.pid"));
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap '' HUP; (sleep 60) & echo $! > \"{}\"; exit 0",
                    pid_file.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn post-reap bg tty");
        let gpid = wait_for_pid_file(&pid_file, Duration::from_secs(5));
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        while !session.has_exited() {
            assert!(
                Instant::now() < exit_deadline,
                "cycle {cycle} direct child did not exit"
            );
            std::thread::sleep(Duration::from_millis(15));
        }
        drop(session);

        #[cfg(target_os = "linux")]
        assert!(
            !PathBuf::from(format!("/proc/{gpid}")).exists(),
            "cycle {cycle}: background job {gpid} survived Drop after parent exit"
        );
    }

    // 2. Zombie-parent race: close() runs immediately after child writes pidfile (before reaper
    //    reaps zombie parent).
    {
        let pid_file = temp.path().join("bg_zombie.pid");
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap '' HUP; (sleep 60) & echo $! > \"{}\"; exit 0",
                    pid_file.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn zombie race");
        let gpid = wait_for_pid_file(&pid_file, Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
        session.close();

        #[cfg(target_os = "linux")]
        {
            assert!(
                !PathBuf::from(format!("/proc/{gpid}")).exists(),
                "zombie-race background job {gpid} survived close()"
            );
            assert_zero_resource_leaks("zombie-race after close() before drop()", baseline.clone());
        }
        drop(session);
    }

    // 3. Closed-FD background job in the same session surviving after parent exit (`reader_eof == true`).
    {
        let pid_file = temp.path().join("bg_closed_fd.pid");
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap '' HUP; (sleep 60 </dev/null >/dev/null 2>&1) & echo $! > \"{}\"; exit 0",
                    pid_file.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn closed-fd bg job");
        let gpid = wait_for_pid_file(&pid_file, Duration::from_secs(5));
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        while !session.has_exited() {
            assert!(
                Instant::now() < exit_deadline,
                "closed-fd direct child did not exit"
            );
            std::thread::sleep(Duration::from_millis(15));
        }
        drop(session);

        #[cfg(target_os = "linux")]
        assert!(
            !PathBuf::from(format!("/proc/{gpid}")).exists(),
            "closed-FD background job {gpid} survived Drop after parent exit"
        );
    }

    // 4. `setsid` background job holding PTY slave FD open across a new session ID.
    {
        let pid_file = temp.path().join("bg_setsid.pid");
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap '' HUP; setsid sleep 60 & echo $! > \"{}\"; exit 0",
                    pid_file.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn setsid bg job");
        let gpid = wait_for_pid_file(&pid_file, Duration::from_secs(5));
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        while !session.has_exited() {
            assert!(
                Instant::now() < exit_deadline,
                "setsid direct child did not exit"
            );
            std::thread::sleep(Duration::from_millis(15));
        }
        drop(session);

        #[cfg(target_os = "linux")]
        assert!(
            !PathBuf::from(format!("/proc/{gpid}")).exists(),
            "setsid PTY-holding background job {gpid} survived Drop after parent exit"
        );
    }

    #[cfg(target_os = "linux")]
    assert_zero_resource_leaks("post_reap_background_jobs final", baseline);
}

#[test]
fn close_reaps_fork_before_exit_and_hup_trap_spawner_without_proc_race_orphans() {
    fn wait_for_file(path: &std::path::Path, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while !path.exists() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(target_os = "linux")]
    fn assert_pidfile_reaped(label: &str, pid_file: &std::path::Path) {
        let Ok(raw) = fs::read_to_string(pid_file) else {
            return;
        };
        let Ok(pid) = raw.trim().parse::<u32>() else {
            return;
        };
        if PathBuf::from(format!("/proc/{pid}")).exists() {
            let _ = std::process::Command::new("kill")
                .args(["-9", &pid.to_string()])
                .status();
            panic!("{label}: background process {pid} survived close() (Linux /proc TOCTOU leak)");
        }
    }

    // Warm up one session so one-time initialization settles before taking resource baseline.
    {
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/sh")),
            custom_args: vec!["-c".to_string(), "exit 0".to_string()],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("warmup spawn");
        session.close();
    }

    #[cfg(target_os = "linux")]
    let baseline = snapshot_linux_process_resources();
    let temp = TempInitDir::new("pty-proc-toctou-race").expect("temp dir");

    // 1. 15 iterations of ordinary fork-before-exit (`R3` reproducer): parent ignores HUP,
    //    sleeps 15ms, forks `sleep 60 &`, writes PID, and exits while `close()` runs at 14..18ms.
    for run in 0..15u64 {
        let pid_file = temp.path().join(format!("r3_{run}.pid"));
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap '' HUP; sleep 0.015; sleep 60 & echo $! > \"{}\"; exit 0",
                    pid_file.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn R3 fork-before-exit");
        std::thread::sleep(Duration::from_millis(14 + (run % 5)));
        session.close();
        drop(session);
        std::thread::sleep(Duration::from_millis(25));

        #[cfg(target_os = "linux")]
        assert_pidfile_reaped(&format!("R3 run {run}"), &pid_file);
    }

    // 2. 5 iterations of live-parent HUP-trap spawner (`R1`): parent catches SIGHUP, forks
    //    `sleep 60 &`, and immediately exits during the grace window.
    for run in 0..5u64 {
        let ready_file = temp.path().join(format!("r1_{run}.ready"));
        let pid_file = temp.path().join(format!("r1_{run}.pid"));
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap 'sleep 60 & echo $! > \"{}\"; exit 0' HUP; echo OK > \"{}\"; sleep 30",
                    pid_file.display(),
                    ready_file.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn R1 hup-trap spawner");
        wait_for_file(&ready_file, Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(15));
        session.close();
        drop(session);
        std::thread::sleep(Duration::from_millis(25));

        assert!(
            pid_file.exists(),
            "R1 run {run}: HUP trap should have fired and spawned background sleep before SIGKILL"
        );
        #[cfg(target_os = "linux")]
        assert_pidfile_reaped(&format!("R1 run {run}"), &pid_file);
    }

    // 3. 5 iterations of post-reap HUP-trap spawner (`R2`): enable job control (`-m`) so the
    //    background subshell gets its own PGID and survives session-leader exit with its HUP trap
    //    armed; `close()` then sends SIGHUP post-reap, triggering the trap to fork `sleep 60 &`
    //    and immediately exit during the post-reap grace loop.
    for run in 0..5u64 {
        let ready_file = temp.path().join(format!("r2_{run}.ready"));
        let pid_file = temp.path().join(format!("r2_{run}.pid"));
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-m".to_string(),
                "-c".to_string(),
                format!(
                    "(trap 'sleep 60 & echo $! > \"{}\"; exit 0' HUP; echo OK > \"{}\"; sleep 30) & until [ -f \"{}\" ]; do sleep 0.005; done; sleep 0.01; exit 0",
                    pid_file.display(),
                    ready_file.display(),
                    ready_file.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) =
            TerminalSession::spawn_local(cfg).expect("spawn R2 post-reap hup-trap spawner");
        wait_for_file(&ready_file, Duration::from_secs(5));
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        while !session.has_exited() {
            assert!(
                Instant::now() < exit_deadline,
                "R2 run {run} direct child did not exit"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        session.close();
        drop(session);
        std::thread::sleep(Duration::from_millis(25));

        assert!(
            pid_file.exists(),
            "R2 run {run}: post-reap HUP trap should have fired and spawned background sleep before SIGKILL"
        );
        #[cfg(target_os = "linux")]
        assert_pidfile_reaped(&format!("R2 run {run}"), &pid_file);
    }

    #[cfg(target_os = "linux")]
    assert_zero_resource_leaks("fork_before_exit_and_hup_trap_spawner final", baseline);
}

#[cfg(target_os = "linux")]
#[test]
fn close_reaps_multi_stage_wrappers_closed_fd_subshells_and_output_during_close() {
    fn wait_for_file(path: &std::path::Path, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while !path.exists() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn snapshot_linux_resources_with_pipes() -> (usize, usize, usize, usize, Vec<String>) {
        let mut total_fds = 0usize;
        let mut ptmx_fds = 0usize;
        let mut pipe_fds = 0usize;
        if let Ok(entries) = fs::read_dir("/proc/self/fd") {
            for entry in entries.flatten() {
                total_fds += 1;
                if let Ok(target) = fs::read_link(entry.path()) {
                    let s = target.to_string_lossy();
                    if s.contains("ptmx") {
                        ptmx_fds += 1;
                    } else if s.starts_with("pipe:[") {
                        pipe_fds += 1;
                    }
                }
            }
        }
        let (_, _, total_threads, kh_threads) = snapshot_linux_process_resources();
        (total_fds, ptmx_fds, pipe_fds, total_threads, kh_threads)
    }

    fn assert_zero_leaks_with_pipes(
        context: &str,
        baseline: &(usize, usize, usize, usize, Vec<String>),
    ) {
        let (base_fds, base_ptmx, base_pipes, base_threads, _) = *baseline;
        let settle_deadline = Instant::now() + Duration::from_millis(250);
        let mut cur = snapshot_linux_resources_with_pipes();
        while (cur.0 != base_fds
            || cur.1 != base_ptmx
            || cur.2 != base_pipes
            || cur.3 != base_threads
            || !cur.4.is_empty())
            && Instant::now() < settle_deadline
        {
            std::thread::sleep(Duration::from_millis(10));
            cur = snapshot_linux_resources_with_pipes();
        }
        assert_eq!(
            cur.0, base_fds,
            "{context}: FD leak (base={base_fds}, cur={})",
            cur.0
        );
        assert_eq!(
            cur.1, base_ptmx,
            "{context}: /dev/ptmx leak (base={base_ptmx}, cur={})",
            cur.1
        );
        assert_eq!(
            cur.2, base_pipes,
            "{context}: pipe FD leak (base={base_pipes}, cur={})",
            cur.2
        );
        assert_eq!(
            cur.3, base_threads,
            "{context}: thread leak (base={base_threads}, cur={}, kh={:?})",
            cur.3, cur.4
        );
        assert!(
            cur.4.is_empty(),
            "{context}: residual kh-pty-* threads: {:?}",
            cur.4
        );
    }

    fn assert_pidfile_dead(label: &str, pid_file: &std::path::Path) {
        let Ok(raw) = fs::read_to_string(pid_file) else {
            return;
        };
        let Ok(pid) = raw.trim().parse::<u32>() else {
            return;
        };
        if PathBuf::from(format!("/proc/{pid}")).exists() {
            let _ = std::process::Command::new("kill")
                .args(["-9", &pid.to_string()])
                .status();
            panic!("{label}: orphaned process {pid} survived close() (C1-R4-1 leak)");
        }
    }

    // Warm up once before capturing process resource baseline.
    {
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/sh")),
            custom_args: vec!["-c".to_string(), "exit 0".to_string()],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("warmup spawn");
        session.close();
    }

    let baseline = snapshot_linux_resources_with_pipes();
    let temp = TempInitDir::new("pty-c1-r4-1").expect("temp dir");

    // 1. PURE BASH 4 (25x): 2-stage `/bin/sh` wrapper holding `/dev/pts/N` open.
    for run in 0..25u64 {
        let ready = temp.path().join(format!("pb4_{run}.ready"));
        let pid_file = temp.path().join(format!("pb4_{run}.pid"));
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap '' HUP; /bin/sh -c \"/bin/sh -c 'sleep 60 & echo \\$! > \\\"{}\\\"' &\" & echo OK > \"{}\"; exit 0",
                    pid_file.display(),
                    ready.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn PURE BASH 4");
        wait_for_file(&ready, Duration::from_secs(5));
        session.close();
        assert_zero_leaks_with_pipes(&format!("PURE BASH 4 run {run} before drop"), &baseline);
        drop(session);
        std::thread::sleep(Duration::from_millis(30));
        assert_pidfile_dead(&format!("PURE BASH 4 run {run}"), &pid_file);
        assert_zero_leaks_with_pipes(&format!("PURE BASH 4 run {run} after drop"), &baseline);
    }

    // 2a. PURE BASH 3 immediate-close (25x): closed-FD nested subshells.
    for run in 0..25u64 {
        let ready = temp.path().join(format!("pb3_imm_{run}.ready"));
        let pid_file = temp.path().join(format!("pb3_imm_{run}.pid"));
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap '' HUP; ( ( (sleep 60 </dev/null >/dev/null 2>&1 & echo $! > \"{}\") & ) & ) </dev/null >/dev/null 2>&1 & echo OK > \"{}\"; exit 0",
                    pid_file.display(),
                    ready.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn PURE BASH 3 imm");
        wait_for_file(&ready, Duration::from_secs(5));
        session.close();
        assert_zero_leaks_with_pipes(
            &format!("PURE BASH 3 imm run {run} before drop"),
            &baseline,
        );
        drop(session);
        std::thread::sleep(Duration::from_millis(30));
        assert_pidfile_dead(&format!("PURE BASH 3 imm run {run}"), &pid_file);
        assert_zero_leaks_with_pipes(&format!("PURE BASH 3 imm run {run} after drop"), &baseline);
    }

    // 2b. PURE BASH 3 natural-exit immediate-close (10x): wait `has_exited()`, then `close()`.
    for run in 0..10u64 {
        let ready = temp.path().join(format!("pb3_nat_{run}.ready"));
        let pid_file = temp.path().join(format!("pb3_nat_{run}.pid"));
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap '' HUP; ( ( (sleep 60 </dev/null >/dev/null 2>&1 & echo $! > \"{}\") & ) & ) </dev/null >/dev/null 2>&1 & echo OK > \"{}\"; exit 0",
                    pid_file.display(),
                    ready.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn PURE BASH 3 nat");
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        while !session.has_exited() {
            assert!(
                Instant::now() < exit_deadline,
                "PURE BASH 3 nat run {run} did not exit"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        session.close();
        assert_zero_leaks_with_pipes(
            &format!("PURE BASH 3 nat run {run} before drop"),
            &baseline,
        );
        drop(session);
        std::thread::sleep(Duration::from_millis(30));
        assert_pidfile_dead(&format!("PURE BASH 3 nat run {run}"), &pid_file);
        assert_zero_leaks_with_pipes(&format!("PURE BASH 3 nat run {run} after drop"), &baseline);
    }

    // 2c. PURE BASH 3 delayed-300ms-close (5x): exercises Proof 1 beyond the 250ms Proof 3 window.
    for run in 0..5u64 {
        let ready = temp.path().join(format!("pb3_del_{run}.ready"));
        let pid_file = temp.path().join(format!("pb3_del_{run}.pid"));
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap '' HUP; ( ( (sleep 60 </dev/null >/dev/null 2>&1 & echo $! > \"{}\") & ) & ) </dev/null >/dev/null 2>&1 & echo OK > \"{}\"; exit 0",
                    pid_file.display(),
                    ready.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn PURE BASH 3 del");
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        while !session.has_exited() {
            assert!(
                Instant::now() < exit_deadline,
                "PURE BASH 3 del run {run} did not exit"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            pid_file.exists(),
            "PURE BASH 3 del run {run}: leaf sleep 60 should have written pidfile before close()"
        );
        session.close();
        assert_zero_leaks_with_pipes(
            &format!("PURE BASH 3 del run {run} before drop"),
            &baseline,
        );
        drop(session);
        std::thread::sleep(Duration::from_millis(30));
        assert_pidfile_dead(&format!("PURE BASH 3 del run {run}"), &pid_file);
        assert_zero_leaks_with_pipes(&format!("PURE BASH 3 del run {run} after drop"), &baseline);
    }

    // 3. PURE BASH 3 + `bash -m` (10x): closed-FD nested subshells in non-`child_pid` PGID.
    for run in 0..10u64 {
        let ready = temp.path().join(format!("pb3_job_{run}.ready"));
        let pid_file = temp.path().join(format!("pb3_job_{run}.pid"));
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-m".to_string(),
                "-c".to_string(),
                format!(
                    "trap '' HUP; ( ( (sleep 60 </dev/null >/dev/null 2>&1 & echo $! > \"{}\") & ) & ) </dev/null >/dev/null 2>&1 & echo OK > \"{}\"; exit 0",
                    pid_file.display(),
                    ready.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn PURE BASH 3 -m");
        wait_for_file(&ready, Duration::from_secs(5));
        session.close();
        assert_zero_leaks_with_pipes(&format!("PURE BASH 3 -m run {run} before drop"), &baseline);
        drop(session);
        std::thread::sleep(Duration::from_millis(30));
        assert_pidfile_dead(&format!("PURE BASH 3 -m run {run}"), &pid_file);
        assert_zero_leaks_with_pipes(&format!("PURE BASH 3 -m run {run} after drop"), &baseline);
    }

    // 4. Output-during-`close()` `pty_kernel_eof` poisoning regression (10x).
    for run in 0..10u64 {
        let ready = temp.path().join(format!("eof_poison_{run}.ready"));
        let pid_file = temp.path().join(format!("eof_poison_{run}.pid"));
        let cfg = TerminalSpawnConfig {
            custom_program: Some(PathBuf::from("/bin/bash")),
            custom_args: vec![
                "-c".to_string(),
                format!(
                    "trap '' HUP; /bin/sh -c \"echo SPAM; /bin/sh -c 'sleep 0.005; echo MORE; sleep 60 & echo \\$! > \\\"{}\\\"' &\" & echo OK > \"{}\"; exit 0",
                    pid_file.display(),
                    ready.display()
                ),
            ],
            use_shell_init_wrapper: false,
            ..TerminalSpawnConfig::default()
        };
        let (session, _rx) = TerminalSession::spawn_local(cfg).expect("spawn output-during-close");
        wait_for_file(&ready, Duration::from_secs(5));
        session.close();
        assert_zero_leaks_with_pipes(
            &format!("output-during-close run {run} before drop"),
            &baseline,
        );
        drop(session);
        std::thread::sleep(Duration::from_millis(30));
        assert_pidfile_dead(&format!("output-during-close run {run}"), &pid_file);
        assert_zero_leaks_with_pipes(
            &format!("output-during-close run {run} after drop"),
            &baseline,
        );
    }
}

