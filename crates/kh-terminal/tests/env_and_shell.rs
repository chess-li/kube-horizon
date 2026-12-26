//! Unit and integration tests for F17.1 environment hygiene, shell resolution, CWD fallback,
//! and shell initialization wrappers.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use kh_core::UserPreferences;
use kh_terminal::{
    CRATE_VERSION, DEFAULT_TERM, DEFAULT_TERM_PROGRAM, LENS_INITSCRIPT_HEADER, ShellKind,
    TempInitDir, TerminalEnvConfig, build_terminal_env, clear_kubeconfig_env_vars,
    expand_tilde_with_home, merge_no_proxy, posix_single_quote, prepare_shell_init, resolve_shell,
    resolve_shell_for_prefs, resolve_shell_with_env, resolve_terminal_cwd_with_env,
};

#[test]
fn clear_kubeconfig_strips_all_case_and_prefix_variants() {
    let mut env = BTreeMap::from([
        ("KUBECONFIG".to_string(), "/host/default".to_string()),
        ("kubeconfig".to_string(), "/host/lower".to_string()),
        ("kUbeconfig".to_string(), "/host/mixed".to_string()),
        ("KUBECONFIG_OLD".to_string(), "/host/old".to_string()),
        ("kubeconfig_extra".to_string(), "/host/extra".to_string()),
        ("MY_KUBECONFIG".to_string(), "/keep/unrelated".to_string()),
        ("HOME".to_string(), "/home/user".to_string()),
        ("CUSTOM_VAR".to_string(), "value".to_string()),
    ]);

    clear_kubeconfig_env_vars(&mut env);

    assert!(!env.contains_key("KUBECONFIG"));
    assert!(!env.contains_key("kubeconfig"));
    assert!(!env.contains_key("kUbeconfig"));
    assert!(!env.contains_key("KUBECONFIG_OLD"));
    assert!(!env.contains_key("kubeconfig_extra"));
    assert_eq!(
        env.get("MY_KUBECONFIG").map(String::as_str),
        Some("/keep/unrelated")
    );
    assert_eq!(env.get("HOME").map(String::as_str), Some("/home/user"));
    assert_eq!(env.get("CUSTOM_VAR").map(String::as_str), Some("value"));
}

#[test]
fn merge_no_proxy_deduplicates_and_prepends_loopback() {
    assert_eq!(merge_no_proxy(None), "localhost,127.0.0.1");
    assert_eq!(merge_no_proxy(Some("")), "localhost,127.0.0.1");
    assert_eq!(
        merge_no_proxy(Some("10.0.0.0/8,.corp.local")),
        "localhost,127.0.0.1,10.0.0.0/8,.corp.local"
    );
    assert_eq!(
        merge_no_proxy(Some("localhost, 10.0.0.0/8, 127.0.0.1, LOCALHOST, 10.0.0.0/8")),
        "localhost,127.0.0.1,10.0.0.0/8"
    );
}

#[test]
fn build_terminal_env_sanitizes_and_sets_expected_vars() {
    let base_env = BTreeMap::from([
        ("KUBECONFIG".to_string(), "/host/bad".to_string()),
        ("kUbeconfig".to_string(), "/host/bad2".to_string()),
        ("KUBECONFIG_BACKUP".to_string(), "/host/bad3".to_string()),
        ("DEBUG".to_string(), "lens:*".to_string()),
        ("HOME".to_string(), "/home/tester".to_string()),
        ("PATH".to_string(), ":/usr/bin::/bin:".to_string()),
        ("NO_PROXY".to_string(), "localhost,10.96.0.0/12".to_string()),
        ("KEEP_ME".to_string(), "preserved".to_string()),
    ]);

    let mut extra_env = BTreeMap::new();
    extra_env.insert("CUSTOM_EXT".to_string(), "enabled".to_string());

    let env = build_terminal_env(&TerminalEnvConfig {
        base_env: Some(base_env),
        kubeconfig_path: Some(PathBuf::from("/tmp/cluster-123/kubeconfig")),
        kubectl_dir: Some(PathBuf::from("/opt/kh/kubectl/1.31.2")),
        helm_dir: Some(PathBuf::from("/opt/kh/helm")),
        extra_path_dirs: vec![PathBuf::from(""), PathBuf::from("/opt/kh/extra")],
        https_proxy: Some("http://proxy.internal:8080".to_string()),
        shell_path: Some("/bin/bash".to_string()),
        zsh_init_dir: None,
        term_program: None,
        term_program_version: None,
        extra_env,
        windows_env: Some(false),
    });

    assert_eq!(
        env.get("KUBECONFIG").map(String::as_str),
        Some("/tmp/cluster-123/kubeconfig")
    );
    assert!(!env.contains_key("kUbeconfig"));
    assert!(!env.contains_key("KUBECONFIG_BACKUP"));
    assert!(!env.contains_key("DEBUG"));
    assert_eq!(env.get("KEEP_ME").map(String::as_str), Some("preserved"));
    assert_eq!(env.get("TERM").map(String::as_str), Some(DEFAULT_TERM));
    assert_eq!(
        env.get("TERM_PROGRAM").map(String::as_str),
        Some(DEFAULT_TERM_PROGRAM)
    );
    assert_eq!(
        env.get("TERM_PROGRAM_VERSION").map(String::as_str),
        Some(CRATE_VERSION)
    );
    assert_eq!(env.get("PTYSHELL").map(String::as_str), Some("/bin/bash"));
    assert_eq!(env.get("SHELL").map(String::as_str), Some("/bin/bash"));
    assert_eq!(
        env.get("PTYPID").map(String::as_str),
        Some(std::process::id().to_string().as_str())
    );
    assert_eq!(
        env.get("NO_PROXY").map(String::as_str),
        Some("localhost,127.0.0.1,10.96.0.0/12")
    );
    assert_eq!(
        env.get("HTTPS_PROXY").map(String::as_str),
        Some("http://proxy.internal:8080")
    );
    assert_eq!(env.get("CUSTOM_EXT").map(String::as_str), Some("enabled"));

    let path = env.get("PATH").expect("PATH should be present");
    assert!(
        !path.contains("::"),
        "PATH must never contain empty :: segment: {path}"
    );
    let parsed_paths: Vec<PathBuf> = std::env::split_paths(path).collect();
    assert_eq!(
        parsed_paths,
        vec![
            PathBuf::from("/opt/kh/kubectl/1.31.2"),
            PathBuf::from("/opt/kh/helm"),
            PathBuf::from("/opt/kh/extra"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
        ]
    );
}

#[test]
fn build_terminal_env_sets_zsh_and_windows_specific_vars() {
    let base_env = BTreeMap::from([
        ("HOME".to_string(), "/home/alice".to_string()),
        ("WSLENV".to_string(), "FOO/u".to_string()),
    ]);

    let env = build_terminal_env(&TerminalEnvConfig {
        base_env: Some(base_env),
        zsh_init_dir: Some(PathBuf::from("/tmp/kh-zsh-init")),
        windows_env: Some(true),
        ..TerminalEnvConfig::default()
    });

    assert_eq!(
        env.get("OLD_ZDOTDIR").map(String::as_str),
        Some("/home/alice")
    );
    assert_eq!(
        env.get("ZDOTDIR").map(String::as_str),
        Some("/tmp/kh-zsh-init")
    );
    assert_eq!(
        env.get("DISABLE_AUTO_UPDATE").map(String::as_str),
        Some("true")
    );
    assert_eq!(env.get("LENS_SESSION").map(String::as_str), Some("true"));
    assert_eq!(
        env.get("WSLENV").map(String::as_str),
        Some("FOO/u:KUBECONFIG/up:LENS_SESSION/u")
    );
}

#[test]
fn shell_kind_and_resolution_priority() {
    assert_eq!(ShellKind::from_path("/bin/bash"), ShellKind::Bash);
    assert_eq!(ShellKind::from_path("/usr/bin/zsh"), ShellKind::Zsh);
    assert_eq!(ShellKind::from_path("/opt/homebrew/bin/fish"), ShellKind::Fish);
    assert_eq!(
        ShellKind::from_path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
        ShellKind::PowerShell
    );
    assert_eq!(ShellKind::from_path("/usr/bin/pwsh"), ShellKind::PowerShell);
    assert_eq!(ShellKind::from_path("/bin/sh"), ShellKind::PosixSh);
    assert_eq!(ShellKind::from_path("/bin/dash"), ShellKind::PosixSh);

    // Explicit override beats user prefs and $SHELL.
    let (shell, kind) =
        resolve_shell_with_env(Some("/usr/bin/fish"), Some("/bin/zsh"), |_| {
            Some("/bin/bash".to_string())
        });
    assert_eq!(shell, "/usr/bin/fish");
    assert_eq!(kind, ShellKind::Fish);

    // User prefs beat $SHELL when explicit override is blank.
    let (shell, kind) = resolve_shell_with_env(Some("   "), Some("/usr/bin/zsh"), |_| {
        Some("/bin/bash".to_string())
    });
    assert_eq!(shell, "/usr/bin/zsh");
    assert_eq!(kind, ShellKind::Zsh);

    // $SHELL beats default fallback.
    let (shell, kind) = resolve_shell_with_env(None, None, |k| {
        (k == "SHELL").then(|| "/bin/dash".to_string())
    });
    assert_eq!(shell, "/bin/dash");
    assert_eq!(kind, ShellKind::PosixSh);

    // Platform fallback when nothing set.
    let (shell, _kind) = resolve_shell_with_env(None, None, |_| None);
    assert!(!shell.is_empty());

    // Integration with kh_core::UserPreferences.shell.
    let prefs = UserPreferences {
        shell: Some("/usr/local/bin/zsh".to_string()),
        ..UserPreferences::default()
    };
    let (shell, kind) = resolve_shell_for_prefs(None, &prefs);
    assert_eq!(shell, "/usr/local/bin/zsh");
    assert_eq!(kind, ShellKind::Zsh);

    let (shell, kind) = resolve_shell(Some("/bin/sh"), Some("/usr/bin/zsh"));
    assert_eq!(shell, "/bin/sh");
    assert_eq!(kind, ShellKind::PosixSh);
}

#[test]
fn tilde_expansion_and_cwd_fallback_chain() {
    let temp = TempInitDir::new("cwd-test").expect("create temp dir");
    let home_dir = temp.path().join("home_dir");
    let sub_dir = home_dir.join("projects");
    fs::create_dir_all(&sub_dir).expect("create sub_dir");
    let regular_file = temp.path().join("not_a_dir.txt");
    fs::write(&regular_file, b"hello").expect("create regular file");

    assert_eq!(
        expand_tilde_with_home("~", Some(&home_dir)),
        home_dir
    );
    assert_eq!(
        expand_tilde_with_home("~/projects", Some(&home_dir)),
        sub_dir
    );
    assert_eq!(
        expand_tilde_with_home("~otheruser/projects", Some(&home_dir)),
        PathBuf::from("~otheruser/projects")
    );

    // 1. Existing tilde-expanded subdir wins.
    let resolved = resolve_terminal_cwd_with_env(Some("~/projects"), |k| {
        (k == "HOME").then(|| home_dir.to_string_lossy().into_owned())
    });
    assert_eq!(resolved, sub_dir);

    // 2. Non-existent configured dir falls back to $HOME.
    let resolved = resolve_terminal_cwd_with_env(Some("/does/not/exist/kh"), |k| {
        (k == "HOME").then(|| home_dir.to_string_lossy().into_owned())
    });
    assert_eq!(resolved, home_dir);

    // 3. Regular file (not a directory) falls back to $HOME.
    let resolved = resolve_terminal_cwd_with_env(
        Some(regular_file.to_string_lossy().as_ref()),
        |k| (k == "HOME").then(|| home_dir.to_string_lossy().into_owned()),
    );
    assert_eq!(resolved, home_dir);

    // 4. Non-existent $HOME falls back to /home (on Linux) or ".".
    let resolved = resolve_terminal_cwd_with_env(Some("/missing/dir"), |_| {
        Some("/missing/home".to_string())
    });
    assert!(resolved.is_dir());
}

#[test]
fn shell_init_wrappers_generate_safe_scripts_and_clean_up_on_drop() {
    let dirs = vec![
        PathBuf::from("/tmp/my path/bin"),
        PathBuf::from("/tmp/it's/bin"),
    ];

    // Bash wrapper: creates 0o700 temp dir + 0o600 .bash_set_path, deletes on Drop.
    let bash_init_path: PathBuf;
    let bash_temp_dir_path: PathBuf;
    {
        let prepared = prepare_shell_init(
            ShellKind::Bash,
            &dirs,
            Some(Path::new("/tmp/cluster kc.yaml")),
            "localhost,127.0.0.1",
        )
        .expect("prepare bash init");

        let init_file = prepared.init_file_path.clone().expect("bash init file");
        let temp_dir = prepared.temp_dir.as_ref().expect("bash temp dir");
        bash_init_path = init_file.clone();
        bash_temp_dir_path = temp_dir.path().to_path_buf();

        assert_eq!(
            prepared.args,
            vec!["--init-file".to_string(), init_file.to_string_lossy().into_owned()]
        );
        assert!(init_file.is_file());

        let contents = fs::read_to_string(&init_file).expect("read bash init");
        assert!(contents.starts_with(LENS_INITSCRIPT_HEADER));
        assert!(contents.contains("export KUBECONFIG=\"$tempkubeconfig\""));
        assert!(contents.contains(&posix_single_quote("/tmp/my path/bin:/tmp/it's/bin")));
        assert!(contents.contains("NO_PROXY="));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&init_file).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(&bash_temp_dir_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
            assert_eq!(dir_mode, 0o700);
        }
    }
    assert!(!bash_init_path.exists(), "bash init file must be removed on Drop");
    assert!(!bash_temp_dir_path.exists(), "bash temp dir must be removed on Drop");

    // Zsh wrapper: creates ZDOTDIR/.zlogin with --login, deletes on Drop.
    let zsh_init_path: PathBuf;
    {
        let prepared = prepare_shell_init(
            ShellKind::Zsh,
            &dirs,
            Some(Path::new("/tmp/cluster.yaml")),
            "localhost,127.0.0.1",
        )
        .expect("prepare zsh init");
        assert_eq!(prepared.args, vec!["--login".to_string()]);
        assert!(prepared.zsh_init_dir.is_some());
        let init_file = prepared.init_file_path.clone().expect("zsh .zlogin");
        assert_eq!(init_file.file_name().and_then(|n| n.to_str()), Some(".zlogin"));
        zsh_init_path = init_file.clone();

        let contents = fs::read_to_string(&init_file).expect("read zsh init");
        assert!(contents.starts_with(LENS_INITSCRIPT_HEADER));
        assert!(contents.contains("export ZDOTDIR=\"$OLD_ZDOTDIR\""));
        assert!(contents.contains(".zshrc"));
        assert!(contents.contains("unset OLD_ZDOTDIR"));
    }
    assert!(!zsh_init_path.exists(), "zsh init file must be removed on Drop");

    // Fish wrapper: --login --init-command with fish-safe single quoting.
    let fish = prepare_shell_init(
        ShellKind::Fish,
        &dirs,
        Some(Path::new("/tmp/kc's/config")),
        "localhost,127.0.0.1,.corp",
    )
    .expect("prepare fish init");
    assert_eq!(fish.args.len(), 3);
    assert_eq!(fish.args[0], "--login");
    assert_eq!(fish.args[1], "--init-command");
    assert!(fish.args[2].contains("set -gx PATH '/tmp/my path/bin' '/tmp/it\\'s/bin' $PATH"));
    assert!(fish.args[2].contains("set -gx KUBECONFIG '/tmp/kc\\'s/config'"));
    assert!(fish.args[2].contains("set -gx NO_PROXY 'localhost,127.0.0.1,.corp'"));
    assert!(fish.temp_dir.is_none());

    // PowerShell wrapper: -NoExit -command.
    let ps = prepare_shell_init(
        ShellKind::PowerShell,
        &[PathBuf::from(r"C:\Program Files\Kube")],
        Some(Path::new(r"C:\Users\o'neil\kubeconfig")),
        "localhost,127.0.0.1",
    )
    .expect("prepare powershell init");
    assert_eq!(ps.args[0], "-NoExit");
    assert_eq!(ps.args[1], "-command");
    assert!(ps.args[2].contains("$Env:PATH"));
    assert!(ps.args[2].contains("o''neil"));

    // POSIX sh: no extra flags.
    let sh = prepare_shell_init(ShellKind::PosixSh, &dirs, None, "localhost,127.0.0.1")
        .expect("prepare sh init");
    assert!(sh.args.is_empty());
    assert!(sh.temp_dir.is_none());
}

#[test]
fn tilde_double_slash_powershell_curly_quotes_no_proxy_sync_and_init_hygiene() {
    use kh_terminal::{
        render_bash_init_script, render_powershell_init_command, render_zsh_init_script,
    };

    // 1. `~//tmp` and `~/\sub` must stay under `$HOME` and never escape to `/tmp`.
    let home = Path::new("/home/alice");
    assert_eq!(
        expand_tilde_with_home("~//tmp", Some(home)),
        PathBuf::from("/home/alice/tmp")
    );
    assert_eq!(
        expand_tilde_with_home("~///", Some(home)),
        PathBuf::from("/home/alice")
    );
    assert_eq!(
        expand_tilde_with_home("~/\\sub", Some(home)),
        PathBuf::from("/home/alice/sub")
    );

    // 2. PowerShell escapes ALL five single-quote delimiters (`'`, U+2018..=U+201B) and
    //    explicitly unsets `KUBECONFIG` when `None`.
    let hostile_ps_path = Path::new("/tmp/a'b\u{2018}c\u{2019}d\u{201A}e\u{201B}f");
    let ps_with_kc =
        render_powershell_init_command(&[], Some(hostile_ps_path), "localhost,127.0.0.1");
    assert!(ps_with_kc.contains("a''b\u{2018}\u{2018}c\u{2019}\u{2019}d\u{201A}\u{201A}e\u{201B}\u{201B}f"));

    let ps_without_kc = render_powershell_init_command(&[], None, "localhost,127.0.0.1");
    assert!(
        ps_without_kc.contains("Remove-Item Env:KUBECONFIG -ErrorAction SilentlyContinue"),
        "PowerShell init must clear KUBECONFIG when None, got: {ps_without_kc}"
    );

    // 3. `build_terminal_env` syncs lowercase `no_proxy` and collapses duplicate `Path` variants.
    let base_env = BTreeMap::from([
        ("PATH".to_string(), "/usr/bin:/bin".to_string()),
        ("Path".to_string(), "/stale/dup/path".to_string()),
        ("no_proxy".to_string(), "lower.corp".to_string()),
    ]);
    let env = build_terminal_env(&TerminalEnvConfig {
        base_env: Some(base_env),
        kubectl_dir: Some(PathBuf::from("/opt/kubectl")),
        windows_env: Some(false),
        ..TerminalEnvConfig::default()
    });
    assert_eq!(
        env.get("NO_PROXY").map(String::as_str),
        Some("localhost,127.0.0.1,lower.corp")
    );
    assert_eq!(
        env.get("no_proxy").map(String::as_str),
        Some("localhost,127.0.0.1,lower.corp")
    );
    assert!(
        !env.contains_key("Path"),
        "duplicate case-variant `Path` should not linger alongside `PATH`"
    );

    // 4. Bash & zsh init scripts use `${PATH:+:$PATH}`, guard `$OLD_ZDOTDIR`, and clean empty
    //    `NO_PROXY` tokens cleanly.
    let bash_script = render_bash_init_script(&[PathBuf::from("/opt/kh/bin")]);
    assert!(
        bash_script.contains("export PATH='/opt/kh/bin'\"${PATH:+:$PATH}\""),
        "bash script must avoid trailing `:` when PATH is empty:\n{bash_script}"
    );

    let zsh_script = render_zsh_init_script(&[PathBuf::from("/opt/kh/bin")]);
    assert!(
        zsh_script.contains("export PATH='/opt/kh/bin'\"${PATH:+:$PATH}\""),
        "zsh script must avoid trailing `:` when PATH is empty:\n{zsh_script}"
    );
    assert!(
        zsh_script.contains("if test -n \"$OLD_ZDOTDIR\"; then")
            && zsh_script.contains("unset ZDOTDIR"),
        "zsh script must guard empty OLD_ZDOTDIR:\n{zsh_script}"
    );

    // Live bash check with empty PATH and messy NO_PROXY + lowercase no_proxy.
    let temp = TempInitDir::new("bash-init-hygiene").expect("temp dir");
    let init_file = temp
        .write_private_file(".bash_set_path", &bash_script)
        .expect("write bash init");
    let fake_home = temp.path().join("home");
    fs::create_dir_all(&fake_home).expect("create fake home");
    fs::write(
        fake_home.join(".bash_profile"),
        "export PATH=\"\"\nexport NO_PROXY=',,localhost, ,127.0.0.1,profile.corp,localhost'\nexport no_proxy='lower.corp'\n",
    )
    .expect("write .bash_profile");
    let output = std::process::Command::new("/bin/bash")
        .arg("-c")
        .arg(format!(
            ". \"{}\"; printf 'PATH=[%s]|NP=[%s]|np=[%s]' \"$PATH\" \"$NO_PROXY\" \"$no_proxy\"",
            init_file.display()
        ))
        .env_clear()
        .env("HOME", &fake_home)
        .env("PATH", "")
        .output()
        .expect("run bash init verification");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("PATH=[/opt/kh/bin]|"),
        "expected no trailing `:` when PATH is empty, got: {stdout}"
    );
    assert!(
        stdout.contains("NP=[localhost,127.0.0.1,profile.corp,lower.corp]|"),
        "expected clean normalized NO_PROXY, got: {stdout}"
    );
    assert!(
        stdout.contains("np=[localhost,127.0.0.1,profile.corp,lower.corp]"),
        "expected lowercase no_proxy synced, got: {stdout}"
    );
}

#[test]
fn build_terminal_env_collapses_and_syncs_proxy_case_variants() {
    let base_env = BTreeMap::from([
        (
            "https_proxy".to_string(),
            "http://stale-lower:8080".to_string(),
        ),
        (
            "Https_Proxy".to_string(),
            "http://mixed:8080".to_string(),
        ),
        ("NO_PROXY".to_string(), "upper.corp".to_string()),
        ("No_Proxy".to_string(), "mixed.corp".to_string()),
        ("no_proxy".to_string(), "lower.corp".to_string()),
    ]);
    let env = build_terminal_env(&TerminalEnvConfig {
        base_env: Some(base_env),
        https_proxy: Some("http://cluster-proxy:3128".to_string()),
        windows_env: Some(false),
        ..TerminalEnvConfig::default()
    });

    assert_eq!(
        env.get("HTTPS_PROXY").map(String::as_str),
        Some("http://cluster-proxy:3128")
    );
    assert_eq!(
        env.get("https_proxy").map(String::as_str),
        Some("http://cluster-proxy:3128")
    );
    assert!(!env.contains_key("Https_Proxy"));

    assert_eq!(
        env.get("NO_PROXY").map(String::as_str),
        Some("localhost,127.0.0.1,upper.corp,lower.corp,mixed.corp")
    );
    assert_eq!(env.get("no_proxy"), env.get("NO_PROXY"));
    assert!(!env.contains_key("No_Proxy"));

    // When host has ONLY mixed-case `Https_Proxy` (no lowercase `https_proxy`), collapse mixed-case
    // and set canonical `HTTPS_PROXY` without unnecessarily creating lowercase `https_proxy`.
    let mixed_only = BTreeMap::from([(
        "Https_Proxy".to_string(),
        "http://mixed-only:8080".to_string(),
    )]);
    let env2 = build_terminal_env(&TerminalEnvConfig {
        base_env: Some(mixed_only),
        https_proxy: Some("http://cluster-proxy:3128".to_string()),
        windows_env: Some(false),
        ..TerminalEnvConfig::default()
    });
    assert_eq!(
        env2.get("HTTPS_PROXY").map(String::as_str),
        Some("http://cluster-proxy:3128")
    );
    assert!(!env2.contains_key("Https_Proxy"));
    assert!(!env2.contains_key("https_proxy"));
}

#[test]
fn shell_init_renderers_trim_whitespace_kubeconfig_and_sync_fish_no_proxy() {
    use kh_terminal::{
        render_bash_init_script, render_fish_init_command, render_powershell_init_command,
        render_zsh_init_script,
    };

    // Fish: trims whitespace-only kubeconfig and syncs lowercase `no_proxy` when set.
    let fish = render_fish_init_command(&[], Some(Path::new("   ")), "localhost,127.0.0.1");
    assert!(fish.contains("set -e KUBECONFIG"), "got: {fish}");
    assert!(!fish.contains("set -gx KUBECONFIG"), "got: {fish}");
    assert!(
        fish.contains("if set -q no_proxy; set -gx no_proxy \"$NO_PROXY\"; end"),
        "got: {fish}"
    );

    // PowerShell: trims whitespace-only kubeconfig to explicit Remove-Item.
    let ps = render_powershell_init_command(&[], Some(Path::new("   ")), "localhost,127.0.0.1");
    assert!(
        ps.contains("Remove-Item Env:KUBECONFIG -ErrorAction SilentlyContinue"),
        "got: {ps}"
    );
    assert!(!ps.contains("$Env:KUBECONFIG ="), "got: {ps}");

    // Zsh: includes whitespace check and preserves `if test -n "$OLD_ZDOTDIR"; then` verbatim.
    let zsh = render_zsh_init_script(&[]);
    assert!(zsh.contains("if test -n \"$OLD_ZDOTDIR\"; then"));
    assert!(zsh.contains("kh_kc_check="));

    // Live bash check: whitespace-only `KUBECONFIG="   \t "` is unset cleanly (even when
    // `.bash_profile` enables `set -u` and tries to clobber `KUBECONFIG`).
    let bash = render_bash_init_script(&[]);
    let temp = TempInitDir::new("bash-ws-kc").expect("temp dir");
    let init_file = temp
        .write_private_file(".bash_set_path", &bash)
        .expect("write bash init");
    let fake_home = temp.path().join("home");
    fs::create_dir_all(&fake_home).expect("create fake home");
    fs::write(
        fake_home.join(".bash_profile"),
        "set -u\nexport KUBECONFIG=/should/be/cleared\n",
    )
    .expect("write .bash_profile");

    let output = std::process::Command::new("/bin/bash")
        .arg("-c")
        .arg(format!(
            ". \"{}\"; printf 'KC_SET=[%s]' \"${{KUBECONFIG+yes}}\"",
            init_file.display()
        ))
        .env_clear()
        .env("HOME", &fake_home)
        .env("PATH", "/usr/bin:/bin")
        .env("KUBECONFIG", "   \t ")
        .output()
        .expect("run bash whitespace KUBECONFIG check");
    assert!(
        output.status.success(),
        "bash failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "KC_SET=[]");
}
