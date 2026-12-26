//! Kube Horizon application entry point and CLI contract.
//!
//! In Milestone M1A this crate implements the full CLI flag/environment parser, `--version`,
//! `--help`, and `--smoke-headless-check` diagnostics backed by `kh-core`. The GPUI desktop
//! window and shell are scheduled for Milestone M4.

pub mod app_state;
pub mod dialogs;
pub mod dock;
pub mod gui;
pub mod pages;
pub mod shell;
pub mod theme_bridge;
pub mod tokio_bridge;
pub mod views;

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use kh_core::memory::{MEMORY_BUDGET_MIB, read_process_memory};
use kh_core::theme::{AnsiPalette, LensTheme, UiPalette};

/// Canonical CLI version string required by `PROJECT.md`.
pub const VERSION_STRING: &str =
    concat!("kube-horizon ", env!("CARGO_PKG_VERSION"), " (OpenLens 6.5.0 parity)");

const HELP_TEXT: &str = "\
kube-horizon — GPUI + Rust OpenLens 6.5.0 desktop client

USAGE:
    kube-horizon [OPTIONS]

OPTIONS:
    --config-dir <PATH>             Root directory for persistent JSON stores, local storage,
                                    kubeconfigs, and extensions
                                    [env: KUBE_HORIZON_CONFIG_DIR]
    --kubeconfig <PATH>             Additional kubeconfig file or directory to sync on startup
                                    (may be repeated)
                                    [env: KUBECONFIG]
    --disable-default-kube-sync     Disable auto-watching ~/.kube during isolated runs
                                    [env: KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC]
    --open-url <URL>                Dispatch a lens://app/... deep-link route on launch
    --smoke-headless-check          Run non-GUI theme & /proc/self/status memory validation
    -V, --version                   Print version information and exit
    -h, --help                      Print this help message and exit
";

/// Parsed runtime CLI options after merging flags and environment fallbacks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CliOptions {
    pub config_dir: Option<PathBuf>,
    pub kubeconfigs: Vec<PathBuf>,
    pub disable_default_kube_sync: bool,
    pub open_url: Option<String>,
    pub smoke_headless_check: bool,
}

/// Top-level action resolved from command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    PrintVersion,
    PrintHelp,
    SmokeHeadlessCheck(CliOptions),
    LaunchGui(CliOptions),
}

/// Errors produced when parsing CLI arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliParseError {
    MissingValue(&'static str),
    EmptyValue(&'static str),
    InvalidUtf8(&'static str),
    UnknownArgument(String),
}

impl fmt::Display for CliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingValue(flag) => write!(f, "option '{flag}' requires a value"),
            Self::EmptyValue(flag) => write!(f, "option '{flag}' value cannot be empty"),
            Self::InvalidUtf8(flag) => write!(f, "option '{flag}' value must be valid UTF-8"),
            Self::UnknownArgument(arg) => write!(f, "unknown argument '{arg}'"),
        }
    }
}

impl std::error::Error for CliParseError {}

/// Parses OS-native command-line arguments (excluding `argv[0]`) with an injectable
/// OS-native environment lookup.
///
/// Preserves arbitrary non-UTF-8 filesystem paths for `--config-dir`, `--kubeconfig`,
/// `KUBE_HORIZON_CONFIG_DIR`, and `KUBECONFIG` without panicking, validates all arguments
/// before honoring deferred `--version`/`--help` actions, rejects hyphen-prefixed values in
/// space-separated option forms, and rejects whitespace-only option values.
pub fn parse_cli_os_args<I, F>(args: I, env_var: F) -> Result<CliAction, CliParseError>
where
    I: IntoIterator<Item = OsString>,
    F: Fn(&str) -> Option<OsString>,
{
    let mut options = CliOptions::default();
    let mut immediate_action: Option<CliAction> = None;
    let mut iter = args.into_iter();

    while let Some(raw_arg) = iter.next() {
        match raw_arg.to_str() {
            Some("-V" | "--version") => {
                immediate_action.get_or_insert(CliAction::PrintVersion);
            }
            Some("-h" | "--help") => {
                immediate_action.get_or_insert(CliAction::PrintHelp);
            }
            Some("--disable-default-kube-sync") => {
                options.disable_default_kube_sync = true;
            }
            Some("--smoke-headless-check") => {
                options.smoke_headless_check = true;
            }
            Some("--config-dir") => {
                let value = next_non_empty_os_value("--config-dir", &mut iter)?;
                options.config_dir = Some(PathBuf::from(value));
            }
            Some("--kubeconfig") => {
                let value = next_non_empty_os_value("--kubeconfig", &mut iter)?;
                options.kubeconfigs.push(PathBuf::from(value));
            }
            Some("--open-url") => {
                let value = next_non_empty_os_value("--open-url", &mut iter)?;
                let url = value
                    .into_string()
                    .map_err(|_| CliParseError::InvalidUtf8("--open-url"))?;
                options.open_url = Some(url);
            }
            _ => {
                if let Some(value) = strip_os_prefix(&raw_arg, "--config-dir=") {
                    if is_empty_or_whitespace(&value) {
                        return Err(CliParseError::EmptyValue("--config-dir"));
                    }
                    options.config_dir = Some(PathBuf::from(value));
                } else if let Some(value) = strip_os_prefix(&raw_arg, "--kubeconfig=") {
                    if is_empty_or_whitespace(&value) {
                        return Err(CliParseError::EmptyValue("--kubeconfig"));
                    }
                    options.kubeconfigs.push(PathBuf::from(value));
                } else if let Some(value) = strip_os_prefix(&raw_arg, "--open-url=") {
                    if is_empty_or_whitespace(&value) {
                        return Err(CliParseError::EmptyValue("--open-url"));
                    }
                    let url = value
                        .into_string()
                        .map_err(|_| CliParseError::InvalidUtf8("--open-url"))?;
                    options.open_url = Some(url);
                } else {
                    return Err(CliParseError::UnknownArgument(
                        raw_arg.to_string_lossy().into_owned(),
                    ));
                }
            }
        }
    }

    if let Some(action) = immediate_action {
        return Ok(action);
    }

    if options.config_dir.is_none()
        && let Some(env_dir) = env_var("KUBE_HORIZON_CONFIG_DIR")
        && !is_empty_or_whitespace(&env_dir)
    {
        options.config_dir = Some(PathBuf::from(env_dir));
    }

    if options.kubeconfigs.is_empty()
        && let Some(env_kubeconfig) = env_var("KUBECONFIG")
        && !is_empty_or_whitespace(&env_kubeconfig)
    {
        options.kubeconfigs = std::env::split_paths(&env_kubeconfig)
            .filter(|path| !is_empty_or_whitespace(path.as_os_str()))
            .collect();
    }

    if !options.disable_default_kube_sync
        && let Some(env_flag) = env_var("KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC")
        && env_flag.to_str().is_some_and(is_truthy_env)
    {
        options.disable_default_kube_sync = true;
    }

    if options.smoke_headless_check {
        Ok(CliAction::SmokeHeadlessCheck(options))
    } else {
        Ok(CliAction::LaunchGui(options))
    }
}

/// Parses UTF-8 command-line arguments (excluding `argv[0]`) with an injectable environment lookup.
pub fn parse_cli_args<I, S, F>(args: I, env_var: F) -> Result<CliAction, CliParseError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    F: Fn(&str) -> Option<String>,
{
    parse_cli_os_args(
        args.into_iter().map(|arg| OsString::from(arg.as_ref())),
        |key| env_var(key).map(OsString::from),
    )
}

/// Returns the `--help` usage documentation.
pub fn help_text() -> &'static str {
    HELP_TEXT
}

/// Executes a parsed [`CliAction`], writing output to `stdout`/`stderr`, and returns a Unix exit code.
pub fn execute_cli(action: CliAction, stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
    match action {
        CliAction::PrintVersion => {
            let _ = writeln!(stdout, "{VERSION_STRING}");
            0
        }
        CliAction::PrintHelp => {
            let _ = write!(stdout, "{}", help_text());
            0
        }
        CliAction::SmokeHeadlessCheck(options) => {
            let dark = LensTheme::dark();
            let light = LensTheme::light();
            let dark_ui_count = dark.ui.all_tokens().len();
            let light_ui_count = light.ui.all_tokens().len();
            let dark_ansi_count = dark.terminal.all_tokens().len();
            let light_ansi_count = light.terminal.all_tokens().len();

            if dark_ui_count != UiPalette::TOKEN_COUNT
                || light_ui_count != UiPalette::TOKEN_COUNT
                || dark_ansi_count != AnsiPalette::TOKEN_COUNT
                || light_ansi_count != AnsiPalette::TOKEN_COUNT
            {
                let _ = writeln!(
                    stderr,
                    "error: theme token count mismatch (expected {} UI + {} ANSI tokens)",
                    UiPalette::TOKEN_COUNT,
                    AnsiPalette::TOKEN_COUNT,
                );
                return 1;
            }

            let stats = match read_process_memory() {
                Ok(stats) => stats,
                Err(err) => {
                    let _ = writeln!(stderr, "error: failed to read process memory telemetry: {err}");
                    return 1;
                }
            };

            if !stats.is_within_budget() {
                let _ = writeln!(
                    stderr,
                    "error: process memory exceeds {:.0} MiB budget: {stats}",
                    MEMORY_BUDGET_MIB,
                );
                return 1;
            }

            let _ = writeln!(stdout, "{VERSION_STRING}");
            let _ = writeln!(
                stdout,
                "themes: Dark ({dark_ui_count} UI + {dark_ansi_count} ANSI), Light ({light_ui_count} UI + {light_ansi_count} ANSI)"
            );
            let _ = writeln!(
                stdout,
                "memory: {stats} (within < {:.0} MiB budget)",
                MEMORY_BUDGET_MIB
            );
            if let Some(config_dir) = &options.config_dir {
                let _ = writeln!(stdout, "config_dir: {}", config_dir.display());
            }
            if !options.kubeconfigs.is_empty() {
                let joined: Vec<String> = options
                    .kubeconfigs
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                let _ = writeln!(stdout, "kubeconfigs: {}", joined.join(", "));
            }
            if options.disable_default_kube_sync {
                let _ = writeln!(stdout, "default_kube_sync: disabled");
            }
            if let Some(url) = &options.open_url {
                let _ = writeln!(stdout, "open_url: {url}");
            }
            let _ = writeln!(stdout, "status: ok");
            0
        }
        CliAction::LaunchGui(options) => gui::launch_gui(options),
    }
}

/// Process entry point invoked by `src/main.rs`.
pub fn run_from_env() -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();

    match parse_cli_os_args(std::env::args_os().skip(1), |key| std::env::var_os(key)) {
        Ok(action) => ExitCode::from(execute_cli(action, &mut stdout, &mut stderr)),
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            let _ = writeln!(stderr, "Run 'kube-horizon --help' for usage.");
            ExitCode::from(2)
        }
    }
}

fn next_non_empty_os_value<I>(flag: &'static str, iter: &mut I) -> Result<OsString, CliParseError>
where
    I: Iterator<Item = OsString>,
{
    let Some(next) = iter.next() else {
        return Err(CliParseError::MissingValue(flag));
    };
    if starts_with_hyphen(&next) {
        return Err(CliParseError::MissingValue(flag));
    }
    if is_empty_or_whitespace(&next) {
        return Err(CliParseError::EmptyValue(flag));
    }
    Ok(next)
}

#[cfg(unix)]
fn strip_os_prefix(arg: &OsStr, prefix: &str) -> Option<OsString> {
    use std::os::unix::ffi::OsStrExt;
    arg.as_bytes()
        .strip_prefix(prefix.as_bytes())
        .map(|rest| OsStr::from_bytes(rest).to_os_string())
}

#[cfg(not(unix))]
fn strip_os_prefix(arg: &OsStr, prefix: &str) -> Option<OsString> {
    arg.to_str()
        .and_then(|s| s.strip_prefix(prefix))
        .map(OsString::from)
}

#[cfg(unix)]
fn starts_with_hyphen(arg: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    arg.as_bytes().starts_with(b"-")
}

#[cfg(not(unix))]
fn starts_with_hyphen(arg: &OsStr) -> bool {
    arg.to_str().is_some_and(|s| s.starts_with('-'))
}

fn is_empty_or_whitespace(val: &OsStr) -> bool {
    if val.is_empty() {
        return true;
    }
    val.to_str().is_some_and(|s| s.trim().is_empty())
}

fn is_truthy_env(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn empty_env(_key: &str) -> Option<String> {
        None
    }

    #[test]
    fn parses_version_and_help_flags() {
        assert_eq!(
            parse_cli_args(["--version"], empty_env),
            Ok(CliAction::PrintVersion)
        );
        assert_eq!(
            parse_cli_args(["-V"], empty_env),
            Ok(CliAction::PrintVersion)
        );
        assert_eq!(
            parse_cli_args(["--help"], empty_env),
            Ok(CliAction::PrintHelp)
        );
        assert_eq!(parse_cli_args(["-h"], empty_env), Ok(CliAction::PrintHelp));
    }

    #[test]
    fn parses_all_cli_options_in_both_space_and_equals_forms() {
        let action = parse_cli_args(
            [
                "--config-dir",
                "/tmp/kh-config",
                "--kubeconfig",
                "/tmp/a.yaml",
                "--kubeconfig=/tmp/b.yaml",
                "--disable-default-kube-sync",
                "--open-url=lens://app/view/catalog",
                "--smoke-headless-check",
            ],
            empty_env,
        )
        .expect("valid flags must parse");

        assert_eq!(
            action,
            CliAction::SmokeHeadlessCheck(CliOptions {
                config_dir: Some(PathBuf::from("/tmp/kh-config")),
                kubeconfigs: vec![PathBuf::from("/tmp/a.yaml"), PathBuf::from("/tmp/b.yaml")],
                disable_default_kube_sync: true,
                open_url: Some("lens://app/view/catalog".to_owned()),
                smoke_headless_check: true,
            })
        );
    }

    #[test]
    fn applies_env_var_fallbacks_and_cli_overrides() {
        let env_map: HashMap<&str, &str> = HashMap::from([
            ("KUBE_HORIZON_CONFIG_DIR", "/var/lib/kh"),
            ("KUBECONFIG", "/etc/k8s/one.yaml:/etc/k8s/two.yaml"),
            ("KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC", "YES"),
        ]);
        let lookup = |k: &str| env_map.get(k).map(|v| (*v).to_owned());

        let from_env = parse_cli_args(Vec::<&str>::new(), lookup).expect("env fallback parse");
        assert_eq!(
            from_env,
            CliAction::LaunchGui(CliOptions {
                config_dir: Some(PathBuf::from("/var/lib/kh")),
                kubeconfigs: vec![
                    PathBuf::from("/etc/k8s/one.yaml"),
                    PathBuf::from("/etc/k8s/two.yaml"),
                ],
                disable_default_kube_sync: true,
                open_url: None,
                smoke_headless_check: false,
            })
        );

        // Explicit CLI flags override env fallbacks
        let overridden = parse_cli_args(
            [
                "--config-dir=/custom/dir",
                "--kubeconfig=/custom/kube.yaml",
            ],
            lookup,
        )
        .expect("cli override parse");
        assert_eq!(
            overridden,
            CliAction::LaunchGui(CliOptions {
                config_dir: Some(PathBuf::from("/custom/dir")),
                kubeconfigs: vec![PathBuf::from("/custom/kube.yaml")],
                disable_default_kube_sync: true,
                open_url: None,
                smoke_headless_check: false,
            })
        );
    }

    #[test]
    fn rejects_unknown_missing_and_empty_flag_values() {
        assert_eq!(
            parse_cli_args(["--bogus"], empty_env),
            Err(CliParseError::UnknownArgument("--bogus".to_owned()))
        );
        assert_eq!(
            parse_cli_args(["unexpected-positional"], empty_env),
            Err(CliParseError::UnknownArgument(
                "unexpected-positional".to_owned()
            ))
        );
        assert_eq!(
            parse_cli_args(["--config-dir"], empty_env),
            Err(CliParseError::MissingValue("--config-dir"))
        );
        assert_eq!(
            parse_cli_args(["--config-dir="], empty_env),
            Err(CliParseError::EmptyValue("--config-dir"))
        );
        assert_eq!(
            parse_cli_args(["--config-dir", ""], empty_env),
            Err(CliParseError::EmptyValue("--config-dir"))
        );
        assert_eq!(
            parse_cli_args(["--kubeconfig"], empty_env),
            Err(CliParseError::MissingValue("--kubeconfig"))
        );
        assert_eq!(
            parse_cli_args(["--kubeconfig="], empty_env),
            Err(CliParseError::EmptyValue("--kubeconfig"))
        );
        assert_eq!(
            parse_cli_args(["--open-url"], empty_env),
            Err(CliParseError::MissingValue("--open-url"))
        );
        assert_eq!(
            parse_cli_args(["--open-url="], empty_env),
            Err(CliParseError::EmptyValue("--open-url"))
        );
    }

    #[test]
    fn execute_cli_handles_version_help_smoke_and_gui_stub() {
        // --version
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(execute_cli(CliAction::PrintVersion, &mut out, &mut err), 0);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "kube-horizon 0.1.0 (OpenLens 6.5.0 parity)\n"
        );
        assert!(err.is_empty());

        // --help
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(execute_cli(CliAction::PrintHelp, &mut out, &mut err), 0);
        let help = String::from_utf8(out).unwrap();
        assert!(help.contains("--config-dir"));
        assert!(help.contains("KUBE_HORIZON_CONFIG_DIR"));
        assert!(help.contains("--kubeconfig"));
        assert!(help.contains("KUBECONFIG"));
        assert!(help.contains("--disable-default-kube-sync"));
        assert!(help.contains("KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC"));
        assert!(help.contains("--open-url"));
        assert!(help.contains("--smoke-headless-check"));
        assert!(err.is_empty());

        // --smoke-headless-check
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            execute_cli(
                CliAction::SmokeHeadlessCheck(CliOptions {
                    config_dir: Some(PathBuf::from("/tmp/cfg")),
                    kubeconfigs: vec![PathBuf::from("/tmp/kc")],
                    disable_default_kube_sync: true,
                    open_url: Some("lens://app/view/catalog".to_owned()),
                    smoke_headless_check: true,
                }),
                &mut out,
                &mut err,
            ),
            0
        );
        let smoke = String::from_utf8(out).unwrap();
        assert!(smoke.contains("110 UI + 21 ANSI"));
        assert!(smoke.contains("VmRSS="));
        assert!(smoke.contains("within < 500 MiB budget"));
        assert!(smoke.contains("status: ok"));
        assert!(err.is_empty());

        // Default launch resolves to CliAction::LaunchGui (real GPUI window)
        assert_eq!(
            parse_cli_args(["--disable-default-kube-sync"], empty_env).unwrap(),
            CliAction::LaunchGui(CliOptions {
                disable_default_kube_sync: true,
                ..CliOptions::default()
            })
        );
    }

    #[test]
    fn prevents_flag_swallowing_and_supports_equals_for_hyphen_values() {
        assert_eq!(
            parse_cli_args(["--config-dir", "--version"], empty_env),
            Err(CliParseError::MissingValue("--config-dir"))
        );
        assert_eq!(
            parse_cli_args(["--config-dir", "--help"], empty_env),
            Err(CliParseError::MissingValue("--config-dir"))
        );
        assert_eq!(
            parse_cli_args(["--config-dir", "--smoke-headless-check"], empty_env),
            Err(CliParseError::MissingValue("--config-dir"))
        );
        assert_eq!(
            parse_cli_args(["--config-dir", "--config-dir", "/tmp/a"], empty_env),
            Err(CliParseError::MissingValue("--config-dir"))
        );
        assert_eq!(
            parse_cli_args(["--kubeconfig", "--version"], empty_env),
            Err(CliParseError::MissingValue("--kubeconfig"))
        );
        assert_eq!(
            parse_cli_args(["--open-url", "--help"], empty_env),
            Err(CliParseError::MissingValue("--open-url"))
        );

        // Hyphen-prefixed paths remain passable via `=` form or `./` prefix
        assert_eq!(
            parse_cli_args(["--config-dir=-hyphen-dir"], empty_env),
            Ok(CliAction::LaunchGui(CliOptions {
                config_dir: Some(PathBuf::from("-hyphen-dir")),
                ..CliOptions::default()
            }))
        );
        assert_eq!(
            parse_cli_args(["--config-dir", "./-hyphen-dir"], empty_env),
            Ok(CliAction::LaunchGui(CliOptions {
                config_dir: Some(PathBuf::from("./-hyphen-dir")),
                ..CliOptions::default()
            }))
        );
    }

    #[test]
    fn validates_all_arguments_symmetrically_with_version_and_help() {
        assert_eq!(
            parse_cli_args(["--bogus", "--version"], empty_env),
            Err(CliParseError::UnknownArgument("--bogus".to_owned()))
        );
        assert_eq!(
            parse_cli_args(["--version", "--bogus"], empty_env),
            Err(CliParseError::UnknownArgument("--bogus".to_owned()))
        );
        assert_eq!(
            parse_cli_args(["--help", "--bogus"], empty_env),
            Err(CliParseError::UnknownArgument("--bogus".to_owned()))
        );
        assert_eq!(
            parse_cli_args(["--help", "--config-dir"], empty_env),
            Err(CliParseError::MissingValue("--config-dir"))
        );
        assert_eq!(
            parse_cli_args(["--version", "--config-dir="], empty_env),
            Err(CliParseError::EmptyValue("--config-dir"))
        );
        assert_eq!(
            parse_cli_args(["--config-dir", "/tmp/a", "--version"], empty_env),
            Ok(CliAction::PrintVersion)
        );
        assert_eq!(
            parse_cli_args(["--version", "--config-dir", "/tmp/a"], empty_env),
            Ok(CliAction::PrintVersion)
        );
        assert_eq!(
            parse_cli_args(["--help", "--config-dir", "/tmp/a"], empty_env),
            Ok(CliAction::PrintHelp)
        );
        // First encountered immediate action wins when both are valid
        assert_eq!(
            parse_cli_args(["--version", "--help"], empty_env),
            Ok(CliAction::PrintVersion)
        );
        assert_eq!(
            parse_cli_args(["--help", "--version"], empty_env),
            Ok(CliAction::PrintHelp)
        );
    }

    #[test]
    fn rejects_whitespace_only_cli_values_and_ignores_whitespace_only_env_values() {
        for flag in ["--config-dir", "--kubeconfig", "--open-url"] {
            assert_eq!(
                parse_cli_args([flag, "   "], empty_env),
                Err(CliParseError::EmptyValue(flag))
            );
            assert_eq!(
                parse_cli_args([flag, "\t\n "], empty_env),
                Err(CliParseError::EmptyValue(flag))
            );
            assert_eq!(
                parse_cli_args([format!("{flag}=   ")], empty_env),
                Err(CliParseError::EmptyValue(flag))
            );
            assert_eq!(
                parse_cli_args([format!("{flag}=\t")], empty_env),
                Err(CliParseError::EmptyValue(flag))
            );
        }

        let ws_env: HashMap<&str, &str> = HashMap::from([
            ("KUBE_HORIZON_CONFIG_DIR", "   \t  "),
            ("KUBECONFIG", "   :\t:  "),
            ("KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC", "   "),
        ]);
        let parsed = parse_cli_args(Vec::<&str>::new(), |k| ws_env.get(k).map(|v| (*v).to_owned()))
            .expect("whitespace-only env vars should be ignored");
        assert_eq!(parsed, CliAction::LaunchGui(CliOptions::default()));

        let mixed_kc_env: HashMap<&str, &str> =
            HashMap::from([("KUBECONFIG", "/tmp/one.yaml:   ::/tmp/two.yaml:\t")]);
        let parsed = parse_cli_args(Vec::<&str>::new(), |k| {
            mixed_kc_env.get(k).map(|v| (*v).to_owned())
        })
        .expect("mixed KUBECONFIG should filter whitespace-only segments");
        assert_eq!(
            parsed,
            CliAction::LaunchGui(CliOptions {
                kubeconfigs: vec![
                    PathBuf::from("/tmp/one.yaml"),
                    PathBuf::from("/tmp/two.yaml"),
                ],
                ..CliOptions::default()
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn handles_non_utf8_os_args_and_env_vars_without_panicking() {
        use std::os::unix::ffi::OsStrExt;

        fn empty_os_env(_key: &str) -> Option<OsString> {
            None
        }

        let non_utf8_cfg = OsStr::from_bytes(b"/tmp/bad_\xff\xfe_dir").to_os_string();
        let non_utf8_kc_space = OsStr::from_bytes(b"/tmp/kc_\xfe_1.yaml").to_os_string();
        let non_utf8_kc_eq =
            OsStr::from_bytes(b"--kubeconfig=/tmp/kc_\xff_2.yaml").to_os_string();

        // Space-separated and `=` non-UTF-8 paths succeed cleanly
        let parsed = parse_cli_os_args(
            [
                OsString::from("--config-dir"),
                non_utf8_cfg.clone(),
                OsString::from("--kubeconfig"),
                non_utf8_kc_space.clone(),
                non_utf8_kc_eq,
                OsString::from("--smoke-headless-check"),
            ],
            empty_os_env,
        )
        .expect("non-UTF-8 Linux paths must parse");
        assert_eq!(
            parsed,
            CliAction::SmokeHeadlessCheck(CliOptions {
                config_dir: Some(PathBuf::from(&non_utf8_cfg)),
                kubeconfigs: vec![
                    PathBuf::from(&non_utf8_kc_space),
                    PathBuf::from(OsStr::from_bytes(b"/tmp/kc_\xff_2.yaml")),
                ],
                disable_default_kube_sync: false,
                open_url: None,
                smoke_headless_check: true,
            })
        );

        // `=` form for --config-dir with non-UTF-8 bytes
        let eq_cfg = parse_cli_os_args(
            [OsStr::from_bytes(b"--config-dir=/tmp/eq_\xff\xfe").to_os_string()],
            empty_os_env,
        )
        .expect("non-UTF-8 --config-dir= must parse");
        assert_eq!(
            eq_cfg,
            CliAction::LaunchGui(CliOptions {
                config_dir: Some(PathBuf::from(OsStr::from_bytes(b"/tmp/eq_\xff\xfe"))),
                ..CliOptions::default()
            })
        );

        // Non-UTF-8 env vars preserved cleanly
        let env_cfg = OsStr::from_bytes(b"/var/kh_\xff").to_os_string();
        let env_kc = OsStr::from_bytes(b"/etc/kc_\xfe.yaml:   :/etc/kc2.yaml").to_os_string();
        let from_env = parse_cli_os_args(Vec::<OsString>::new(), |key| match key {
            "KUBE_HORIZON_CONFIG_DIR" => Some(env_cfg.clone()),
            "KUBECONFIG" => Some(env_kc.clone()),
            "KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC" => {
                Some(OsStr::from_bytes(b"\xff\xfe").to_os_string())
            }
            _ => None,
        })
        .expect("non-UTF-8 env vars must parse cleanly");
        assert_eq!(
            from_env,
            CliAction::LaunchGui(CliOptions {
                config_dir: Some(PathBuf::from(&env_cfg)),
                kubeconfigs: vec![
                    PathBuf::from(OsStr::from_bytes(b"/etc/kc_\xfe.yaml")),
                    PathBuf::from("/etc/kc2.yaml"),
                ],
                disable_default_kube_sync: false,
                open_url: None,
                smoke_headless_check: false,
            })
        );

        // Non-UTF-8 --open-url fails cleanly with InvalidUtf8 (space and `=` forms)
        let err_space = parse_cli_os_args(
            [
                OsString::from("--open-url"),
                OsStr::from_bytes(b"lens://app/\xff\xfe").to_os_string(),
            ],
            empty_os_env,
        );
        assert_eq!(err_space, Err(CliParseError::InvalidUtf8("--open-url")));
        assert_eq!(
            err_space.unwrap_err().to_string(),
            "option '--open-url' value must be valid UTF-8"
        );

        let err_eq = parse_cli_os_args(
            [OsStr::from_bytes(b"--open-url=lens://app/\xff\xfe").to_os_string()],
            empty_os_env,
        );
        assert_eq!(err_eq, Err(CliParseError::InvalidUtf8("--open-url")));

        // Non-UTF-8 unknown argument fails cleanly with UnknownArgument (lossy)
        let err_unknown = parse_cli_os_args(
            [OsStr::from_bytes(b"\xff\xfe").to_os_string()],
            empty_os_env,
        );
        assert_eq!(
            err_unknown,
            Err(CliParseError::UnknownArgument("\u{fffd}\u{fffd}".to_owned()))
        );
    }
}
