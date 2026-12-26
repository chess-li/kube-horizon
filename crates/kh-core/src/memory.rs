//! Linux `/proc/<pid>/status` resident memory telemetry and `< 500 MiB` budget enforcement.
//!
//! Linux `fs/proc/task_mmu.c` (`task_mem`) reports memory metrics with the literal unit `kB`,
//! computed as `(pages << (PAGE_SHIFT - 10))`, which is strictly KiB (`1024` bytes).

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Number of bytes per KiB (Linux `/proc/<pid>/status` reports `kB` as KiB = 1024 bytes).
pub const BYTES_PER_KIB: u64 = 1024;

/// Number of KiB per MiB.
pub const KIB_PER_MIB: f64 = 1024.0;

/// Hard resident memory ceiling in KiB (`500 * 1024 = 512,000 KiB = 500 MiB`).
pub const MEMORY_BUDGET_KIB: u64 = 512_000;

/// Hard resident memory ceiling in bytes (`512,000 * 1024 = 524,288,000 bytes`).
pub const MEMORY_BUDGET_BYTES: u64 = MEMORY_BUDGET_KIB * BYTES_PER_KIB;

/// Hard resident memory ceiling in MiB (`500.0 MiB`).
pub const MEMORY_BUDGET_MIB: f64 = 500.0;

/// Errors returned when reading or parsing Linux `/proc/<pid>/status` memory fields.
#[derive(Debug, thiserror::Error)]
pub enum MemoryReadError {
    /// Failed to open or read the proc status file from disk.
    #[error("failed to read process memory status from '{}': {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// A recognized memory field contained a malformed value, bad unit, trailing tokens, or duplicate entry.
    #[error("invalid format for field '{field}' in proc status: {detail}")]
    InvalidFormat { field: &'static str, detail: String },
    /// A required field (`VmRSS` or `VmHWM`) was absent from the status file (e.g., kernel threads).
    #[error("missing required field '{0}' in proc status")]
    MissingField(&'static str),
}

/// Resident memory statistics parsed from Linux `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcessMemoryStats {
    /// Current resident set size (`VmRSS`) in KiB.
    pub vm_rss_kib: u64,
    /// Peak resident set size high-water mark (`VmHWM`) in KiB.
    pub vm_hwm_kib: u64,
    /// Anonymous resident memory (`RssAnon`) in KiB (`0` if omitted on older kernels).
    pub rss_anon_kib: u64,
    /// File-backed resident memory (`RssFile`) in KiB (`0` if omitted on older kernels).
    pub rss_file_kib: u64,
    /// Shared-memory resident pages (`RssShmem`) in KiB (`0` if omitted on older kernels).
    pub rss_shmem_kib: u64,
}

impl ProcessMemoryStats {
    /// Reads memory statistics for the current process from `/proc/self/status`.
    pub fn read_self() -> Result<Self, MemoryReadError> {
        Self::read_from_path("/proc/self/status")
    }

    /// Reads memory statistics for a specific Linux PID from `/proc/{pid}/status`.
    pub fn read_pid(pid: u32) -> Result<Self, MemoryReadError> {
        Self::read_from_path(format!("/proc/{pid}/status"))
    }

    /// Reads and parses a `/proc/<pid>/status`-formatted file from an arbitrary path.
    pub fn read_from_path(path: impl AsRef<Path>) -> Result<Self, MemoryReadError> {
        let path_ref = path.as_ref();
        let content = std::fs::read_to_string(path_ref).map_err(|source| MemoryReadError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        Self::parse_proc_status(&content)
    }

    /// Parses the textual content of a Linux `/proc/<pid>/status` file.
    ///
    /// - Requires both `VmRSS` and `VmHWM` (`MissingField` if absent).
    /// - Defaults absent `RssAnon`, `RssFile`, and `RssShmem` to `0`, while strictly validating
    ///   their syntax whenever present.
    /// - Rejects duplicate target keys, non-ASCII-digit integers (including `+`/`-`/floats/overflow),
    ///   missing or non-`kB` units, and extra trailing tokens.
    pub fn parse_proc_status(content: &str) -> Result<Self, MemoryReadError> {
        let mut vm_rss: Option<u64> = None;
        let mut vm_hwm: Option<u64> = None;
        let mut rss_anon: Option<u64> = None;
        let mut rss_file: Option<u64> = None;
        let mut rss_shmem: Option<u64> = None;

        for line in content.lines() {
            let Some((raw_key, raw_value)) = line.split_once(':') else {
                continue;
            };
            let (field, slot): (&'static str, &mut Option<u64>) = match raw_key {
                "VmRSS" => ("VmRSS", &mut vm_rss),
                "VmHWM" => ("VmHWM", &mut vm_hwm),
                "RssAnon" => ("RssAnon", &mut rss_anon),
                "RssFile" => ("RssFile", &mut rss_file),
                "RssShmem" => ("RssShmem", &mut rss_shmem),
                _ => continue,
            };

            if slot.is_some() {
                return Err(MemoryReadError::InvalidFormat {
                    field,
                    detail: "duplicate field".to_owned(),
                });
            }

            let parsed = parse_kib_value(field, raw_value)?;
            *slot = Some(parsed);
        }

        let vm_rss_kib = vm_rss.ok_or(MemoryReadError::MissingField("VmRSS"))?;
        let vm_hwm_kib = vm_hwm.ok_or(MemoryReadError::MissingField("VmHWM"))?;

        Ok(Self {
            vm_rss_kib,
            vm_hwm_kib,
            rss_anon_kib: rss_anon.unwrap_or(0),
            rss_file_kib: rss_file.unwrap_or(0),
            rss_shmem_kib: rss_shmem.unwrap_or(0),
        })
    }

    /// Current `VmRSS` in bytes (saturates at `u64::MAX` on overflow).
    pub const fn vm_rss_bytes(&self) -> u64 {
        self.vm_rss_kib.saturating_mul(BYTES_PER_KIB)
    }

    /// Peak `VmHWM` in bytes (saturates at `u64::MAX` on overflow).
    pub const fn vm_hwm_bytes(&self) -> u64 {
        self.vm_hwm_kib.saturating_mul(BYTES_PER_KIB)
    }

    /// Anonymous resident memory `RssAnon` in bytes (saturates at `u64::MAX` on overflow).
    pub const fn rss_anon_bytes(&self) -> u64 {
        self.rss_anon_kib.saturating_mul(BYTES_PER_KIB)
    }

    /// File-backed resident memory `RssFile` in bytes (saturates at `u64::MAX` on overflow).
    pub const fn rss_file_bytes(&self) -> u64 {
        self.rss_file_kib.saturating_mul(BYTES_PER_KIB)
    }

    /// Shared-memory resident pages `RssShmem` in bytes (saturates at `u64::MAX` on overflow).
    pub const fn rss_shmem_bytes(&self) -> u64 {
        self.rss_shmem_kib.saturating_mul(BYTES_PER_KIB)
    }

    /// Current `VmRSS` in MiB.
    pub fn vm_rss_mib(&self) -> f64 {
        self.vm_rss_kib as f64 / KIB_PER_MIB
    }

    /// Peak `VmHWM` in MiB.
    pub fn vm_hwm_mib(&self) -> f64 {
        self.vm_hwm_kib as f64 / KIB_PER_MIB
    }

    /// Anonymous resident memory `RssAnon` in MiB.
    pub fn rss_anon_mib(&self) -> f64 {
        self.rss_anon_kib as f64 / KIB_PER_MIB
    }

    /// File-backed resident memory `RssFile` in MiB.
    pub fn rss_file_mib(&self) -> f64 {
        self.rss_file_kib as f64 / KIB_PER_MIB
    }

    /// Shared-memory resident pages `RssShmem` in MiB.
    pub fn rss_shmem_mib(&self) -> f64 {
        self.rss_shmem_kib as f64 / KIB_PER_MIB
    }

    /// Returns `true` iff both current `VmRSS` and peak `VmHWM` are strictly below
    /// [`MEMORY_BUDGET_KIB`] (`512,000 KiB = 500 MiB`).
    pub const fn is_within_budget(&self) -> bool {
        self.is_within_limit_kib(MEMORY_BUDGET_KIB)
    }

    /// Returns `true` iff both current `VmRSS` and peak `VmHWM` are strictly below `limit_kib`.
    pub const fn is_within_limit_kib(&self, limit_kib: u64) -> bool {
        self.vm_rss_kib < limit_kib && self.vm_hwm_kib < limit_kib
    }
}

impl fmt::Display for ProcessMemoryStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VmRSS={:.2} MiB ({} KiB), VmHWM={:.2} MiB ({} KiB) [anon={} KiB, file={} KiB, shmem={} KiB]",
            self.vm_rss_mib(),
            self.vm_rss_kib,
            self.vm_hwm_mib(),
            self.vm_hwm_kib,
            self.rss_anon_kib,
            self.rss_file_kib,
            self.rss_shmem_kib,
        )
    }
}

/// Reads resident memory statistics for the current process from `/proc/self/status`.
pub fn read_process_memory() -> Result<ProcessMemoryStats, MemoryReadError> {
    ProcessMemoryStats::read_self()
}

fn parse_kib_value(field: &'static str, raw_value: &str) -> Result<u64, MemoryReadError> {
    let mut parts = raw_value.split([' ', '\t']).filter(|s| !s.is_empty());
    let Some(num_str) = parts.next() else {
        return Err(MemoryReadError::InvalidFormat {
            field,
            detail: "missing numeric value".to_owned(),
        });
    };

    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MemoryReadError::InvalidFormat {
            field,
            detail: format!("invalid unsigned integer '{num_str}'"),
        });
    }

    let value = num_str
        .parse::<u64>()
        .map_err(|err| MemoryReadError::InvalidFormat {
            field,
            detail: format!("failed to parse integer '{num_str}': {err}"),
        })?;

    let Some(unit) = parts.next() else {
        return Err(MemoryReadError::InvalidFormat {
            field,
            detail: "missing required 'kB' unit".to_owned(),
        });
    };

    if unit != "kB" {
        return Err(MemoryReadError::InvalidFormat {
            field,
            detail: format!("unexpected unit '{unit}', expected 'kB'"),
        });
    }

    if let Some(extra) = parts.next() {
        return Err(MemoryReadError::InvalidFormat {
            field,
            detail: format!("unexpected trailing token '{extra}'"),
        });
    }

    Ok(value)
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use super::*;

    const SAMPLE_PROC_STATUS: &str = "\
Name:\tkube-horizon
Umask:\t0022
State:\tR (running)
Tgid:\t4242
Pid:\t4242
VmPeak:\t   64880 kB
VmSize:\t   64880 kB
VmLck:\t       0 kB
VmPin:\t       0 kB
VmHWM:\t   18432 kB
VmRSS:\t   16384 kB
RssAnon:\t    8192 kB
RssFile:\t    8128 kB
RssShmem:\t      64 kB
VmData:\t   10080 kB
VmSwap:\t       0 kB
";

    #[test]
    fn budget_constants_match_500_mib() {
        assert_eq!(BYTES_PER_KIB, 1024);
        assert_eq!(KIB_PER_MIB, 1024.0);
        assert_eq!(MEMORY_BUDGET_KIB, 512_000);
        assert_eq!(MEMORY_BUDGET_BYTES, 524_288_000);
        assert_eq!(MEMORY_BUDGET_MIB, 500.0);
    }

    #[test]
    fn read_self_and_free_function_succeed_within_budget() {
        let stats_method = ProcessMemoryStats::read_self().expect("read /proc/self/status");
        let stats_fn = read_process_memory().expect("read_process_memory");

        assert!(stats_method.vm_rss_kib > 0);
        assert!(stats_method.vm_hwm_kib >= stats_method.vm_rss_kib);
        assert!(stats_method.is_within_budget());
        assert!(stats_fn.vm_rss_kib > 0);
        assert!(stats_fn.vm_hwm_kib >= stats_fn.vm_rss_kib);
        assert!(stats_fn.is_within_budget());
    }

    #[test]
    fn read_pid_handles_current_and_nonexistent_pids() {
        let current = ProcessMemoryStats::read_pid(std::process::id()).expect("read own pid");
        assert!(current.vm_rss_kib > 0);
        assert!(current.is_within_budget());

        for missing_pid in [0_u32, u32::MAX] {
            let err = ProcessMemoryStats::read_pid(missing_pid)
                .expect_err("nonexistent pid must return Io error");
            match err {
                MemoryReadError::Io { path, source } => {
                    assert_eq!(path, PathBuf::from(format!("/proc/{missing_pid}/status")));
                    assert_eq!(source.kind(), ErrorKind::NotFound);
                }
                other => panic!("expected Io(NotFound), got {other:?}"),
            }
        }
    }

    #[test]
    fn parses_realistic_linux_proc_status_fixture() {
        let stats = ProcessMemoryStats::parse_proc_status(SAMPLE_PROC_STATUS)
            .expect("realistic proc status should parse");

        assert_eq!(stats.vm_rss_kib, 16_384);
        assert_eq!(stats.vm_hwm_kib, 18_432);
        assert_eq!(stats.rss_anon_kib, 8_192);
        assert_eq!(stats.rss_file_kib, 8_128);
        assert_eq!(stats.rss_shmem_kib, 64);

        assert_eq!(stats.vm_rss_bytes(), 16_384 * 1024);
        assert_eq!(stats.vm_hwm_bytes(), 18_432 * 1024);
        assert_eq!(stats.rss_anon_bytes(), 8_192 * 1024);
        assert_eq!(stats.rss_file_bytes(), 8_128 * 1024);
        assert_eq!(stats.rss_shmem_bytes(), 64 * 1024);

        assert!((stats.vm_rss_mib() - 16.0).abs() < f64::EPSILON);
        assert!((stats.vm_hwm_mib() - 18.0).abs() < f64::EPSILON);
        assert!((stats.rss_anon_mib() - 8.0).abs() < f64::EPSILON);
        assert!((stats.rss_file_mib() - (8_128.0 / 1024.0)).abs() < f64::EPSILON);
        assert!((stats.rss_shmem_mib() - (64.0 / 1024.0)).abs() < f64::EPSILON);
        assert!(stats.is_within_budget());

        let formatted = stats.to_string();
        assert!(formatted.contains("VmRSS=16.00 MiB (16384 KiB)"));
        assert!(formatted.contains("VmHWM=18.00 MiB (18432 KiB)"));
        assert!(formatted.contains("anon=8192 KiB, file=8128 KiB, shmem=64 KiB"));
    }

    #[test]
    fn budget_boundary_checks_are_strictly_less_than() {
        let just_under = ProcessMemoryStats {
            vm_rss_kib: MEMORY_BUDGET_KIB - 1,
            vm_hwm_kib: MEMORY_BUDGET_KIB - 1,
            ..Default::default()
        };
        assert!(just_under.is_within_budget());

        let rss_at_ceiling = ProcessMemoryStats {
            vm_rss_kib: MEMORY_BUDGET_KIB,
            vm_hwm_kib: 500_000,
            ..Default::default()
        };
        assert!(!rss_at_ceiling.is_within_budget());

        let hwm_at_ceiling = ProcessMemoryStats {
            vm_rss_kib: 500_000,
            vm_hwm_kib: MEMORY_BUDGET_KIB,
            ..Default::default()
        };
        assert!(!hwm_at_ceiling.is_within_budget());

        let both_at_ceiling = ProcessMemoryStats {
            vm_rss_kib: MEMORY_BUDGET_KIB,
            vm_hwm_kib: MEMORY_BUDGET_KIB,
            ..Default::default()
        };
        assert!(!both_at_ceiling.is_within_budget());

        let zero_stats = ProcessMemoryStats::default();
        assert!(!zero_stats.is_within_limit_kib(0));
        assert!(zero_stats.is_within_limit_kib(1));
    }

    #[test]
    fn missing_required_fields_fail_cleanly() {
        // Empty file or kernel thread with no mm fields.
        for input in ["", "Name:\tkworker/0:0H\nKthread:\t1\n"] {
            let err = ProcessMemoryStats::parse_proc_status(input)
                .expect_err("missing VmRSS must error");
            assert!(matches!(err, MemoryReadError::MissingField("VmRSS")));
        }

        let missing_hwm = "VmRSS:\t 1024 kB\nRssAnon:\t 512 kB\n";
        let err = ProcessMemoryStats::parse_proc_status(missing_hwm)
            .expect_err("missing VmHWM must error");
        assert!(matches!(err, MemoryReadError::MissingField("VmHWM")));
    }

    #[test]
    fn optional_rss_fields_default_to_zero_when_omitted() {
        let minimal = "VmRSS:\t 4096 kB\nVmHWM:\t 8192 kB\n";
        let stats = ProcessMemoryStats::parse_proc_status(minimal)
            .expect("minimal VmRSS + VmHWM should succeed");
        assert_eq!(stats.vm_rss_kib, 4096);
        assert_eq!(stats.vm_hwm_kib, 8192);
        assert_eq!(stats.rss_anon_kib, 0);
        assert_eq!(stats.rss_file_kib, 0);
        assert_eq!(stats.rss_shmem_kib, 0);
    }

    #[test]
    fn handles_zero_values_large_numbers_crlf_and_whitespace_variants() {
        let status = concat!(
            "\r\n",
            "LineWithoutColon\r\n",
            "Name:\tworker:0:1\r\n",
            "VmHWM:\t123456789 kB   \r\n",
            "VmRSS:0000000 kB\r\n",
            "RssAnon:    0 kB\r\n",
            "RssFile:\t\t0\tkB\r\n",
            "RssShmem:0 kB\r\n",
        );
        let stats = ProcessMemoryStats::parse_proc_status(status)
            .expect("CRLF and varied whitespace should parse");
        assert_eq!(stats.vm_hwm_kib, 123_456_789);
        assert_eq!(stats.vm_rss_kib, 0);
        assert_eq!(stats.rss_anon_kib, 0);
        assert_eq!(stats.rss_file_kib, 0);
        assert_eq!(stats.rss_shmem_kib, 0);
    }

    #[test]
    fn rejects_malformed_values_units_trailing_tokens_and_duplicates() {
        let cases: &[(&str, &str)] = &[
            ("VmRSS:\t\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\tabc kB\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t-10 kB\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t+10 kB\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t12.3 kB\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t99999999999999999999999 kB\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t100\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t100 MB\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t100 KB\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t100 KiB\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t100 B\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t100 kb\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t100 kB extra\nVmHWM:\t100 kB\n", "VmRSS"),
            ("VmRSS:\t100 kB\nVmHWM:\t100 kB\nRssAnon:\tbad kB\n", "RssAnon"),
            ("VmRSS:\t100 kB\nVmHWM:\t100 kB\nRssFile:\t10 MB\n", "RssFile"),
            ("VmRSS:\t100 kB\nVmHWM:\t100 kB\nRssShmem:\t+0 kB\n", "RssShmem"),
            ("VmRSS:\t100 kB\nVmRSS:\t200 kB\nVmHWM:\t200 kB\n", "VmRSS"),
            ("VmRSS:\t100 kB\nVmHWM:\t200 kB\nVmHWM:\t300 kB\n", "VmHWM"),
            (
                "VmRSS:\t100 kB\nVmHWM:\t200 kB\nRssAnon:\t10 kB\nRssAnon:\t20 kB\n",
                "RssAnon",
            ),
        ];

        for &(fixture, expected_field) in cases {
            let err = ProcessMemoryStats::parse_proc_status(fixture)
                .expect_err(&format!("expected error for fixture: {fixture:?}"));
            match err {
                MemoryReadError::InvalidFormat { field, .. } => {
                    assert_eq!(field, expected_field, "wrong field for fixture: {fixture:?}");
                }
                other => panic!("expected InvalidFormat({expected_field}), got {other:?}"),
            }
        }
    }

    #[test]
    fn byte_getters_saturate_instead_of_overflowing() {
        let huge = ProcessMemoryStats {
            vm_rss_kib: u64::MAX,
            vm_hwm_kib: u64::MAX,
            rss_anon_kib: u64::MAX,
            rss_file_kib: u64::MAX,
            rss_shmem_kib: u64::MAX,
        };
        assert_eq!(huge.vm_rss_bytes(), u64::MAX);
        assert_eq!(huge.vm_hwm_bytes(), u64::MAX);
        assert_eq!(huge.rss_anon_bytes(), u64::MAX);
        assert_eq!(huge.rss_file_bytes(), u64::MAX);
        assert_eq!(huge.rss_shmem_bytes(), u64::MAX);
    }

    #[test]
    fn serde_json_round_trip() {
        let original = ProcessMemoryStats {
            vm_rss_kib: 123_456,
            vm_hwm_kib: 234_567,
            rss_anon_kib: 100_000,
            rss_file_kib: 20_000,
            rss_shmem_kib: 3_456,
        };
        let encoded = serde_json::to_string(&original).expect("serialize ProcessMemoryStats");
        let decoded: ProcessMemoryStats =
            serde_json::from_str(&encoded).expect("deserialize ProcessMemoryStats");
        assert_eq!(decoded, original);
    }

    #[test]
    fn enforces_strict_ascii_key_matching_and_horizontal_whitespace() {
        // Non-horizontal or Unicode whitespace in values must be rejected consistently
        for fixture in [
            "VmRSS:\t100\x0ckB\nVmHWM:\t100 kB\n",
            "VmRSS:\t100 kB\x0c\nVmHWM:\t100 kB\n",
            "VmRSS:\t100\x0bkB\nVmHWM:\t100 kB\n",
            "VmRSS:\t100\u{00a0}kB\nVmHWM:\t100 kB\n",
            "VmRSS:\t100 kB\u{00a0}\nVmHWM:\t100 kB\n",
            "VmRSS:\t\u{00a0}100 kB\nVmHWM:\t100 kB\n",
        ] {
            let err = ProcessMemoryStats::parse_proc_status(fixture)
                .expect_err(&format!("non-horizontal/Unicode whitespace must fail: {fixture:?}"));
            assert!(
                matches!(err, MemoryReadError::InvalidFormat { field: "VmRSS", .. }),
                "expected InvalidFormat(VmRSS) for {fixture:?}, got {err:?}"
            );
        }

        // Keys with leading/trailing spaces or NBSP must not match exact Linux proc status keys
        for fixture in [
            " VmRSS:\t100 kB\nVmHWM:\t100 kB\n",
            "VmRSS :\t100 kB\nVmHWM:\t100 kB\n",
            "\tVmRSS:\t100 kB\nVmHWM:\t100 kB\n",
            "\u{00a0}VmRSS:\t100 kB\nVmHWM:\t100 kB\n",
        ] {
            let err = ProcessMemoryStats::parse_proc_status(fixture)
                .expect_err(&format!("padded key must not match VmRSS: {fixture:?}"));
            assert!(
                matches!(err, MemoryReadError::MissingField("VmRSS")),
                "expected MissingField(VmRSS) for {fixture:?}, got {err:?}"
            );
        }
    }
}
