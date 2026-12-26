//! Unit and `wiremock` integration tests for F17.3 `KubectlManager`: version mapping,
//! platform-gated mirrors, live host `/usr/local/bin/kubectl` JSON verification, atomic download
//! & caching, corrupt/HTTP-error/offline fallback, and zero-network toggle behavior.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use kh_core::UserPreferences;
use kh_terminal::{
    DEFAULT_BUNDLED_KUBECTL_VERSION, KUBECTL_MIRROR_CHINA_URL, KUBECTL_MIRROR_DEFAULT_URL,
    KubectlConfig, KubectlDownloadMirror, KubectlManager, TempInitDir,
    available_mirrors_for_platform, map_cluster_version_to_kubectl, verify_kubectl_binary,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn make_fake_kubectl_script(version: &str) -> String {
    format!(
        "#!/bin/sh\n\
         cat <<'EOF'\n\
         {{\n\
           \"clientVersion\": {{\n\
             \"major\": \"1\",\n\
             \"minor\": \"31\",\n\
             \"gitVersion\": \"v{version}\",\n\
             \"platform\": \"linux/amd64\"\n\
           }},\n\
           \"kustomizeVersion\": \"v5.4.2\"\n\
         }}\n\
         EOF\n"
    )
}

fn write_executable_script(path: &Path, body: &str) {
    fs::write(path, body).expect("write executable shim");
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
}

#[test]
fn version_mapping_covers_legacy_28_entries_modern_coercion_and_fallbacks() {
    // Legacy 1.0..1.27 upstream @k8slens/kubectl-versions table.
    assert_eq!(map_cluster_version_to_kubectl("v1.0.1", None), "1.0.7");
    assert_eq!(map_cluster_version_to_kubectl("1.14.3", None), "1.14.10");
    assert_eq!(map_cluster_version_to_kubectl("v1.23.0+k3s1", None), "1.23.17");
    assert_eq!(map_cluster_version_to_kubectl("v1.25.1-eks-abc", None), "1.25.10");
    assert_eq!(map_cluster_version_to_kubectl("1.26.0", None), "1.26.5");
    assert_eq!(map_cluster_version_to_kubectl("v1.27.9", None), "1.27.2");

    // Modern >= 1.28 strips leading `v`, prerelease, and build metadata.
    assert_eq!(map_cluster_version_to_kubectl("v1.28.4", None), "1.28.4");
    assert_eq!(map_cluster_version_to_kubectl("v1.31.2+k3s1", None), "1.31.2");
    assert_eq!(
        map_cluster_version_to_kubectl("1.29.4-eks-a5565ad", None),
        "1.29.4"
    );
    assert_eq!(map_cluster_version_to_kubectl("v1.33.0-rc.1", None), "1.33.0");
    assert_eq!(map_cluster_version_to_kubectl("v1.31", None), "1.31.0");

    // Malformed / empty inputs fall back cleanly to bundled version.
    assert_eq!(
        map_cluster_version_to_kubectl("", None),
        DEFAULT_BUNDLED_KUBECTL_VERSION
    );
    assert_eq!(
        map_cluster_version_to_kubectl("not-a-version", Some("v1.32.1")),
        "1.32.1"
    );
    assert_eq!(
        map_cluster_version_to_kubectl("1", Some("1.30.0")),
        "1.30.0"
    );
}

#[test]
fn mirror_platform_gating_excludes_china_on_macos_and_normalizes_urls() {
    assert_eq!(
        available_mirrors_for_platform("macos"),
        vec![KubectlDownloadMirror::Default]
    );
    assert_eq!(
        available_mirrors_for_platform("darwin"),
        vec![KubectlDownloadMirror::Default]
    );
    assert_eq!(
        available_mirrors_for_platform("linux"),
        vec![KubectlDownloadMirror::Default, KubectlDownloadMirror::China]
    );
    assert_eq!(
        available_mirrors_for_platform("windows"),
        vec![KubectlDownloadMirror::Default, KubectlDownloadMirror::China]
    );

    // macOS/aarch64 requesting China mirror is forced back to Default mirror (`darwin/arm64`).
    let mac_mgr = KubectlManager::new(KubectlConfig {
        target_os_override: Some("macos".to_string()),
        target_arch_override: Some("aarch64".to_string()),
        ..KubectlConfig::default()
    });
    assert_eq!(
        mac_mgr.effective_mirror(KubectlDownloadMirror::China),
        KubectlDownloadMirror::Default
    );
    assert_eq!(
        mac_mgr.build_download_url("1.31.2", KubectlDownloadMirror::China),
        format!("{KUBECTL_MIRROR_DEFAULT_URL}/v1.31.2/bin/darwin/arm64/kubectl")
    );

    // Linux/x86_64 supports China mirror (`linux/amd64`).
    let linux_mgr = KubectlManager::new(KubectlConfig {
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    assert_eq!(
        linux_mgr.effective_mirror(KubectlDownloadMirror::China),
        KubectlDownloadMirror::China
    );
    assert_eq!(
        linux_mgr.build_download_url("1.31.2", KubectlDownloadMirror::China),
        format!("{KUBECTL_MIRROR_CHINA_URL}/v1.31.2/bin/linux/amd64/kubectl")
    );

    // Windows/x86_64 appends `.exe`.
    let win_mgr = KubectlManager::new(KubectlConfig {
        target_os_override: Some("windows".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    assert_eq!(
        win_mgr.build_download_url("v1.31.2", KubectlDownloadMirror::China),
        format!("{KUBECTL_MIRROR_CHINA_URL}/v1.31.2/bin/windows/amd64/kubectl.exe")
    );
}

#[tokio::test]
async fn verify_live_host_kubectl_binary_parses_real_json() {
    let host_kubectl = Path::new("/usr/local/bin/kubectl");
    assert!(
        host_kubectl.is_file(),
        "expected host kubectl at /usr/local/bin/kubectl"
    );
    let info = verify_kubectl_binary(host_kubectl)
        .await
        .expect("live host kubectl JSON verification should succeed");
    assert!(
        info.git_version.starts_with("v1."),
        "unexpected gitVersion: {}",
        info.git_version
    );
    assert!(info.major.is_some());
    assert!(info.minor.is_some());
    assert!(info.platform.is_some());
}

#[tokio::test]
async fn wiremock_atomic_download_verifies_installs_and_reuses_cache() {
    let temp = TempInitDir::new("kubectl-dl").expect("temp dir");
    let server = MockServer::start().await;
    let fake_binary = make_fake_kubectl_script("1.31.2");

    Mock::given(method("GET"))
        .and(path("/v1.31.2/bin/linux/amd64/kubectl"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(fake_binary.into_bytes()))
        .expect(1)
        .mount(&server)
        .await;

    let manager = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: temp.path().join("cache"),
        default_mirror_url_override: Some(server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });

    let prefs = UserPreferences {
        download_kubectl_binaries: true,
        download_mirror: KubectlDownloadMirror::Default,
        ..UserPreferences::default()
    };

    // 1. First call downloads, chmods 0755, verifies JSON, and atomically installs.
    let resolved = manager.resolve_kubectl_path("v1.31.2+k3s1", &prefs).await;
    let expected_path = temp
        .path()
        .join("cache")
        .join("kubectl")
        .join("1.31.2")
        .join("kubectl");
    assert_eq!(resolved, expected_path);
    assert!(resolved.is_file());

    #[cfg(unix)]
    {
        let mode = fs::metadata(&resolved).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    // Zero leftover `.kubectl.tmp.*` files.
    let version_dir = expected_path.parent().unwrap();
    for entry in fs::read_dir(version_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".kubectl.tmp."),
            "leftover temp file found: {name}"
        );
    }

    // 2. Second call hits cached fast-path without issuing another HTTP request (`expect(1)`).
    let cached = manager.resolve_kubectl_path("v1.31.2+k3s1", &prefs).await;
    assert_eq!(cached, expected_path);
}

#[tokio::test]
async fn corrupt_cache_is_removed_and_redownloaded_cleanly() {
    let temp = TempInitDir::new("kubectl-corrupt-cache").expect("temp dir");
    let server = MockServer::start().await;

    let version_dir = temp.path().join("cache").join("kubectl").join("1.31.4");
    fs::create_dir_all(&version_dir).expect("create cache dir");
    let cached_path = version_dir.join("kubectl");
    write_executable_script(&cached_path, "#!/bin/sh\necho 'CORRUPT_NOT_JSON'\n");

    let valid_binary = make_fake_kubectl_script("1.31.4");
    Mock::given(method("GET"))
        .and(path("/v1.31.4/bin/linux/amd64/kubectl"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(valid_binary.into_bytes()))
        .expect(1)
        .mount(&server)
        .await;

    let manager = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: temp.path().join("cache"),
        default_mirror_url_override: Some(server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });

    let prefs = UserPreferences::default();
    let resolved = manager.resolve_kubectl_path("v1.31.4", &prefs).await;
    assert_eq!(resolved, cached_path);

    let verified = verify_kubectl_binary(&resolved).await.expect("re-downloaded binary valid");
    assert_eq!(verified.git_version, "v1.31.4");
}

#[tokio::test]
async fn http_errors_corrupt_downloads_and_version_mismatches_fallback_and_cleanup_temp_files() {
    let temp = TempInitDir::new("kubectl-fallback").expect("temp dir");
    let bundled = temp.path().join("bundled-kubectl");
    write_executable_script(&bundled, &make_fake_kubectl_script("1.30.0"));

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1.31.1/bin/linux/amd64/kubectl"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1.31.2/bin/linux/amd64/kubectl"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1.31.3/bin/linux/amd64/kubectl"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(b"#!/bin/sh\necho 'not valid json'\n".to_vec()),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1.31.5/bin/linux/amd64/kubectl"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(make_fake_kubectl_script("1.99.0").into_bytes()),
        )
        .mount(&server)
        .await;

    let cache_dir = temp.path().join("cache");
    let manager = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: cache_dir.clone(),
        bundled_kubectl_path: Some(bundled.clone()),
        default_mirror_url_override: Some(server.uri()),
        download_timeout: Duration::from_secs(5),
        verify_timeout: Duration::from_secs(5),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    let prefs = UserPreferences::default();

    for ver in ["v1.31.1", "v1.31.2", "v1.31.3", "v1.31.5"] {
        let resolved = manager.resolve_kubectl_path(ver, &prefs).await;
        assert_eq!(
            resolved, bundled,
            "version {ver} failure must fall back cleanly to bundled kubectl"
        );
    }

    // Verify ZERO `.kubectl.tmp.*` files remain anywhere under cache_dir.
    for ver_sub in ["1.31.1", "1.31.2", "1.31.3", "1.31.5"] {
        let dir = cache_dir.join("kubectl").join(ver_sub);
        if dir.is_dir() {
            for entry in fs::read_dir(&dir).unwrap() {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                assert!(
                    !name.starts_with(".kubectl.tmp."),
                    "leftover temp file in {}: {name}",
                    dir.display()
                );
            }
        }
    }
}

#[tokio::test]
async fn disabled_downloads_and_offline_fallback_never_touch_network_or_panic() {
    let temp = TempInitDir::new("kubectl-disabled").expect("temp dir");
    let bundled = temp.path().join("bundled-kubectl");
    write_executable_script(&bundled, &make_fake_kubectl_script("1.30.0"));

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let manager = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: temp.path().join("cache"),
        bundled_kubectl_path: Some(bundled.clone()),
        default_mirror_url_override: Some(server.uri()),
        ..KubectlConfig::default()
    });

    // 1. download_kubectl_binaries = false + explicit kubectl_binaries_path.
    let mut prefs = UserPreferences {
        download_kubectl_binaries: false,
        kubectl_binaries_path: Some("/custom/bin/kubectl".to_string()),
        ..UserPreferences::default()
    };
    assert_eq!(
        manager.resolve_kubectl_path("v1.31.2", &prefs).await,
        PathBuf::from("/custom/bin/kubectl")
    );

    // 2. download_kubectl_binaries = false + no custom path -> bundled fallback.
    prefs.kubectl_binaries_path = None;
    assert_eq!(
        manager.resolve_kubectl_path("v1.31.2", &prefs).await,
        bundled
    );

    // 3. Offline unreachable port with download enabled -> falls back cleanly without panicking.
    let offline_mgr = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: temp.path().join("cache2"),
        bundled_kubectl_path: Some(bundled.clone()),
        default_mirror_url_override: Some("http://127.0.0.1:1".to_string()),
        download_timeout: Duration::from_secs(2),
        ..KubectlConfig::default()
    });
    let enabled_prefs = UserPreferences::default();
    assert_eq!(
        offline_mgr
            .resolve_kubectl_path("v1.31.9", &enabled_prefs)
            .await,
        bundled
    );
}

#[tokio::test]
async fn version_fallback_and_download_url_block_path_traversal() {
    assert_eq!(
        map_cluster_version_to_kubectl("invalid", Some("../../etc/passwd")),
        DEFAULT_BUNDLED_KUBECTL_VERSION
    );
    assert_eq!(
        map_cluster_version_to_kubectl("", Some("v1.31.0/../../evil")),
        DEFAULT_BUNDLED_KUBECTL_VERSION
    );
    assert_eq!(
        map_cluster_version_to_kubectl("bad", Some("v1.31.0\nrm -rf")),
        DEFAULT_BUNDLED_KUBECTL_VERSION
    );

    let mgr = KubectlManager::new(KubectlConfig {
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    let url = mgr.build_download_url("../../etc/passwd", KubectlDownloadMirror::Default);
    assert!(
        !url.contains(".."),
        "download URL must never contain traversal segments: {url}"
    );
    assert_eq!(
        url,
        format!(
            "{KUBECTL_MIRROR_DEFAULT_URL}/v{DEFAULT_BUNDLED_KUBECTL_VERSION}/bin/linux/amd64/kubectl"
        )
    );

    // Live cache-escape regression: hostile `bundled_kubectl_version` must NEVER create
    // directories outside `binaries_cache_dir`.
    let temp = TempInitDir::new("kubectl-traversal").expect("temp dir");
    let sandbox = temp.path().join("sandbox");
    let cache_dir = sandbox.join("cache");
    let escaped_dir = sandbox.join("escaped_outside_cache");
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let evil_mgr = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: cache_dir,
        bundled_kubectl_version: "../../escaped_outside_cache".to_string(),
        default_mirror_url_override: Some(server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    let _ = evil_mgr
        .resolve_kubectl_path("malformed-version", &UserPreferences::default())
        .await;
    assert!(
        !escaped_dir.exists(),
        "path traversal escaped binaries_cache_dir: {}",
        escaped_dir.display()
    );
}

#[tokio::test]
async fn concurrent_corrupt_cache_toctou_does_not_delete_fresh_binary_and_deduplicates() {
    let temp = TempInitDir::new("kubectl-toctou").expect("temp dir");
    let cache_dir = temp.path().join("cache");
    let version_dir = cache_dir.join("kubectl").join("1.31.11");
    fs::create_dir_all(&version_dir).expect("create version dir");
    let target_path = version_dir.join("kubectl");

    // Pre-seed slow corrupt script mimicking Challenger 2 Bug #5 reproducer.
    write_executable_script(&target_path, "#!/bin/sh\nsleep 0.25\necho CORRUPT\n");

    let server = MockServer::start().await;
    let valid_script = make_fake_kubectl_script("1.31.11");
    Mock::given(method("GET"))
        .and(path("/v1.31.11/bin/linux/amd64/kubectl"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(valid_script.into_bytes()))
        .expect(1)
        .mount(&server)
        .await;

    let manager = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: cache_dir,
        default_mirror_url_override: Some(server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    let prefs = UserPreferences::default();

    let (r1, r2, r3, r4) = tokio::join!(
        manager.resolve_kubectl_path("v1.31.11", &prefs),
        manager.resolve_kubectl_path("v1.31.11", &prefs),
        manager.resolve_kubectl_path("v1.31.11", &prefs),
        manager.resolve_kubectl_path("v1.31.11", &prefs),
    );
    assert_eq!(r1, target_path);
    assert_eq!(r2, target_path);
    assert_eq!(r3, target_path);
    assert_eq!(r4, target_path);
    assert!(
        target_path.is_file(),
        "freshly installed kubectl binary must still exist on disk after all concurrent tasks finish"
    );
    let info = verify_kubectl_binary(&target_path)
        .await
        .expect("installed binary must remain valid");
    assert_eq!(info.git_version, "v1.31.11");
}

#[tokio::test]
async fn concurrent_alias_and_symlink_paths_share_target_lock_and_avoid_toctou() {
    let temp = TempInitDir::new("kubectl-alias-toctou").expect("temp dir");
    let root = temp.path();
    let real_cache = root.join("real_cache");
    let sub_dir = root.join("sub");
    fs::create_dir_all(&real_cache).expect("create real_cache");
    fs::create_dir_all(&sub_dir).expect("create sub");

    let dotdot_cache = root.join("sub/../real_cache");
    let prefs = UserPreferences::default();

    // 1. Empty-cache deduplication across `real_cache` vs `sub/../real_cache` (and symlink on Unix).
    let empty_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1.31.14/bin/linux/amd64/kubectl"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(80))
                .set_body_bytes(make_fake_kubectl_script("1.31.14").into_bytes()),
        )
        .expect(1)
        .mount(&empty_server)
        .await;

    let mgr_real = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: real_cache.clone(),
        default_mirror_url_override: Some(empty_server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    let mgr_dotdot = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: dotdot_cache.clone(),
        default_mirror_url_override: Some(empty_server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });

    #[cfg(unix)]
    let mgr_link = {
        use std::os::unix::fs::symlink;
        let link_cache = root.join("link_cache");
        symlink(&real_cache, &link_cache).expect("symlink link_cache");
        KubectlManager::new(KubectlConfig {
            binaries_cache_dir: link_cache,
            default_mirror_url_override: Some(empty_server.uri()),
            target_os_override: Some("linux".to_string()),
            target_arch_override: Some("x86_64".to_string()),
            ..KubectlConfig::default()
        })
    };

    #[cfg(unix)]
    let (p1, p2, p3) = tokio::join!(
        mgr_real.resolve_kubectl_path("v1.31.14", &prefs),
        mgr_dotdot.resolve_kubectl_path("v1.31.14", &prefs),
        mgr_link.resolve_kubectl_path("v1.31.14", &prefs),
    );
    #[cfg(not(unix))]
    let (p1, p2) = tokio::join!(
        mgr_real.resolve_kubectl_path("v1.31.14", &prefs),
        mgr_dotdot.resolve_kubectl_path("v1.31.14", &prefs),
    );

    assert!(p1.is_file());
    assert!(p2.is_file());
    #[cfg(unix)]
    assert!(p3.is_file());
    assert_eq!(
        verify_kubectl_binary(&p1).await.unwrap().git_version,
        "v1.31.14"
    );

    // 2. Slow corrupt cached binary raced concurrently via `real_cache` vs `sub/../real_cache`
    //    AND via `real_cache` vs `link_cache -> real_cache`: exactly 1 HTTP request, valid binary
    //    survives after all callers finish!
    let corrupt_version_dir = real_cache.join("kubectl").join("1.31.15");
    fs::create_dir_all(&corrupt_version_dir).expect("create corrupt version dir");
    let target_path = corrupt_version_dir.join("kubectl");
    write_executable_script(&target_path, "#!/bin/sh\nsleep 0.25\necho CORRUPT\n");

    let corrupt_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1.31.15/bin/linux/amd64/kubectl"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(make_fake_kubectl_script("1.31.15").into_bytes()),
        )
        .expect(1)
        .mount(&corrupt_server)
        .await;

    let mgr_c_real = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: real_cache.clone(),
        default_mirror_url_override: Some(corrupt_server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    let mgr_c_dotdot = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: dotdot_cache,
        default_mirror_url_override: Some(corrupt_server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    #[cfg(unix)]
    let mgr_c_link = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: root.join("link_cache"),
        default_mirror_url_override: Some(corrupt_server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });

    #[cfg(unix)]
    let (c1, c2, c3) = tokio::join!(
        mgr_c_real.resolve_kubectl_path("v1.31.15", &prefs),
        mgr_c_dotdot.resolve_kubectl_path("v1.31.15", &prefs),
        mgr_c_link.resolve_kubectl_path("v1.31.15", &prefs),
    );
    #[cfg(not(unix))]
    let (c1, c2) = tokio::join!(
        mgr_c_real.resolve_kubectl_path("v1.31.15", &prefs),
        mgr_c_dotdot.resolve_kubectl_path("v1.31.15", &prefs),
    );

    assert_eq!(c1, target_path);
    assert!(c2.is_file());
    #[cfg(unix)]
    assert!(c3.is_file());
    assert!(
        target_path.is_file(),
        "valid binary must survive concurrent alias/symlink verification"
    );
    let verified = verify_kubectl_binary(&target_path)
        .await
        .expect("installed 1.31.15 binary must remain valid");
    assert_eq!(verified.git_version, "v1.31.15");
}

#[cfg(unix)]
#[tokio::test]
async fn exponential_symlink_bomb_and_acyclic_dag_fall_back_quickly() {
    use std::os::unix::fs::symlink;
    use std::time::Instant;

    let temp = TempInitDir::new("kubectl-symlink-dos").expect("temp dir");
    let root = temp.path();

    let fallback_bin = root.join("bundled-kubectl");
    write_executable_script(&fallback_bin, &make_fake_kubectl_script("1.31.24"));

    let prefs = UserPreferences {
        download_kubectl_binaries: true,
        ..UserPreferences::default()
    };

    // 1. Cyclic 12-byte exponential branching symlink bomb (`bomb -> bomb/../bomb`).
    let bomb = root.join("bomb");
    symlink("bomb/../bomb", &bomb).expect("symlink bomb");
    let mgr_bomb = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: bomb,
        bundled_kubectl_path: Some(fallback_bin.clone()),
        download_timeout: Duration::from_millis(500),
        verify_timeout: Duration::from_millis(500),
        ..KubectlConfig::default()
    });
    let t0 = Instant::now();
    let resolved_bomb = mgr_bomb.resolve_kubectl_path("v1.31.24", &prefs).await;
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "cyclic branching symlink bomb hung for {:?}",
        t0.elapsed()
    );
    assert_eq!(resolved_bomb, fallback_bin);

    // 2. 18-level acyclic dangling symlink DAG (`s0 -> s1/../s1`, ..., `s18 -> missing_target`).
    for i in 0..18 {
        let link = root.join(format!("s{i}"));
        let target = format!("s{}/../s{}", i + 1, i + 1);
        symlink(&target, &link).expect("symlink dag level");
    }
    symlink("missing_target", root.join("s18")).expect("symlink dag leaf");
    let mgr_dag = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: root.join("s0"),
        bundled_kubectl_path: Some(fallback_bin.clone()),
        download_timeout: Duration::from_millis(500),
        verify_timeout: Duration::from_millis(500),
        ..KubectlConfig::default()
    });
    let t1 = Instant::now();
    let resolved_dag = mgr_dag.resolve_kubectl_path("v1.31.25", &prefs).await;
    assert!(
        t1.elapsed() < Duration::from_millis(200),
        "18-level acyclic dangling symlink DAG hung for {:?}",
        t1.elapsed()
    );
    assert_eq!(resolved_dag, fallback_bin);
}

#[tokio::test]
async fn missing_parent_dotdot_cache_path_deduplicates_hits_offline_and_never_creates_missing_dir() {
    let temp = TempInitDir::new("kubectl-missing-dotdot").expect("temp dir");
    let root = temp.path();
    let real_cache = root.join("real_cache");
    fs::create_dir_all(&real_cache).expect("create real_cache");
    let fallback_bin = root.join("bundled-kubectl");
    write_executable_script(&fallback_bin, &make_fake_kubectl_script("1.30.0"));

    let prefs = UserPreferences::default();

    // 1. Concurrent empty-cache download: `real_cache` + `missing_sub/../real_cache` -> strictly
    //    1 HTTP request, valid binary returned, and `missing_sub/` is NEVER created on disk.
    let empty_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1.31.32/bin/linux/amd64/kubectl"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(80))
                .set_body_bytes(make_fake_kubectl_script("1.31.32").into_bytes()),
        )
        .expect(1)
        .mount(&empty_server)
        .await;

    let missing_sub = root.join("missing_sub");
    let mgr_real = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: real_cache.clone(),
        bundled_kubectl_path: Some(fallback_bin.clone()),
        default_mirror_url_override: Some(empty_server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    let mgr_missing_dotdot = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: root.join("missing_sub/../real_cache"),
        bundled_kubectl_path: Some(fallback_bin.clone()),
        default_mirror_url_override: Some(empty_server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });

    let (p1, p2) = tokio::join!(
        mgr_real.resolve_kubectl_path("v1.31.32", &prefs),
        mgr_missing_dotdot.resolve_kubectl_path("v1.31.32", &prefs),
    );
    assert!(p1.is_file());
    assert!(p2.is_file());
    assert_ne!(p1, fallback_bin);
    assert_ne!(p2, fallback_bin);
    assert!(
        !missing_sub.exists(),
        "non-existent `missing_sub/` directory must never be spuriously created"
    );
    assert_eq!(
        verify_kubectl_binary(&p2).await.unwrap().git_version,
        "v1.31.32"
    );

    // 2. Concurrent slow corrupt-cache TOCTOU: `real_cache` + `missing_sub2/../real_cache` ->
    //    strictly 1 HTTP request, valid binary survives, `missing_sub2/` never created.
    let corrupt_dir = real_cache.join("kubectl").join("1.31.33");
    fs::create_dir_all(&corrupt_dir).expect("create corrupt dir");
    let corrupt_target = corrupt_dir.join("kubectl");
    write_executable_script(&corrupt_target, "#!/bin/sh\nsleep 0.25\necho CORRUPT\n");

    let corrupt_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1.31.33/bin/linux/amd64/kubectl"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(make_fake_kubectl_script("1.31.33").into_bytes()),
        )
        .expect(1)
        .mount(&corrupt_server)
        .await;

    let missing_sub2 = root.join("missing_sub2");
    let mgr_c_real = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: real_cache.clone(),
        bundled_kubectl_path: Some(fallback_bin.clone()),
        default_mirror_url_override: Some(corrupt_server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    let mgr_c_missing = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: root.join("missing_sub2/../real_cache"),
        bundled_kubectl_path: Some(fallback_bin.clone()),
        default_mirror_url_override: Some(corrupt_server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });

    let (c1, c2) = tokio::join!(
        mgr_c_real.resolve_kubectl_path("v1.31.33", &prefs),
        mgr_c_missing.resolve_kubectl_path("v1.31.33", &prefs),
    );
    assert!(c1.is_file());
    assert!(c2.is_file());
    assert!(!missing_sub2.exists());
    assert_eq!(
        verify_kubectl_binary(&corrupt_target)
            .await
            .unwrap()
            .git_version,
        "v1.31.33"
    );

    // 3. Offline cache hit via `missing_sub3/../real_cache` when mirror returns HTTP 500 ->
    //    hits cached v1.31.32 directly (0 HTTP requests, no fallback, `missing_sub3/` never created).
    let offline_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&offline_server)
        .await;

    let missing_sub3 = root.join("missing_sub3");
    let mgr_offline = KubectlManager::new(KubectlConfig {
        binaries_cache_dir: root.join("missing_sub3/../real_cache"),
        bundled_kubectl_path: Some(fallback_bin.clone()),
        default_mirror_url_override: Some(offline_server.uri()),
        target_os_override: Some("linux".to_string()),
        target_arch_override: Some("x86_64".to_string()),
        ..KubectlConfig::default()
    });
    let cached = mgr_offline.resolve_kubectl_path("v1.31.32", &prefs).await;
    assert_ne!(cached, fallback_bin);
    assert!(cached.is_file());
    assert!(!missing_sub3.exists());
    assert_eq!(
        verify_kubectl_binary(&cached).await.unwrap().git_version,
        "v1.31.32"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn eloop_enotdir_upward_escape_and_dangling_dotdot_fall_back_with_zero_http_or_writes() {
    use std::os::unix::fs::symlink;

    let temp = TempInitDir::new("kubectl-strict-posix").expect("temp dir");
    let root = temp.path();

    let real_cache = root.join("real_cache");
    fs::create_dir_all(&real_cache).expect("create real_cache");
    let fallback_bin = root.join("bundled-kubectl");
    write_executable_script(&fallback_bin, &make_fake_kubectl_script("1.30.0"));

    // Strict zero-HTTP server: every invalid path below MUST fall back without contacting mirror.
    let zero_http_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(make_fake_kubectl_script("1.31.40").into_bytes()),
        )
        .expect(0)
        .mount(&zero_http_server)
        .await;

    let prefs = UserPreferences::default();
    let make_mgr = |cache_dir: PathBuf, mirror_uri: &str| {
        KubectlManager::new(KubectlConfig {
            binaries_cache_dir: cache_dir,
            bundled_kubectl_path: Some(fallback_bin.clone()),
            default_mirror_url_override: Some(mirror_uri.to_string()),
            target_os_override: Some("linux".to_string()),
            target_arch_override: Some("x86_64".to_string()),
            ..KubectlConfig::default()
        })
    };

    // 1. P02a: 2-node ELOOP cycle followed by `../real_cache`.
    symlink(root.join("loop_b"), root.join("loop_a")).expect("symlink loop_a");
    symlink(root.join("loop_a"), root.join("loop_b")).expect("symlink loop_b");
    let res_a = make_mgr(root.join("loop_a/../real_cache"), &zero_http_server.uri())
        .resolve_kubectl_path("v1.31.40", &prefs)
        .await;
    assert_eq!(res_a, fallback_bin, "P02a must fall back on ELOOP");
    assert!(!real_cache.join("kubectl").exists());

    // 2. P02b: 1-node ELOOP cycle `bomb_real -> bomb_real/../real_cache` after `missing_sub/..`.
    symlink("bomb_real/../real_cache", root.join("bomb_real")).expect("symlink bomb_real");
    let missing_sub_b = root.join("missing_sub_b");
    let res_b = make_mgr(
        root.join("missing_sub_b/../bomb_real"),
        &zero_http_server.uri(),
    )
    .resolve_kubectl_path("v1.31.41", &prefs)
    .await;
    assert_eq!(res_b, fallback_bin, "P02b must fall back on ELOOP");
    assert!(!missing_sub_b.exists());
    assert!(!real_cache.join("kubectl").exists());

    // 3. P02c: 39-hop upward escape (`nested_dir/c0 -> c1 -> ... -> c38 -> c38/..`).
    let nested_dir = root.join("nested_dir");
    fs::create_dir_all(&nested_dir).expect("create nested_dir");
    for i in 0..38 {
        symlink(format!("c{}", i + 1), nested_dir.join(format!("c{i}"))).expect("symlink c_i");
    }
    symlink("c38/..", nested_dir.join("c38")).expect("symlink c38");
    let missing_sub_c = nested_dir.join("missing_sub_c");
    let res_c = make_mgr(
        nested_dir.join("missing_sub_c/../c0"),
        &zero_http_server.uri(),
    )
    .resolve_kubectl_path("v1.31.42", &prefs)
    .await;
    assert_eq!(res_c, fallback_bin, "P02c must reject upward escape");
    assert!(!missing_sub_c.exists());
    assert!(!root.join("kubectl").exists());

    // 4. EX02b: 40-deep nested dir with 7-byte upward escape `up_bomb -> up_bomb/..`.
    let escape_zone = root.join("escape_zone");
    let mut deep_dir = escape_zone.clone();
    let mut ancestors = vec![escape_zone.clone()];
    for i in 0..40 {
        deep_dir = deep_dir.join(format!("d{i}"));
        ancestors.push(deep_dir.clone());
    }
    fs::create_dir_all(&deep_dir).expect("create 40-deep dir");
    symlink("up_bomb/..", deep_dir.join("up_bomb")).expect("symlink up_bomb");
    let res_ex02b = make_mgr(deep_dir.join("missing/../up_bomb"), &zero_http_server.uri())
        .resolve_kubectl_path("v1.31.92", &prefs)
        .await;
    assert_eq!(res_ex02b, fallback_bin, "EX02b must reject upward escape");
    for anc in &ancestors {
        assert!(
            !anc.join("kubectl").exists(),
            "EX02b must not create kubectl under ancestor {}",
            anc.display()
        );
    }

    // 5. P02d: 45-link ELOOP chain exceeding MAX_SYMLINK_EXPANSIONS (40).
    for i in 0..44 {
        symlink(format!("e{}", i + 1), root.join(format!("e{i}"))).expect("symlink e_i");
    }
    symlink(&real_cache, root.join("e44")).expect("symlink e44");
    let missing_sub_d = root.join("missing_sub_d");
    let res_d = make_mgr(root.join("missing_sub_d/../e0"), &zero_http_server.uri())
        .resolve_kubectl_path("v1.31.43", &prefs)
        .await;
    assert_eq!(res_d, fallback_bin, "P02d must reject 45-link ELOOP chain");
    assert!(!missing_sub_d.exists());
    assert!(!real_cache.join("kubectl").exists());

    // 6. P02e + nested ENOTDIR: regular file followed by `..` or `sub/../..`.
    fs::write(root.join("not_a_dir"), "regular file").expect("write not_a_dir");
    let res_e1 = make_mgr(
        root.join("not_a_dir/../real_cache"),
        &zero_http_server.uri(),
    )
    .resolve_kubectl_path("v1.31.44", &prefs)
    .await;
    let res_e2 = make_mgr(
        root.join("not_a_dir/sub/../../real_cache"),
        &zero_http_server.uri(),
    )
    .resolve_kubectl_path("v1.31.44", &prefs)
    .await;
    assert_eq!(res_e1, fallback_bin, "P02e must reject file/../real_cache");
    assert_eq!(
        res_e2, fallback_bin,
        "nested ENOTDIR must reject file/sub/../../real_cache"
    );
    assert!(!real_cache.join("kubectl").exists());

    // 7. EX02a: dangling symlink symmetry between direct `root/dangling` and `missing_sub_f/../dangling`.
    let future_dir_dotdot = root.join("future_dir_dotdot");
    symlink(&future_dir_dotdot, root.join("dangling")).expect("symlink dangling");
    let missing_sub_f = root.join("missing_sub_f");
    let res_direct_dangling = make_mgr(root.join("dangling"), &zero_http_server.uri())
        .resolve_kubectl_path("v1.31.91", &prefs)
        .await;
    let res_dotdot_dangling = make_mgr(
        root.join("missing_sub_f/../dangling"),
        &zero_http_server.uri(),
    )
    .resolve_kubectl_path("v1.31.91", &prefs)
    .await;
    assert_eq!(res_direct_dangling, fallback_bin);
    assert_eq!(res_dotdot_dangling, fallback_bin);
    assert!(!missing_sub_f.exists());
    assert!(
        !future_dir_dotdot.exists(),
        "EX02a: missing_sub/../dangling must never create non-existent symlink target"
    );

    // 8. Dangling symlink before `..` & symlink target containing `missing_dir/..`.
    symlink("missing_target", root.join("dangling_sub")).expect("symlink dangling_sub");
    let res_dangling_sub = make_mgr(
        root.join("dangling_sub/../real_cache"),
        &zero_http_server.uri(),
    )
    .resolve_kubectl_path("v1.31.45", &prefs)
    .await;
    symlink("missing_dir/../real_cache", root.join("sneaky")).expect("symlink sneaky");
    let missing_sub_g = root.join("missing_sub_g");
    let res_sneaky = make_mgr(
        root.join("missing_sub_g/../sneaky"),
        &zero_http_server.uri(),
    )
    .resolve_kubectl_path("v1.31.45", &prefs)
    .await;
    assert_eq!(res_dangling_sub, fallback_bin);
    assert_eq!(res_sneaky, fallback_bin);
    assert!(!missing_sub_g.exists());
    assert!(!real_cache.join("kubectl").exists());

    // 9. Positive synergy checks:
    //    (a) `missing_sub_ok/../link_cache` (`link_cache -> real_cache`) concurrently with
    //        `real_cache` -> strictly 1 HTTP request, both succeed, `!missing_sub_ok.exists()`.
    let pos_server_1 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1.31.60/bin/linux/amd64/kubectl"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(80))
                .set_body_bytes(make_fake_kubectl_script("1.31.60").into_bytes()),
        )
        .expect(1)
        .mount(&pos_server_1)
        .await;

    let link_cache = root.join("link_cache");
    symlink(&real_cache, &link_cache).expect("symlink link_cache");
    let missing_sub_ok = root.join("missing_sub_ok");
    let mgr_ok_real = make_mgr(real_cache.clone(), &pos_server_1.uri());
    let mgr_ok_link = make_mgr(
        root.join("missing_sub_ok/../link_cache"),
        &pos_server_1.uri(),
    );
    let (ok1, ok2) = tokio::join!(
        mgr_ok_real.resolve_kubectl_path("v1.31.60", &prefs),
        mgr_ok_link.resolve_kubectl_path("v1.31.60", &prefs),
    );
    assert!(ok1.is_file());
    assert!(ok2.is_file());
    assert_ne!(ok1, fallback_bin);
    assert_ne!(ok2, fallback_bin);
    assert!(!missing_sub_ok.exists());
    assert_eq!(
        verify_kubectl_binary(&ok2).await.unwrap().git_version,
        "v1.31.60"
    );

    //    (b) Concurrent `future_cache` (started first) + `dangling_link -> future_cache` ->
    //        strictly 1 HTTP request, both succeed (creation-stable lock key preserved).
    let pos_server_2 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1.31.61/bin/linux/amd64/kubectl"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(120))
                .set_body_bytes(make_fake_kubectl_script("1.31.61").into_bytes()),
        )
        .expect(1)
        .mount(&pos_server_2)
        .await;

    let future_cache = root.join("future_cache_synergy");
    let dangling_link = root.join("dangling_link_synergy");
    symlink(&future_cache, &dangling_link).expect("symlink dangling_link_synergy");
    let mgr_future = make_mgr(future_cache.clone(), &pos_server_2.uri());
    let mgr_dangling = make_mgr(dangling_link.clone(), &pos_server_2.uri());

    let fut_a = mgr_future.resolve_kubectl_path("v1.31.61", &prefs);
    let fut_b = async {
        tokio::time::sleep(Duration::from_millis(25)).await;
        mgr_dangling.resolve_kubectl_path("v1.31.61", &prefs).await
    };
    let (f1, f2) = tokio::join!(fut_a, fut_b);
    assert!(f1.is_file());
    assert!(f2.is_file());
    assert_ne!(f1, fallback_bin);
    assert_ne!(f2, fallback_bin);
    assert_eq!(
        verify_kubectl_binary(&f2).await.unwrap().git_version,
        "v1.31.61"
    );
}

