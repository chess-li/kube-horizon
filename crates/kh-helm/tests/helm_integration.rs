//! End-to-end integration tests for `kh-helm` exercising the real `helm` binary,
//! local `wiremock` HTTP chart/Artifact Hub servers, a lightweight in-memory fake
//! Kubernetes API server (`axum`), native `.tgz` archive security guards, and
//! subprocess environment/temp-file isolation.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use flate2::Compression;
use flate2::write::GzEncoder;
use kh_helm::{
    ChartFilter, DEFAULT_BOOTSTRAP_REPO_NAME, DEFAULT_BOOTSTRAP_REPO_URL, HelmConfig, HelmError,
    HelmReleaseStatus, HelmRepoSpec, HelmService, InstallChartReq, MAX_CHART_ARCHIVE_ENTRIES,
    MAX_PUBLIC_REPOS_RESPONSE_BYTES, MAX_RELEASE_NAME_LEN, NO_REPOSITORIES_FOUND_MARKER,
    STATEFULSET_PVC_UNINSTALL_WARNING, UpgradeReleaseReq, inspect_chart_archive_bytes,
    inspect_chart_archive_file, is_helm_release_secret,
};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tar::EntryType;
use tokio::net::TcpListener;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ---------------------------------------------------------------------------
// RAII Test Temp Directory & Chart Packaging Helpers
// ---------------------------------------------------------------------------

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "kh-helm-int-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn build_tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (entry_path, content) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_path(*entry_path).expect("set tar path");
            header.set_cksum();
            builder.append(&header, *content).expect("append tar entry");
        }
        builder.finish().expect("finish tar");
    }
    tar_bytes
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(raw).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

fn build_chart_tgz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    gzip_bytes(&build_tar_bytes(entries))
}

fn isolated_config(dir: &Path) -> HelmConfig {
    let repo_cfg = dir.join("repositories.yaml");
    let repo_cache = dir.join("cache");
    std::fs::create_dir_all(&repo_cache).expect("create cache dir");
    HelmConfig {
        repository_config: Some(repo_cfg),
        repository_cache: Some(repo_cache),
        auto_bootstrap_bitnami: false,
        ..HelmConfig::default()
    }
}

#[cfg(unix)]
fn write_executable_script(dir: &Path, name: &str, script_body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, script_body).expect("write script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod script");
    path
}

// ---------------------------------------------------------------------------
// Lightweight Stateful In-Memory Fake Kubernetes API Server for Real `helm`
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FakeK8sState {
    /// Keyed by `(resource_plural, namespace_or_empty, name)` -> JSON object.
    objects: HashMap<(String, String, String), Value>,
    namespaces: HashMap<String, Value>,
}

type SharedK8s = Arc<Mutex<FakeK8sState>>;

#[derive(Debug, Default, serde::Deserialize)]
struct ListQuery {
    #[serde(rename = "labelSelector")]
    label_selector: Option<String>,
}

fn matches_label_selector(obj: &Value, selector: Option<&str>) -> bool {
    let Some(sel) = selector.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let labels = obj
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object);

    for clause in sel.split(',') {
        let clause = clause.trim();
        if clause.is_empty() {
            continue;
        }
        if let Some((k, v)) = clause.split_once("!=") {
            let actual = labels
                .and_then(|map| map.get(k.trim()))
                .and_then(Value::as_str);
            if actual == Some(v.trim()) {
                return false;
            }
        } else if let Some((k, v)) = clause.split_once('=') {
            let actual = labels
                .and_then(|map| map.get(k.trim()))
                .and_then(Value::as_str);
            if actual != Some(v.trim()) {
                return false;
            }
        }
    }
    true
}

fn k8s_not_found(resource: &str, name: &str) -> (StatusCode, Json<Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Failure",
            "message": format!("{resource} \"{name}\" not found"),
            "reason": "NotFound",
            "details": { "name": name, "kind": resource },
            "code": 404
        })),
    )
}

async fn k8s_version() -> Json<Value> {
    Json(json!({
        "major": "1",
        "minor": "33",
        "gitVersion": "v1.33.0",
        "platform": "linux/amd64"
    }))
}

async fn k8s_api() -> Json<Value> {
    Json(json!({
        "kind": "APIVersions",
        "versions": ["v1"],
        "serverAddressByClientCIDRs": []
    }))
}

async fn k8s_api_v1() -> Json<Value> {
    Json(json!({
        "kind": "APIResourceList",
        "groupVersion": "v1",
        "resources": [
            { "name": "secrets", "singularName": "secret", "namespaced": true, "kind": "Secret", "verbs": ["get","list","watch","create","update","patch","delete"] },
            { "name": "configmaps", "singularName": "configmap", "namespaced": true, "kind": "ConfigMap", "verbs": ["get","list","watch","create","update","patch","delete"] },
            { "name": "namespaces", "singularName": "namespace", "namespaced": false, "kind": "Namespace", "verbs": ["get","list","watch","create","update","patch","delete"] }
        ]
    }))
}

async fn k8s_apis() -> Json<Value> {
    Json(json!({
        "kind": "APIGroupList",
        "apiVersion": "v1",
        "groups": [
            {
                "name": "apps",
                "versions": [{ "groupVersion": "apps/v1", "version": "v1" }],
                "preferredVersion": { "groupVersion": "apps/v1", "version": "v1" }
            },
            {
                "name": "rbac.authorization.k8s.io",
                "versions": [{ "groupVersion": "rbac.authorization.k8s.io/v1", "version": "v1" }],
                "preferredVersion": { "groupVersion": "rbac.authorization.k8s.io/v1", "version": "v1" }
            }
        ]
    }))
}

async fn k8s_apps_v1() -> Json<Value> {
    Json(json!({
        "kind": "APIResourceList",
        "apiVersion": "v1",
        "groupVersion": "apps/v1",
        "resources": [
            { "name": "statefulsets", "singularName": "statefulset", "namespaced": true, "kind": "StatefulSet", "verbs": ["get","list","watch","create","update","patch","delete"] },
            { "name": "deployments", "singularName": "deployment", "namespaced": true, "kind": "Deployment", "verbs": ["get","list","watch","create","update","patch","delete"] }
        ]
    }))
}

async fn k8s_rbac_v1() -> Json<Value> {
    Json(json!({
        "kind": "APIResourceList",
        "apiVersion": "v1",
        "groupVersion": "rbac.authorization.k8s.io/v1",
        "resources": [
            { "name": "clusterroles", "singularName": "clusterrole", "namespaced": false, "kind": "ClusterRole", "verbs": ["get","list","watch","create","update","patch","delete"] }
        ]
    }))
}

async fn k8s_openapi_v2() -> (StatusCode, [(&'static str, &'static str); 1], &'static [u8]) {
    // Field 1 (swagger = "2.0") in `gnostic/openapiv2.Document` protobuf wire format.
    (
        StatusCode::OK,
        [("content-type", "application/octet-stream")],
        b"\x0a\x032.0",
    )
}

fn parse_body_json(bytes: &[u8]) -> Value {
    if let Some(pb) = bytes.strip_prefix(b"k8s\0") {
        return decode_k8s_protobuf_to_json(pb);
    }
    serde_json::from_slice(bytes).unwrap_or_else(|err| {
        panic!(
            "fake k8s received non-JSON body ({err}): {:?}",
            String::from_utf8_lossy(&bytes[..bytes.len().min(200)])
        )
    })
}

fn read_pb_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn iter_pb_fields(buf: &[u8]) -> Vec<(u32, u8, &[u8])> {
    let mut fields = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(tag) = read_pb_varint(buf, &mut pos) else {
            break;
        };
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        match wire_type {
            0 => {
                let start = pos;
                let _ = read_pb_varint(buf, &mut pos);
                fields.push((field_num, wire_type, &buf[start..pos]));
            }
            1 => {
                let end = (pos + 8).min(buf.len());
                fields.push((field_num, wire_type, &buf[pos..end]));
                pos = end;
            }
            2 => {
                let Some(len) = read_pb_varint(buf, &mut pos) else {
                    break;
                };
                let end = pos.saturating_add(len as usize).min(buf.len());
                fields.push((field_num, wire_type, &buf[pos..end]));
                pos = end;
            }
            5 => {
                let end = (pos + 4).min(buf.len());
                fields.push((field_num, wire_type, &buf[pos..end]));
                pos = end;
            }
            _ => break,
        }
    }
    fields
}

fn decode_pb_map_entry(buf: &[u8]) -> Option<(String, &[u8])> {
    let mut key = None;
    let mut val = None;
    for (num, wt, data) in iter_pb_fields(buf) {
        if wt == 2 {
            match num {
                1 => key = Some(String::from_utf8_lossy(data).into_owned()),
                2 => val = Some(data),
                _ => {}
            }
        }
    }
    Some((key?, val.unwrap_or(&[])))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_k8s_protobuf_to_json(pb: &[u8]) -> Value {
    let mut api_version = String::from("v1");
    let mut kind = String::new();
    let mut raw_msg: &[u8] = &[];

    // Outer runtime.Unknown: field 1 = TypeMeta, field 2 = raw bytes.
    for (num, wt, data) in iter_pb_fields(pb) {
        if wt == 2 {
            match num {
                1 => {
                    for (tnum, twt, tdata) in iter_pb_fields(data) {
                        if twt == 2 {
                            match tnum {
                                1 => api_version = String::from_utf8_lossy(tdata).into_owned(),
                                2 => kind = String::from_utf8_lossy(tdata).into_owned(),
                                _ => {}
                            }
                        }
                    }
                }
                2 => raw_msg = data,
                _ => {}
            }
        }
    }

    let mut meta_map = serde_json::Map::new();
    let mut labels_map = serde_json::Map::new();
    let mut annotations_map = serde_json::Map::new();
    let mut data_map = serde_json::Map::new();
    let mut secret_type: Option<String> = None;

    for (num, wt, data) in iter_pb_fields(raw_msg) {
        if wt != 2 {
            continue;
        }
        match num {
            1 => {
                // ObjectMeta
                for (mnum, mwt, mdata) in iter_pb_fields(data) {
                    if mwt != 2 {
                        continue;
                    }
                    match mnum {
                        1 if !mdata.is_empty() => {
                            meta_map.insert(
                                "name".to_string(),
                                Value::String(String::from_utf8_lossy(mdata).into_owned()),
                            );
                        }
                        3 if !mdata.is_empty() => {
                            meta_map.insert(
                                "namespace".to_string(),
                                Value::String(String::from_utf8_lossy(mdata).into_owned()),
                            );
                        }
                        11 => {
                            if let Some((k, v)) = decode_pb_map_entry(mdata) {
                                labels_map.insert(
                                    k,
                                    Value::String(String::from_utf8_lossy(v).into_owned()),
                                );
                            }
                        }
                        12 => {
                            if let Some((k, v)) = decode_pb_map_entry(mdata) {
                                annotations_map.insert(
                                    k,
                                    Value::String(String::from_utf8_lossy(v).into_owned()),
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
            2 if kind == "Secret" => {
                if let Some((k, v)) = decode_pb_map_entry(data) {
                    data_map.insert(k, Value::String(base64_encode(v)));
                }
            }
            3 if kind == "Secret" && !data.is_empty() => {
                secret_type = Some(String::from_utf8_lossy(data).into_owned());
            }
            _ => {}
        }
    }

    if !labels_map.is_empty() {
        meta_map.insert("labels".to_string(), Value::Object(labels_map));
    }
    if !annotations_map.is_empty() {
        meta_map.insert("annotations".to_string(), Value::Object(annotations_map));
    }

    let mut obj = serde_json::Map::new();
    obj.insert("apiVersion".to_string(), Value::String(api_version));
    if !kind.is_empty() {
        obj.insert("kind".to_string(), Value::String(kind.clone()));
    }
    obj.insert("metadata".to_string(), Value::Object(meta_map));
    if kind == "Secret" {
        if !data_map.is_empty() {
            obj.insert("data".to_string(), Value::Object(data_map));
        }
        if let Some(st) = secret_type {
            obj.insert("type".to_string(), Value::String(st));
        }
    }
    Value::Object(obj)
}

async fn list_all_secrets(
    State(state): State<SharedK8s>,
    Query(query): Query<ListQuery>,
) -> Json<Value> {
    let guard = state.lock();
    let items: Vec<Value> = guard
        .objects
        .iter()
        .filter(|((res, _, _), obj)| {
            res == "secrets" && matches_label_selector(obj, query.label_selector.as_deref())
        })
        .map(|(_, obj)| obj.clone())
        .collect();
    Json(json!({
        "apiVersion": "v1",
        "kind": "SecretList",
        "metadata": { "resourceVersion": "1" },
        "items": items
    }))
}

async fn list_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource)): AxumPath<(String, String)>,
    Query(query): Query<ListQuery>,
) -> Json<Value> {
    let guard = state.lock();
    let items: Vec<Value> = guard
        .objects
        .iter()
        .filter(|((res, obj_ns, _), obj)| {
            res == &resource
                && obj_ns == &ns
                && matches_label_selector(obj, query.label_selector.as_deref())
        })
        .map(|(_, obj)| obj.clone())
        .collect();
    let list_kind = if resource == "secrets" {
        "SecretList"
    } else {
        "List"
    };
    Json(json!({
        "apiVersion": "v1",
        "kind": list_kind,
        "metadata": { "resourceVersion": "1" },
        "items": items
    }))
}

async fn create_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource)): AxumPath<(String, String)>,
    bytes: Bytes,
) -> (StatusCode, Json<Value>) {
    let mut body = parse_body_json(&bytes);
    if let Some(meta) = body.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.entry("namespace".to_string())
            .or_insert_with(|| Value::String(ns.clone()));
        meta.entry("uid".to_string())
            .or_insert_with(|| Value::String(uuid::Uuid::new_v4().to_string()));
        meta.entry("resourceVersion".to_string())
            .or_insert_with(|| Value::String("1".to_string()));
    }
    let name = body
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut guard = state.lock();
    guard
        .objects
        .insert((resource, ns, name), body.clone());
    (StatusCode::CREATED, Json(body))
}

async fn get_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource, name)): AxumPath<(String, String, String)>,
) -> (StatusCode, Json<Value>) {
    let guard = state.lock();
    match guard.objects.get(&(resource.clone(), ns, name.clone())) {
        Some(obj) => (StatusCode::OK, Json(obj.clone())),
        None => k8s_not_found(&resource, &name),
    }
}

async fn put_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource, name)): AxumPath<(String, String, String)>,
    bytes: Bytes,
) -> (StatusCode, Json<Value>) {
    let mut body = parse_body_json(&bytes);
    if let Some(meta) = body.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert("namespace".to_string(), Value::String(ns.clone()));
        meta.insert("name".to_string(), Value::String(name.clone()));
    }
    let mut guard = state.lock();
    guard
        .objects
        .insert((resource, ns, name), body.clone());
    (StatusCode::OK, Json(body))
}

fn json_merge_patch(target: &mut Value, patch: Value) {
    match (target, patch) {
        (Value::Object(t_map), Value::Object(p_map)) => {
            for (k, v) in p_map {
                if v.is_null() {
                    t_map.remove(&k);
                } else if let Some(existing) = t_map.get_mut(&k) {
                    json_merge_patch(existing, v);
                } else {
                    t_map.insert(k, v);
                }
            }
        }
        (target_slot, new_val) => {
            *target_slot = new_val;
        }
    }
}

async fn patch_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource, name)): AxumPath<(String, String, String)>,
    bytes: Bytes,
) -> (StatusCode, Json<Value>) {
    let patch = parse_body_json(&bytes);
    let mut guard = state.lock();
    let entry = guard
        .objects
        .entry((resource, ns.clone(), name.clone()))
        .or_insert_with(|| json!({ "metadata": { "namespace": ns, "name": name } }));
    json_merge_patch(entry, patch);
    (StatusCode::OK, Json(entry.clone()))
}

async fn delete_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource, name)): AxumPath<(String, String, String)>,
) -> (StatusCode, Json<Value>) {
    let mut guard = state.lock();
    if guard.objects.remove(&(resource.clone(), ns, name.clone())).is_some() {
        (
            StatusCode::OK,
            Json(json!({ "kind": "Status", "apiVersion": "v1", "status": "Success" })),
        )
    } else {
        k8s_not_found(&resource, &name)
    }
}

async fn get_namespace(
    State(state): State<SharedK8s>,
    AxumPath(ns): AxumPath<String>,
) -> (StatusCode, Json<Value>) {
    let guard = state.lock();
    match guard.namespaces.get(&ns) {
        Some(obj) => (StatusCode::OK, Json(obj.clone())),
        None => k8s_not_found("namespaces", &ns),
    }
}

async fn create_namespace(
    State(state): State<SharedK8s>,
    bytes: Bytes,
) -> (StatusCode, Json<Value>) {
    let body = parse_body_json(&bytes);
    let name = body
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let mut guard = state.lock();
    guard.namespaces.insert(name, body.clone());
    (StatusCode::CREATED, Json(body))
}

async fn create_apps_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource)): AxumPath<(String, String)>,
    bytes: Bytes,
) -> (StatusCode, Json<Value>) {
    create_ns_resource(State(state), AxumPath((ns, resource)), bytes).await
}

async fn get_apps_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource, name)): AxumPath<(String, String, String)>,
) -> (StatusCode, Json<Value>) {
    get_ns_resource(State(state), AxumPath((ns, resource, name))).await
}

async fn put_apps_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource, name)): AxumPath<(String, String, String)>,
    bytes: Bytes,
) -> (StatusCode, Json<Value>) {
    put_ns_resource(State(state), AxumPath((ns, resource, name)), bytes).await
}

async fn patch_apps_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource, name)): AxumPath<(String, String, String)>,
    bytes: Bytes,
) -> (StatusCode, Json<Value>) {
    patch_ns_resource(State(state), AxumPath((ns, resource, name)), bytes).await
}

async fn delete_apps_ns_resource(
    State(state): State<SharedK8s>,
    AxumPath((ns, resource, name)): AxumPath<(String, String, String)>,
) -> (StatusCode, Json<Value>) {
    delete_ns_resource(State(state), AxumPath((ns, resource, name))).await
}

async fn create_cluster_role(
    State(state): State<SharedK8s>,
    bytes: Bytes,
) -> (StatusCode, Json<Value>) {
    let body = parse_body_json(&bytes);
    let name = body
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut guard = state.lock();
    guard
        .objects
        .insert(("clusterroles".to_string(), String::new(), name), body.clone());
    (StatusCode::CREATED, Json(body))
}

async fn get_cluster_role(
    State(state): State<SharedK8s>,
    AxumPath(name): AxumPath<String>,
) -> (StatusCode, Json<Value>) {
    let guard = state.lock();
    match guard
        .objects
        .get(&("clusterroles".to_string(), String::new(), name.clone()))
    {
        Some(obj) => (StatusCode::OK, Json(obj.clone())),
        None => k8s_not_found("clusterroles", &name),
    }
}

async fn put_cluster_role(
    State(state): State<SharedK8s>,
    AxumPath(name): AxumPath<String>,
    bytes: Bytes,
) -> (StatusCode, Json<Value>) {
    let body = parse_body_json(&bytes);
    let mut guard = state.lock();
    guard
        .objects
        .insert(("clusterroles".to_string(), String::new(), name), body.clone());
    (StatusCode::OK, Json(body))
}

async fn patch_cluster_role(
    State(state): State<SharedK8s>,
    AxumPath(name): AxumPath<String>,
    bytes: Bytes,
) -> (StatusCode, Json<Value>) {
    let patch = parse_body_json(&bytes);
    let mut guard = state.lock();
    let entry = guard
        .objects
        .entry(("clusterroles".to_string(), String::new(), name.clone()))
        .or_insert_with(|| {
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": { "name": name }
            })
        });
    json_merge_patch(entry, patch);
    (StatusCode::OK, Json(entry.clone()))
}

async fn delete_cluster_role(
    State(state): State<SharedK8s>,
    AxumPath(name): AxumPath<String>,
) -> (StatusCode, Json<Value>) {
    let mut guard = state.lock();
    if guard
        .objects
        .remove(&("clusterroles".to_string(), String::new(), name.clone()))
        .is_some()
    {
        (
            StatusCode::OK,
            Json(json!({ "kind": "Status", "apiVersion": "v1", "status": "Success" })),
        )
    } else {
        k8s_not_found("clusterroles", &name)
    }
}

async fn start_fake_k8s_server() -> (String, tokio::task::JoinHandle<()>) {
    let mut initial = FakeK8sState::default();
    initial.namespaces.insert(
        "default".to_string(),
        json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "default" } }),
    );
    let state: SharedK8s = Arc::new(Mutex::new(initial));

    let app = Router::new()
        .route("/version", get(k8s_version))
        .route("/openapi/v2", get(k8s_openapi_v2))
        .route("/api", get(k8s_api))
        .route("/api/v1", get(k8s_api_v1))
        .route("/apis", get(k8s_apis))
        .route("/apis/apps/v1", get(k8s_apps_v1))
        .route("/apis/rbac.authorization.k8s.io/v1", get(k8s_rbac_v1))
        .route("/api/v1/secrets", get(list_all_secrets))
        .route("/api/v1/namespaces", post(create_namespace))
        .route("/api/v1/namespaces/{ns}", get(get_namespace))
        .route(
            "/api/v1/namespaces/{ns}/{resource}",
            get(list_ns_resource).post(create_ns_resource),
        )
        .route(
            "/api/v1/namespaces/{ns}/{resource}/{name}",
            get(get_ns_resource)
                .put(put_ns_resource)
                .patch(patch_ns_resource)
                .delete(delete_ns_resource),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/{resource}",
            post(create_apps_ns_resource),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/{resource}/{name}",
            get(get_apps_ns_resource)
                .put(put_apps_ns_resource)
                .patch(patch_apps_ns_resource)
                .delete(delete_apps_ns_resource),
        )
        .route(
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            post(create_cluster_role),
        )
        .route(
            "/apis/rbac.authorization.k8s.io/v1/clusterroles/{name}",
            get(get_cluster_role)
                .put(put_cluster_role)
                .patch(patch_cluster_role)
                .delete(delete_cluster_role),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake k8s");
    let addr = listener.local_addr().expect("fake k8s addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

fn write_test_kubeconfig(dir: &Path, server_url: &str) -> PathBuf {
    let kc_path = dir.join("kubeconfig.yaml");
    let content = format!(
        r#"apiVersion: v1
kind: Config
current-context: fake-ctx
clusters:
- name: fake-cluster
  cluster:
    server: {server_url}
contexts:
- name: fake-ctx
  context:
    cluster: fake-cluster
    user: fake-user
users:
- name: fake-user
  user:
    token: test-token
"#
    );
    std::fs::write(&kc_path, content).expect("write kubeconfig");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&kc_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod kubeconfig");
    }
    kc_path
}

// ---------------------------------------------------------------------------
// 1. Real `helm v3.22.2` + `wiremock` Repository & Chart Catalog Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn real_helm_env_and_isolated_repo_paths() {
    let tmp = TestTempDir::new("env");
    let cfg = isolated_config(tmp.path());
    let expected_cfg = cfg.repository_config.clone().expect("cfg path");
    let expected_cache = cfg.repository_cache.clone().expect("cache path");

    let svc = HelmService::new(cfg);
    let env = svc.helm_env().await.expect("helm env");

    assert_eq!(env.repository_config.as_deref(), Some(expected_cfg.as_path()));
    assert_eq!(
        env.repository_cache.as_deref(),
        Some(expected_cache.as_path())
    );
    assert!(env.raw.contains_key("HELM_BIN"));
}

#[tokio::test]
async fn real_helm_repo_lifecycle_basic_auth_and_secret_redaction() {
    let tmp = TestTempDir::new("repos");
    let server = MockServer::start().await;

    let empty_index = "apiVersion: v1\nentries: {}\n";
    Mock::given(method("GET"))
        .and(path("/public/index.yaml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(empty_index))
        .mount(&server)
        .await;

    // Basic Auth header for `alice:s3cr3t-pw` -> base64 `YWxpY2U6czNjcjN0LXB3`
    Mock::given(method("GET"))
        .and(path("/auth/index.yaml"))
        .and(header("authorization", "Basic YWxpY2U6czNjcjN0LXB3"))
        .respond_with(ResponseTemplate::new(200).set_body_string(empty_index))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/auth-fail/index.yaml"))
        .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
        .mount(&server)
        .await;

    let svc = HelmService::new(isolated_config(tmp.path()));

    // Offline empty check with auto_bootstrap_bitnami = false.
    let initial = svc.list_repos().await.expect("list empty repos");
    assert!(initial.is_empty());

    // Password without username is rejected before spawning Helm.
    let mut bad_auth = HelmRepoSpec::new("bad-auth", format!("{}/auth", server.uri()));
    bad_auth.password = Some("orphan-secret".to_string());
    let err = svc.add_repo(&bad_auth).await.expect_err("requires username");
    assert!(matches!(err, HelmError::InvalidInput(_)));
    assert!(!err.to_string().contains("orphan-secret"));

    // Plain repo add.
    let plain_spec = HelmRepoSpec::new("local-plain", format!("{}/public", server.uri()));
    let add_out = svc.add_repo(&plain_spec).await.expect("add plain repo");
    assert!(add_out.contains("local-plain"));

    // Basic Auth repo add via --password-stdin.
    let mut auth_spec = HelmRepoSpec::new("local-auth", format!("{}/auth", server.uri()));
    auth_spec.username = Some("alice".to_string());
    auth_spec.password = Some("s3cr3t-pw".to_string());
    auth_spec.pass_credentials_all = true;
    svc.add_repo(&auth_spec).await.expect("add auth repo");

    // Failed auth must NOT leak password in Display, Debug, args, or stderr!
    let mut fail_spec = HelmRepoSpec::new("fail-auth", format!("{}/auth-fail", server.uri()));
    fail_spec.username = Some("alice".to_string());
    fail_spec.password = Some("top-secret-401-pw".to_string());
    let fail_err = svc.add_repo(&fail_spec).await.expect_err("401 must fail");
    let display_str = fail_err.to_string();
    let debug_str = format!("{fail_err:?}");
    assert!(!display_str.contains("top-secret-401-pw"));
    assert!(!debug_str.contains("top-secret-401-pw"));

    // Embedded URL userinfo credentials must ALSO be redacted on failure!
    let url_with_cred = server
        .uri()
        .replacen("http://", "http://bob:embedded-url-pw@", 1)
        + "/auth-fail";
    let url_err = svc
        .add_repo(&HelmRepoSpec::new("fail-url-cred", url_with_cred))
        .await
        .expect_err("401 with embedded URL creds must fail");
    assert!(!url_err.to_string().contains("embedded-url-pw"));
    assert!(!format!("{url_err:?}").contains("embedded-url-pw"));

    // list_repos parses mixed-casing repositories.yaml and redacts password in Debug.
    let repos = svc.list_repos().await.expect("list repos");
    assert_eq!(repos.len(), 2);
    let auth_repo = repos
        .iter()
        .find(|r| r.name == "local-auth")
        .expect("local-auth present");
    assert_eq!(auth_repo.username.as_deref(), Some("alice"));
    assert_eq!(auth_repo.password.as_deref(), Some("s3cr3t-pw"));
    assert!(auth_repo.pass_credentials_all);
    assert!(auth_repo.cache_file_path.ends_with("local-auth-index.yaml"));
    assert!(!format!("{auth_repo:?}").contains("s3cr3t-pw"));

    // update_repos succeeds across all active repos.
    let up_out = svc.update_repos().await.expect("update repos");
    assert!(up_out.contains("local-plain"));
    assert!(up_out.contains("local-auth"));

    // remove_repo removes target repo cleanly.
    let rm_out = svc.remove_repo("local-auth").await.expect("remove repo");
    assert!(rm_out.contains("local-auth"));
    let remaining = svc.list_repos().await.expect("list remaining");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].name, "local-plain");
}

#[tokio::test]
async fn real_helm_chart_catalog_cache_filtering_versions_and_show() {
    let tmp = TestTempDir::new("charts");
    let server = MockServer::start().await;

    let demo_tgz = build_chart_tgz(&[
        (
            "demo-app/Chart.yaml",
            b"apiVersion: v2\nname: demo-app\nversion: 1.10.0\nappVersion: \"14\"\ndescription: Edge web gateway\n",
        ),
        ("demo-app/README.md", b"# Demo App\nWelcome to demo-app!\n"),
        ("demo-app/values.yaml", b"replicaCount: 2\nservice:\n  port: 8080\n"),
    ]);

    let no_readme_tgz = build_chart_tgz(&[
        (
            "no-readme-app/Chart.yaml",
            b"apiVersion: v2\nname: no-readme-app\nversion: 1.0.0\ndescription: Minimal chart\n",
        ),
        ("no-readme-app/values.yaml", b"enabled: true\n"),
    ]);

    let index_yaml = format!(
        r#"apiVersion: v1
entries:
  demo-app:
  - name: demo-app
    version: 2.0.0
    deprecated: true
    description: Deprecated v2
    created: "2026-06-01T00:00:00Z"
    urls:
    - {uri}/charts/demo-app-1.10.0.tgz
  - name: demo-app
    version: 1.10.0
    appVersion: "14"
    description: Edge web gateway
    keywords:
    - web
    - ingress-edge
    created: "2026-05-01T00:00:00Z"
    urls:
    - {uri}/charts/demo-app-1.10.0.tgz
  - name: demo-app
    version: "1.2"
    description: Loose semver version
    created: "2026-03-01T00:00:00Z"
    urls:
    - {uri}/charts/demo-app-1.10.0.tgz
  - name: demo-app
    version: 1.2.0-rc.1
    description: Prerelease
    created: "2026-02-01T00:00:00Z"
    urls:
    - {uri}/charts/demo-app-1.10.0.tgz
  no-readme-app:
  - name: no-readme-app
    version: 1.0.0
    description: Minimal chart without readme
    keywords:
    - minimal
    created: "2026-04-01T00:00:00Z"
    urls:
    - {uri}/charts/no-readme-app-1.0.0.tgz
  all-deprecated:
  - name: all-deprecated
    version: 1.0.0
    deprecated: true
  - name: all-deprecated
    version: 0.5.0
    deprecated: true
"#,
        uri = server.uri()
    );

    Mock::given(method("GET"))
        .and(path("/charts/index.yaml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(index_yaml))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/charts/demo-app-1.10.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(demo_tgz))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/charts/no-readme-app-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(no_readme_tgz))
        .mount(&server)
        .await;

    let cfg = isolated_config(tmp.path());
    let cache_dir = cfg.repository_cache.clone().expect("cache dir");
    let svc = HelmService::new(cfg);

    svc.add_repo(&HelmRepoSpec::new(
        "local",
        format!("{}/charts", server.uri()),
    ))
    .await
    .expect("add local repo");

    // 1. Default listing excludes all-deprecated charts and picks latest non-deprecated version.
    let all = svc
        .list_charts(&ChartFilter::default())
        .await
        .expect("list charts");
    let names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["demo-app", "no-readme-app"]);
    assert_eq!(all[0].version, "1.10.0");
    assert_eq!(all[0].app_version.as_deref(), Some("14"));
    assert!(!all[0].deprecated);

    // 2. Search across all 6 fields (name, version, app_version, keywords, description, repo) + exact repo filter.
    for q in ["DEMO", "1.10", "14", "ingress-edge", "gateway", "local"] {
        let matched = svc
            .list_charts(&ChartFilter {
                query: Some(q.to_string()),
                repo: Some("local".to_string()),
            })
            .await
            .expect("filter query");
        assert!(
            matched.iter().any(|c| c.name == "demo-app"),
            "query `{q}` must match demo-app"
        );
    }
    let wrong_repo = svc
        .list_charts(&ChartFilter {
            query: None,
            repo: Some("nonexistent".to_string()),
        })
        .await
        .expect("wrong repo");
    assert!(wrong_repo.is_empty());

    // 3. chart_versions returns ALL versions newest-first, preserving `deprecated: true`.
    let versions = svc
        .chart_versions("local", "demo-app")
        .await
        .expect("chart versions");
    let ver_strs: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
    assert_eq!(ver_strs, vec!["2.0.0", "1.10.0", "1.2", "1.2.0-rc.1"]);
    assert!(versions[0].deprecated);
    assert!(!versions[1].deprecated);

    // All-deprecated chart is excluded from chart_versions too.
    assert!(matches!(
        svc.chart_versions("local", "all-deprecated").await,
        Err(HelmError::ChartNotFound { .. })
    ));

    // 4. Genuine mtime + file_size cache hit & invalidation check.
    let idx_path = cache_dir.join("local-index.yaml");
    let orig_meta = std::fs::metadata(&idx_path).expect("idx meta");
    let orig_mtime = orig_meta.modified().expect("orig mtime");
    let orig_bytes = std::fs::read(&idx_path).expect("read idx");

    // Replace "Edge web gateway" with same-length "Modified gateway" and restore exact mtime -> cache HIT!
    let same_len_content = String::from_utf8(orig_bytes.clone())
        .expect("utf8")
        .replace("Edge web gateway", "Modified gateway");
    assert_eq!(same_len_content.len(), orig_bytes.len());
    std::fs::write(&idx_path, &same_len_content).expect("rewrite same-len");
    std::fs::File::options()
        .write(true)
        .open(&idx_path)
        .expect("open idx")
        .set_modified(orig_mtime)
        .expect("restore mtime");

    let cached_hit = svc
        .list_charts(&ChartFilter {
            query: Some("demo-app".to_string()),
            repo: None,
        })
        .await
        .expect("cached hit");
    assert_eq!(
        cached_hit[0].description, "Edge web gateway",
        "unchanged mtime+size must serve from cache without re-parsing"
    );

    // Changing file size (even with restored mtime) MUST invalidate cache!
    let longer_content = format!("{same_len_content}\n# extra bytes\n");
    std::fs::write(&idx_path, &longer_content).expect("rewrite longer");
    std::fs::File::options()
        .write(true)
        .open(&idx_path)
        .expect("open idx")
        .set_modified(orig_mtime)
        .expect("restore mtime");

    let invalidated = svc
        .list_charts(&ChartFilter {
            query: Some("demo-app".to_string()),
            repo: None,
        })
        .await
        .expect("re-parsed after size change");
    assert_eq!(invalidated[0].description, "Modified gateway");

    // Restore original index before helm show.
    std::fs::write(&idx_path, &orig_bytes).expect("restore idx");
    svc.invalidate_index_cache();

    // 5. Real `helm show readme` (present & absent) and `helm show values`.
    let readme = svc
        .chart_readme("local", "demo-app", Some("1.10.0"))
        .await
        .expect("show readme");
    assert!(readme.contains("Welcome to demo-app!"));

    let missing_readme = svc
        .chart_readme("local", "no-readme-app", Some("1.0.0"))
        .await
        .expect("show absent readme succeeds with empty output");
    assert!(missing_readme.is_empty());

    let values = svc
        .chart_values("local", "demo-app", Some("1.10.0"))
        .await
        .expect("show values");
    assert!(values.contains("replicaCount: 2"));
    assert!(values.contains("port: 8080"));
}

// ---------------------------------------------------------------------------
// 2. Artifact Hub `fetch_public_repos()` Tests (`wiremock`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fetch_public_repos_sorts_tolerates_nulls_and_handles_errors() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/ok.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "name": "zeta",
                "url": "https://zeta.example.com",
                "display_name": null,
                "official": true,
                "unknown_extra_field": 12345
            },
            {
                "name": "alpha",
                "url": "https://alpha.example.com",
                "display_name": "Alpha Charts",
                "verified_publisher": true,
                "disabled": false,
                "organization_name": "alpha-org"
            }
        ])))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/slow.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(500))
                .set_body_string("[]"),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/err500.json"))
        .respond_with(ResponseTemplate::new(500).set_body_string("internal error"))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/bad.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{not valid json"))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/huge.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(vec![b' '; MAX_PUBLIC_REPOS_RESPONSE_BYTES + 64]),
        )
        .mount(&server)
        .await;

    // 1. Success + deterministic sorting + null display_name + unknown fields.
    let svc_ok = HelmService::new(HelmConfig {
        public_repos_url: format!("{}/ok.json", server.uri()),
        ..HelmConfig::default()
    });
    let repos = svc_ok.fetch_public_repos().await.expect("fetch ok");
    assert_eq!(repos.len(), 2);
    assert_eq!(repos[0].name, "alpha");
    assert_eq!(repos[0].display_name.as_deref(), Some("Alpha Charts"));
    assert!(repos[0].verified_publisher);
    assert_eq!(repos[1].name, "zeta");
    assert_eq!(repos[1].display_name, None);
    assert!(repos[1].official);

    // 2. Timeout -> HelmError::Http.
    let svc_timeout = HelmService::new(HelmConfig {
        public_repos_url: format!("{}/slow.json", server.uri()),
        public_repos_timeout: Duration::from_millis(80),
        ..HelmConfig::default()
    });
    assert!(matches!(
        svc_timeout.fetch_public_repos().await,
        Err(HelmError::Http(_))
    ));

    // 3. HTTP 500 -> HelmError::Http.
    let svc_500 = HelmService::new(HelmConfig {
        public_repos_url: format!("{}/err500.json", server.uri()),
        ..HelmConfig::default()
    });
    assert!(matches!(
        svc_500.fetch_public_repos().await,
        Err(HelmError::Http(_))
    ));

    // 4. Malformed JSON -> HelmError::JsonParse.
    let svc_bad = HelmService::new(HelmConfig {
        public_repos_url: format!("{}/bad.json", server.uri()),
        ..HelmConfig::default()
    });
    assert!(matches!(
        svc_bad.fetch_public_repos().await,
        Err(HelmError::JsonParse(_))
    ));

    // 5. Oversized body (> 16 MiB) -> HelmError::Http.
    let svc_huge = HelmService::new(HelmConfig {
        public_repos_url: format!("{}/huge.json", server.uri()),
        ..HelmConfig::default()
    });
    assert!(matches!(
        svc_huge.fetch_public_repos().await,
        Err(HelmError::Http(_))
    ));

    // 6. Proxy error redacts embedded proxy credentials!
    let svc_proxy = HelmService::new(HelmConfig {
        public_repos_url: format!("{}/ok.json", server.uri()),
        https_proxy: Some("http://alice:proxy-secret-xyz@127.0.0.1:1".to_string()),
        public_repos_timeout: Duration::from_secs(2),
        ..HelmConfig::default()
    });
    let proxy_err = svc_proxy
        .fetch_public_repos()
        .await
        .expect_err("unreachable proxy must fail");
    assert!(matches!(proxy_err, HelmError::Http(_)));
    assert!(!proxy_err.to_string().contains("proxy-secret-xyz"));
    assert!(!format!("{proxy_err:?}").contains("proxy-secret-xyz"));
}

// ---------------------------------------------------------------------------
// 3. Real `helm v3.22.2` End-to-End Release Lifecycle Tests (Fake K8s API)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn real_helm_full_release_lifecycle_install_list_details_upgrade_history_rollback_uninstall() {
    let tmp = TestTempDir::new("lifecycle");
    let (k8s_url, k8s_handle) = start_fake_k8s_server().await;
    let kc_path = write_test_kubeconfig(tmp.path(), &k8s_url);
    let repo_server = MockServer::start().await;

    let make_stack_tgz = |ver: &str, app_ver: &str| {
        let chart_yaml = format!(
            "apiVersion: v2\nname: web-stack\nversion: {ver}\nappVersion: \"{app_ver}\"\ndescription: Stack with StatefulSet and ClusterRole\n"
        );
        build_chart_tgz(&[
            ("web-stack/Chart.yaml", chart_yaml.as_bytes()),
            (
                "web-stack/values.yaml",
                b"greeting: hello\nreplicas: 1\n",
            ),
            (
                "web-stack/templates/configmap.yaml",
                b"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-cfg\ndata:\n  greeting: {{ .Values.greeting | quote }}\n",
            ),
            (
                "web-stack/templates/statefulset.yaml",
                b"apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: {{ .Release.Name }}-db\nspec:\n  replicas: {{ .Values.replicas }}\n",
            ),
            (
                "web-stack/templates/clusterrole.yaml",
                b"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: {{ .Release.Name }}-reader\nrules: []\n",
            ),
            (
                "web-stack/templates/NOTES.txt",
                b"Installed {{ .Release.Name }} greeting={{ .Values.greeting }} replicas={{ .Values.replicas }}\n",
            ),
        ])
    };

    let tgz_v1 = make_stack_tgz("1.0.0", "2.0.0");
    let tgz_v2 = make_stack_tgz("1.1.0", "2.1.0");

    let index_yaml = format!(
        r#"apiVersion: v1
entries:
  web-stack:
  - name: web-stack
    version: 1.1.0
    appVersion: "2.1.0"
    created: "2026-05-02T00:00:00Z"
    urls:
    - {uri}/repo/web-stack-1.1.0.tgz
  - name: web-stack
    version: 1.0.0
    appVersion: "2.0.0"
    created: "2026-05-01T00:00:00Z"
    urls:
    - {uri}/repo/web-stack-1.0.0.tgz
"#,
        uri = repo_server.uri()
    );

    Mock::given(method("GET"))
        .and(path("/repo/index.yaml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(index_yaml))
        .mount(&repo_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repo/web-stack-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tgz_v1))
        .mount(&repo_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repo/web-stack-1.1.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tgz_v2))
        .mount(&repo_server)
        .await;

    let svc = HelmService::new(isolated_config(tmp.path()));
    svc.add_repo(&HelmRepoSpec::new(
        "local",
        format!("{}/repo", repo_server.uri()),
    ))
    .await
    .expect("add local repo");

    // 1. Validate MAX_RELEASE_NAME_LEN = 50 rejection before spawning Helm.
    let too_long_req = InstallChartReq {
        chart: "local/web-stack".to_string(),
        name: Some("a".repeat(MAX_RELEASE_NAME_LEN + 1)),
        namespace: "apps".to_string(),
        version: Some("1.0.0".to_string()),
        values_yaml: None,
        create_namespace: true,
    };
    assert!(matches!(
        svc.install_chart(&kc_path, &too_long_req).await,
        Err(HelmError::InvalidReleaseName { .. })
    ));

    // 2. Named install into new namespace with custom values YAML.
    let install_res = svc
        .install_chart(
            &kc_path,
            &InstallChartReq {
                chart: "local/web-stack".to_string(),
                name: Some("my-stack".to_string()),
                namespace: "apps".to_string(),
                version: Some("1.0.0".to_string()),
                values_yaml: Some("greeting: hola\nreplicas: 2\n".to_string()),
                create_namespace: true,
            },
        )
        .await
        .expect("named install");
    assert_eq!(install_res.release_name, "my-stack");
    assert_eq!(install_res.namespace, "apps");
    assert_eq!(install_res.revision, Some(1));
    assert_eq!(install_res.status, Some(HelmReleaseStatus::Deployed));
    assert!(install_res.notes.contains("greeting=hola"));
    assert!(install_res.raw_output.contains("NAME: my-stack"));

    // 3. Auto-named install (--generate-name) into default namespace with NO user values.
    let gen_res = svc
        .install_chart(
            &kc_path,
            &InstallChartReq {
                chart: "local/web-stack".to_string(),
                name: None,
                namespace: "default".to_string(),
                version: Some("1.0.0".to_string()),
                values_yaml: None,
                create_namespace: false,
            },
        )
        .await
        .expect("generate-name install");
    assert!(gen_res.release_name.starts_with("web-stack-"));
    assert_eq!(gen_res.namespace, "default");

    // Verify user_supplied_only: true normalizes Helm's "null\n" to "" while false returns computed defaults!
    let gen_user_details = svc
        .release_details(&kc_path, "default", &gen_res.release_name, true)
        .await
        .expect("gen user details");
    assert_eq!(gen_user_details.values_yaml, "");

    let gen_all_details = svc
        .release_details(&kc_path, "default", &gen_res.release_name, false)
        .await
        .expect("gen all details");
    assert!(gen_all_details.values_yaml.contains("greeting: hello"));

    // 4. list_releases: all namespaces vs per-namespace (with duplicate namespace deduplication).
    let all_rels = svc
        .list_releases(&kc_path, &[])
        .await
        .expect("list all releases");
    assert_eq!(all_rels.len(), 2);

    let dedup_multi_ns = svc
        .list_releases(
            &kc_path,
            &[
                "default".to_string(),
                "apps".to_string(),
                "apps".to_string(),
            ],
        )
        .await
        .expect("list multi-ns with dedup");
    assert_eq!(dedup_multi_ns.len(), 2);
    assert_eq!(dedup_multi_ns[0].namespace, "apps");
    assert_eq!(dedup_multi_ns[1].namespace, "default");

    let apps_rels = svc
        .list_releases(&kc_path, &["apps".to_string()])
        .await
        .expect("list apps releases");
    assert_eq!(apps_rels.len(), 1);
    assert_eq!(apps_rels[0].name, "my-stack");
    assert_eq!(apps_rels[0].chart_name, "web-stack");
    assert_eq!(apps_rels[0].chart_version, "1.0.0");
    assert_eq!(apps_rels[0].revision, 1);
    assert_eq!(apps_rels[0].status, HelmReleaseStatus::Deployed);

    // 5. release_details: values, notes (stripped NOTES: header), resources, grouped_resources, StatefulSet flag.
    let details = svc
        .release_details(&kc_path, "apps", "my-stack", true)
        .await
        .expect("release details");
    assert!(details.values_yaml.contains("greeting: hola"));
    assert!(!details.notes.starts_with("NOTES:"));
    assert!(details.notes.contains("Installed my-stack greeting=hola replicas=2"));
    assert!(details.has_stateful_set);
    assert_eq!(
        STATEFULSET_PVC_UNINSTALL_WARNING,
        "Note: StatefulSet Volumes won't be deleted automatically"
    );
    assert!(is_helm_release_secret("helm.sh/release.v1"));

    let ss = details
        .grouped_resources
        .get("StatefulSet")
        .expect("StatefulSet group");
    assert_eq!(ss.len(), 1);
    assert_eq!(ss[0].name, "my-stack-db");
    assert_eq!(ss[0].namespace.as_deref(), Some("apps"));

    let cr = details
        .grouped_resources
        .get("ClusterRole")
        .expect("ClusterRole group");
    assert_eq!(cr.len(), 1);
    assert_eq!(cr[0].name, "my-stack-reader");
    assert_eq!(cr[0].namespace, None, "ClusterRole must stay cluster-scoped");

    // 6. Upgrade with explicit chart + version + --reuse-values -> revision 2.
    svc.upgrade_release(
        &kc_path,
        &UpgradeReleaseReq {
            release_name: "my-stack".to_string(),
            namespace: "apps".to_string(),
            chart: Some("local/web-stack".to_string()),
            version: Some("1.1.0".to_string()),
            values_yaml: Some("replicas: 4\n".to_string()),
            reuse_values: true,
            reset_values: false,
        },
    )
    .await
    .expect("explicit upgrade");

    let rev2_details = svc
        .release_details(&kc_path, "apps", "my-stack", true)
        .await
        .expect("rev2 details");
    assert!(rev2_details.values_yaml.contains("greeting: hola"));
    assert!(rev2_details.values_yaml.contains("replicas: 4"));

    // Reject conflicting reuse_values + reset_values.
    assert!(matches!(
        svc.upgrade_release(
            &kc_path,
            &UpgradeReleaseReq {
                release_name: "my-stack".to_string(),
                namespace: "apps".to_string(),
                chart: Some("local/web-stack".to_string()),
                version: None,
                values_yaml: None,
                reuse_values: true,
                reset_values: true,
            },
        )
        .await,
        Err(HelmError::InvalidInput(_))
    ));

    // 7. Inline Values-only save (`chart: None` auto-resolves `local/web-stack` v1.1.0) -> revision 3!
    svc.upgrade_release(
        &kc_path,
        &UpgradeReleaseReq {
            release_name: "my-stack".to_string(),
            namespace: "apps".to_string(),
            chart: None,
            version: None,
            values_yaml: Some("greeting: bonjour\nreplicas: 5\n".to_string()),
            reuse_values: false,
            reset_values: false,
        },
    )
    .await
    .expect("inline values-only upgrade auto-resolving repo/chart");

    let rev3_details = svc
        .release_details(&kc_path, "apps", "my-stack", true)
        .await
        .expect("rev3 details");
    assert!(rev3_details.values_yaml.contains("greeting: bonjour"));
    assert!(rev3_details.values_yaml.contains("replicas: 5"));

    // 8. release_history sorted strictly descending: [3, 2, 1].
    let hist = svc
        .release_history(&kc_path, "apps", "my-stack")
        .await
        .expect("release history");
    let revs: Vec<u32> = hist.iter().map(|r| r.revision).collect();
    assert_eq!(revs, vec![3, 2, 1]);
    assert_eq!(hist[0].chart_version, "1.1.0");
    assert_eq!(hist[2].chart_version, "1.0.0");

    // 9. rollback_release rejects revision 0, and rolls back to revision 1 -> creates revision 4.
    assert!(matches!(
        svc.rollback_release(&kc_path, "apps", "my-stack", 0).await,
        Err(HelmError::InvalidInput(_))
    ));
    let rb_out = svc
        .rollback_release(&kc_path, "apps", "my-stack", 1)
        .await
        .expect("rollback to 1");
    assert!(rb_out.contains("Rollback was a success"));

    let hist_after_rb = svc
        .release_history(&kc_path, "apps", "my-stack")
        .await
        .expect("history after rollback");
    let revs_after_rb: Vec<u32> = hist_after_rb.iter().map(|r| r.revision).collect();
    assert_eq!(revs_after_rb, vec![4, 3, 2, 1]);
    assert_eq!(hist_after_rb[0].description, "Rollback to 1");
    assert_eq!(hist_after_rb[0].status, HelmReleaseStatus::Deployed);

    // 10. uninstall_release removes release cleanly.
    let un_out = svc
        .uninstall_release(&kc_path, "apps", "my-stack")
        .await
        .expect("uninstall");
    assert!(un_out.contains("uninstalled"));

    let after_uninstall = svc
        .list_releases(&kc_path, &["apps".to_string()])
        .await
        .expect("list apps after uninstall");
    assert!(after_uninstall.is_empty());

    // Inline upgrade (`chart: None`) for a missing release returns ChartNotFound.
    assert!(matches!(
        svc.upgrade_release(
            &kc_path,
            &UpgradeReleaseReq {
                release_name: "my-stack".to_string(),
                namespace: "apps".to_string(),
                chart: None,
                version: None,
                values_yaml: Some("replicas: 1\n".to_string()),
                reuse_values: false,
                reset_values: false,
            },
        )
        .await,
        Err(HelmError::ChartNotFound { .. })
    ));

    k8s_handle.abort();
}

// ---------------------------------------------------------------------------
// 4. Process Isolation, 0o600 Temp Values Cleanup, Timeout, Output Cap & EC#14
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn temp_values_file_is_0600_during_exec_and_deleted_on_success_and_failure() {
    let tmp = TestTempDir::new("temp-values");
    let record_file = tmp.path().join("recorded.txt");
    let script = format!(
        r#"#!/bin/sh
val_path=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--values" ]; then
    shift
    val_path="$1"
  fi
  shift
done
mode=$(stat -c "%a" "$val_path")
printf "%s|%s\n" "$mode" "$val_path" > "{}"
if [ -f "{}/fail.flag" ]; then
  echo "simulated install failure" >&2
  exit 1
fi
echo "NAME: probe-rel"
echo "NAMESPACE: default"
echo "STATUS: deployed"
echo "REVISION: 1"
"#,
        record_file.display(),
        tmp.path().display()
    );
    let fake_helm = write_executable_script(tmp.path(), "fake-helm", &script);
    let kc = tmp.path().join("kc.yaml");
    std::fs::write(&kc, "apiVersion: v1\n").expect("kc");

    let svc = HelmService::new(HelmConfig {
        helm_binary: Some(fake_helm),
        auto_bootstrap_bitnami: false,
        ..HelmConfig::default()
    });

    // Success path: 0o600 during exec AND deleted afterward.
    svc.install_chart(
        &kc,
        &InstallChartReq {
            chart: "repo/app".to_string(),
            name: Some("probe-rel".to_string()),
            namespace: "default".to_string(),
            version: None,
            values_yaml: Some("secret: abc\n".to_string()),
            create_namespace: false,
        },
    )
    .await
    .expect("stub install success");

    let rec = std::fs::read_to_string(&record_file).expect("read record");
    let (mode, val_path) = rec.trim().split_once('|').expect("mode|path");
    assert_eq!(mode, "600");
    assert!(
        !Path::new(val_path).exists(),
        "temp values file must be deleted on success"
    );

    // Failure path: 0o600 during exec AND STILL deleted on CLI failure!
    std::fs::write(tmp.path().join("fail.flag"), "1").expect("flag");
    let err = svc
        .install_chart(
            &kc,
            &InstallChartReq {
                chart: "repo/app".to_string(),
                name: Some("probe-rel".to_string()),
                namespace: "default".to_string(),
                version: None,
                values_yaml: Some("secret: failcase\n".to_string()),
                create_namespace: false,
            },
        )
        .await
        .expect_err("stub install failure");
    assert!(matches!(err, HelmError::CommandFailed { .. }));

    let rec_fail = std::fs::read_to_string(&record_file).expect("read fail record");
    let (mode_fail, val_path_fail) = rec_fail.trim().split_once('|').expect("mode|path");
    assert_eq!(mode_fail, "600");
    assert!(
        !Path::new(val_path_fail).exists(),
        "temp values file must be deleted on failure"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn subprocess_env_isolation_timeout_output_cap_and_binary_not_found() {
    let tmp = TestTempDir::new("hygiene");

    // 1. Missing binary -> BinaryNotFound.
    let svc_missing = HelmService::new(HelmConfig {
        helm_binary: Some(tmp.path().join("does-not-exist-helm")),
        ..HelmConfig::default()
    });
    assert!(matches!(
        svc_missing.helm_env().await,
        Err(HelmError::BinaryNotFound { .. })
    ));

    // 2. Env inspection stub: verifies KUBECONFIG, NO_PROXY, HTTPS_PROXY, and stripped HELM_KUBE*.
    let env_script = r#"#!/bin/sh
echo "KUBECONFIG=$KUBECONFIG"
echo "NO_PROXY=$NO_PROXY"
echo "HTTPS_PROXY=$HTTPS_PROXY"
echo "HELM_KUBECONTEXT=$HELM_KUBECONTEXT"
echo "HELM_NAMESPACE=$HELM_NAMESPACE"
echo '[]'
"#;
    let env_stub = write_executable_script(tmp.path(), "env-helm", env_script);
    let kc = tmp.path().join("cluster.kubeconfig");
    std::fs::write(&kc, "apiVersion: v1\n").expect("kc");

    let env_svc = HelmService::new(HelmConfig {
        helm_binary: Some(env_stub.clone()),
        https_proxy: Some("http://proxy.corp:8080".to_string()),
        ..HelmConfig::default()
    });
    let env_out = env_svc.helm_env().await.expect("parse stub env");
    assert_eq!(
        env_out.raw.get("HTTPS_PROXY").map(String::as_str),
        Some("http://proxy.corp:8080")
    );
    let no_proxy = env_out.raw.get("NO_PROXY").map(String::as_str).unwrap_or("");
    assert!(no_proxy.contains("localhost"));
    assert!(no_proxy.contains("127.0.0.1"));
    assert_eq!(
        env_out.raw.get("HELM_KUBECONTEXT").map(String::as_str),
        Some("")
    );
    assert_eq!(
        env_out.raw.get("HELM_NAMESPACE").map(String::as_str),
        Some("")
    );

    // 3. Timeout enforcement.
    let slow_stub = write_executable_script(tmp.path(), "slow-helm", "#!/bin/sh\nsleep 5\n");
    let slow_svc = HelmService::new(HelmConfig {
        helm_binary: Some(slow_stub),
        command_timeout: Duration::from_millis(120),
        ..HelmConfig::default()
    });
    assert!(matches!(
        slow_svc.helm_env().await,
        Err(HelmError::Timeout { .. })
    ));

    // 4. Bounded output cap enforcement.
    let chatty_stub = write_executable_script(
        tmp.path(),
        "chatty-helm",
        "#!/bin/sh\nhead -c 4096 /dev/zero | tr '\\0' 'A'\n",
    );
    let cap_svc = HelmService::new(HelmConfig {
        helm_binary: Some(chatty_stub),
        max_output_bytes: 512,
        ..HelmConfig::default()
    });
    assert!(matches!(
        cap_svc.helm_env().await,
        Err(HelmError::OutputTooLarge { limit: 512 })
    ));

    // 5. Cluster-scoped call passes BOTH KUBECONFIG env var AND --kubeconfig CLI arg.
    let kc_capture = tmp.path().join("kc_capture.txt");
    let kc_script = format!(
        r#"#!/bin/sh
printf "ENV=%s\nARGS=%s\n" "$KUBECONFIG" "$*" > "{}"
echo '[]'
"#,
        kc_capture.display()
    );
    let kc_stub = write_executable_script(tmp.path(), "kc-helm", &kc_script);
    let kc_svc = HelmService::new(HelmConfig {
        helm_binary: Some(kc_stub),
        ..HelmConfig::default()
    });
    let listed = kc_svc.list_releases(&kc, &[]).await.expect("kc list");
    assert!(listed.is_empty());
    let captured = std::fs::read_to_string(&kc_capture).expect("read kc capture");
    let kc_str = kc.to_string_lossy();
    assert!(captured.contains(&format!("ENV={kc_str}")));
    assert!(captured.contains(&format!("--kubeconfig {kc_str}")));

    // 6. Empty HELM_REPOSITORY_CONFIG in `helm env` returns MissingEnvVar.
    let empty_env_stub = write_executable_script(
        tmp.path(),
        "empty-env-helm",
        "#!/bin/sh\necho 'HELM_REPOSITORY_CONFIG=\"\"'\necho 'HELM_REPOSITORY_CACHE=\"\"'\n",
    );
    let missing_env_svc = HelmService::new(HelmConfig {
        helm_binary: Some(empty_env_stub),
        auto_bootstrap_bitnami: false,
        ..HelmConfig::default()
    });
    assert!(matches!(
        missing_env_svc.list_repos().await,
        Err(HelmError::MissingEnvVar("HELM_REPOSITORY_CONFIG"))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn ec14_auto_bootstrap_bitnami_on_empty_list_and_update() {
    let tmp = TestTempDir::new("ec14");
    let repo_cfg = tmp.path().join("repositories.yaml");
    let repo_cache = tmp.path().join("cache");
    std::fs::create_dir_all(&repo_cache).expect("cache");
    let calls_log = tmp.path().join("calls.log");

    let script = format!(
        r#"#!/bin/sh
echo "$*" >> "{log}"
if [ "$1" = "repo" ] && [ "$2" = "add" ]; then
  cat > "{cfg}" <<EOF
apiVersion: ""
repositories:
- name: $3
  url: $4
EOF
  echo "\"$3\" has been added to your repositories"
  exit 0
fi
if [ "$1" = "repo" ] && [ "$2" = "update" ]; then
  echo "Error: {marker}" >&2
  exit 1
fi
exit 0
"#,
        log = calls_log.display(),
        cfg = repo_cfg.display(),
        marker = NO_REPOSITORIES_FOUND_MARKER,
    );
    let stub = write_executable_script(tmp.path(), "bootstrap-helm", &script);

    let svc = HelmService::new(HelmConfig {
        helm_binary: Some(stub),
        repository_config: Some(repo_cfg.clone()),
        repository_cache: Some(repo_cache),
        auto_bootstrap_bitnami: true,
        ..HelmConfig::default()
    });

    // list_repos() sees missing repositories.yaml -> auto-bootstraps bitnami!
    let repos = svc.list_repos().await.expect("list repos with bootstrap");
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0].name, DEFAULT_BOOTSTRAP_REPO_NAME);
    assert_eq!(repos[0].url, DEFAULT_BOOTSTRAP_REPO_URL);

    // update_repos() receiving NO_REPOSITORIES_FOUND_MARKER -> auto-bootstraps bitnami!
    let up = svc.update_repos().await.expect("update with bootstrap");
    assert!(up.contains("bitnami"));

    let log_text = std::fs::read_to_string(&calls_log).expect("read log");
    let expected_add = format!(
        "repo add {DEFAULT_BOOTSTRAP_REPO_NAME} {DEFAULT_BOOTSTRAP_REPO_URL}"
    );
    assert_eq!(
        log_text.lines().filter(|l| *l == expected_add).count(),
        2
    );
}

// ---------------------------------------------------------------------------
// 5. Native `.tgz` / `.tar` Archive Inspector File-Level Security Tests
// ---------------------------------------------------------------------------

#[test]
fn inspect_chart_archive_file_valid_plain_tar_and_security_rejections() {
    let tmp = TestTempDir::new("archive");

    let valid_entries = [
        (
            "demo/Chart.yaml",
            b"apiVersion: v2\nname: demo\nversion: 0.3.0\ndescription: Local archive\n".as_slice(),
        ),
        ("demo/README.md", b"# Demo\n".as_slice()),
        ("demo/values.yaml", b"foo: bar\n".as_slice()),
    ];

    // 1. Valid .tgz file on disk.
    let tgz_path = tmp.path().join("demo-0.3.0.tgz");
    std::fs::write(&tgz_path, build_chart_tgz(&valid_entries)).expect("write tgz");
    let parsed_tgz = inspect_chart_archive_file(&tgz_path).expect("inspect tgz file");
    assert_eq!(parsed_tgz.name, "demo");
    assert_eq!(parsed_tgz.version, "0.3.0");
    assert_eq!(parsed_tgz.readme.as_deref(), Some("# Demo\n"));
    assert_eq!(parsed_tgz.values_yaml.as_deref(), Some("foo: bar\n"));

    // 2. Valid plain uncompressed .tar file on disk.
    let tar_path = tmp.path().join("demo-0.3.0.tar");
    std::fs::write(&tar_path, build_tar_bytes(&valid_entries)).expect("write tar");
    let parsed_tar = inspect_chart_archive_file(&tar_path).expect("inspect tar file");
    assert_eq!(parsed_tar.name, "demo");

    // 3. Reject symlink file on disk.
    #[cfg(unix)]
    {
        let link_path = tmp.path().join("link.tgz");
        std::os::unix::fs::symlink(&tgz_path, &link_path).expect("symlink");
        assert!(matches!(
            inspect_chart_archive_file(&link_path),
            Err(HelmError::InvalidArchive(_))
        ));
    }

    // 4. Reject directory (non-regular file).
    assert!(matches!(
        inspect_chart_archive_file(tmp.path()),
        Err(HelmError::InvalidArchive(_))
    ));

    // 5. Reject missing Chart.yaml.
    let no_chart = build_chart_tgz(&[("demo/README.md", b"# Missing Chart.yaml")]);
    assert!(matches!(
        inspect_chart_archive_bytes(&no_chart),
        Err(HelmError::InvalidArchive(_))
    ));

    // 6. Reject excessive entry count (> MAX_CHART_ARCHIVE_ENTRIES).
    let mut many_tar = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut many_tar);
        for i in 0..=MAX_CHART_ARCHIVE_ENTRIES {
            let p = format!("demo/f{i}.txt");
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(0);
            header.set_mode(0o644);
            header.set_path(&p).expect("path");
            header.set_cksum();
            builder.append(&header, &[][..]).expect("append");
        }
        builder.finish().expect("finish");
    }
    let many_tgz = gzip_bytes(&many_tar);
    assert!(matches!(
        inspect_chart_archive_bytes(&many_tgz),
        Err(HelmError::ArchiveLimitExceeded(_))
    ));
}

// ---------------------------------------------------------------------------
// 6. Iteration 2 Regression Integration Tests (Redaction, Validation, FIFO, YAML)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn iter2_secret_redaction_subdelims_proxy_timeout_http_and_repo_update_stdout() {
    let tmp = TestTempDir::new("iter2-redact");

    // 1. Real `helm` failure with RFC 3986 sub-delimiter embedded URL credentials.
    let real_svc = HelmService::new(isolated_config(tmp.path()));
    let evil_pw = "Real;Url,Pw'77)x]y";
    let fail_spec = HelmRepoSpec::new(
        "realfail",
        format!("http://alice:{evil_pw}@127.0.0.1:1/repo"),
    );
    let real_err = real_svc
        .add_repo(&fail_spec)
        .await
        .expect_err("unreachable repo must fail");
    assert!(!real_err.to_string().contains(evil_pw));
    assert!(!format!("{real_err:?}").contains(evil_pw));

    // 2. Timeout with sub-delimiter URL credentials must redact Timeout.command.
    let slow_stub = write_executable_script(tmp.path(), "slow-redact", "#!/bin/sh\nsleep 5\n");
    let timeout_svc = HelmService::new(HelmConfig {
        helm_binary: Some(slow_stub),
        command_timeout: Duration::from_millis(120),
        auto_bootstrap_bitnami: false,
        ..isolated_config(tmp.path())
    });
    let to_pw = "Timeout;Secret,99";
    let to_err = timeout_svc
        .add_repo(&HelmRepoSpec::new(
            "tosec",
            format!("https://alice:{to_pw}@charts.local/repo"),
        ))
        .await
        .expect_err("must time out");
    assert!(matches!(to_err, HelmError::Timeout { .. }));
    assert!(!to_err.to_string().contains(to_pw));
    assert!(!format!("{to_err:?}").contains(to_pw));

    // 3. Failing subprocess echoing HTTPS_PROXY with sub-delimiters scrubs proxy password.
    let proxy_pw = "Proxy;Semi,789";
    let echo_proxy_stub = write_executable_script(
        tmp.path(),
        "echo-proxy",
        "#!/bin/sh\necho \"proxy failed via $HTTPS_PROXY and bare Proxy;Semi,789\" >&2\nexit 1\n",
    );
    let proxy_svc = HelmService::new(HelmConfig {
        helm_binary: Some(echo_proxy_stub),
        https_proxy: Some(format!("https://proxyuser:{proxy_pw}@proxy.local:8443")),
        auto_bootstrap_bitnami: false,
        ..isolated_config(tmp.path())
    });
    let proxy_err = proxy_svc
        .helm_env()
        .await
        .expect_err("stub must fail");
    assert!(!proxy_err.to_string().contains(proxy_pw));
    assert!(!format!("{proxy_err:?}").contains(proxy_pw));

    // 4. fetch_public_repos HTTP 500 with sub-delimiter URL credentials scrubs HelmError::Http.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/err500"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;
    let http_pw = "Http500;Secret,77";
    let url_with_cred = server
        .uri()
        .replacen("http://", &format!("http://alice:{http_pw}@"), 1)
        + "/err500";
    let http_svc = HelmService::new(HelmConfig {
        public_repos_url: url_with_cred,
        ..HelmConfig::default()
    });
    let http_err = http_svc
        .fetch_public_repos()
        .await
        .expect_err("HTTP 500 must fail");
    assert!(matches!(http_err, HelmError::Http(_)));
    assert!(!http_err.to_string().contains(http_pw));
    assert!(!format!("{http_err:?}").contains(http_pw));

    // 5. update_repos / add_repo / remove_repo scrub embedded URL credentials from returned Ok(stdout).
    let update_pw = "Upd;Sec,99'q)p]b";
    let repo_stdout_stub = write_executable_script(
        tmp.path(),
        "repo-stdout",
        &format!(
            "#!/bin/sh\necho \"...Unable to get an update from the \\\"corp\\\" chart repository (https://alice:{update_pw}@unreachable.local/repo): dial tcp\"\nexit 0\n"
        ),
    );
    let repo_out_cfg = isolated_config(tmp.path());
    if let Some(repo_cfg_path) = &repo_out_cfg.repository_config {
        std::fs::write(
            repo_cfg_path,
            format!(
                "repositories:\n- name: corp\n  url: \"https://alice:{update_pw}@unreachable.local/repo\"\n"
            ),
        )
        .expect("write repositories.yaml");
    }
    let repo_out_svc = HelmService::new(HelmConfig {
        helm_binary: Some(repo_stdout_stub),
        auto_bootstrap_bitnami: false,
        ..repo_out_cfg
    });
    let up_stdout = repo_out_svc.update_repos().await.expect("exit 0 update");
    assert!(!up_stdout.contains(update_pw));
    assert!(up_stdout.contains("https://alice:[REDACTED]@unreachable.local/repo"));

    let add_stdout = repo_out_svc
        .add_repo(&HelmRepoSpec::new(
            "corp",
            format!("https://alice:{update_pw}@unreachable.local/repo"),
        ))
        .await
        .expect("exit 0 add");
    assert!(!add_stdout.contains(update_pw));
    assert!(add_stdout.contains("https://alice:[REDACTED]@unreachable.local/repo"));

    let rm_stdout = repo_out_svc.remove_repo("corp").await.expect("exit 0 remove");
    assert!(!rm_stdout.contains(update_pw));
    assert!(rm_stdout.contains("https://alice:[REDACTED]@unreachable.local/repo"));
}

#[cfg(unix)]
#[tokio::test]
async fn iter2_pre_trim_and_hardened_validators_reject_before_spawning_helm() {
    let tmp = TestTempDir::new("iter2-validate");
    let sentinel = tmp.path().join("spawned.log");
    let stub = write_executable_script(
        tmp.path(),
        "sentinel-helm",
        &format!("#!/bin/sh\necho \"$*\" >> \"{}\"\nexit 0\n", sentinel.display()),
    );
    let kc = tmp.path().join("kc.yaml");
    std::fs::write(&kc, "apiVersion: v1\n").expect("kc");

    let svc = HelmService::new(HelmConfig {
        helm_binary: Some(stub),
        auto_bootstrap_bitnami: false,
        ..isolated_config(tmp.path())
    });

    // install_chart: control chars / whitespace in name or version & bad chart refs.
    for bad_name in ["\n", "valid\n", "   ", "  --flag"] {
        let res = svc
            .install_chart(
                &kc,
                &InstallChartReq {
                    chart: "bitnami/nginx".to_string(),
                    name: Some(bad_name.to_string()),
                    namespace: "default".to_string(),
                    version: None,
                    values_yaml: None,
                    create_namespace: false,
                },
            )
            .await;
        assert!(
            matches!(res, Err(HelmError::InvalidReleaseName { .. })),
            "expected InvalidReleaseName for name={bad_name:?}"
        );
    }

    for bad_ver in [
        "\n",
        "1.0.0\n",
        "   ",
        "../escape",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://evil.com/repo",
        "foo;rm",
    ] {
        let res = svc
            .install_chart(
                &kc,
                &InstallChartReq {
                    chart: "bitnami/nginx".to_string(),
                    name: Some("valid-rel".to_string()),
                    namespace: "default".to_string(),
                    version: Some(bad_ver.to_string()),
                    values_yaml: None,
                    create_namespace: false,
                },
            )
            .await;
        assert!(
            matches!(res, Err(HelmError::InvalidInput(_))),
            "expected InvalidInput for install version={bad_ver:?}"
        );
    }

    for bad_chart in [
        "  --kube-token=evil",
        "../escape",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://evil.com/repo",
        "; rm -rf /",
        "foo bar",
        "foo;rm",
        "valid\n",
    ] {
        let res = svc
            .install_chart(
                &kc,
                &InstallChartReq {
                    chart: bad_chart.to_string(),
                    name: Some("valid-rel".to_string()),
                    namespace: "default".to_string(),
                    version: None,
                    values_yaml: None,
                    create_namespace: false,
                },
            )
            .await;
        assert!(
            matches!(res, Err(HelmError::InvalidInput(_))),
            "expected InvalidInput for install chart={bad_chart:?}"
        );
    }

    // upgrade_release: pre-trim checks on chart and version (including when chart: None!).
    for bad_chart in ["\n", "valid\n", "  --kube-token=evil", "../escape", "foo;rm"] {
        let res = svc
            .upgrade_release(
                &kc,
                &UpgradeReleaseReq {
                    release_name: "myrel".to_string(),
                    namespace: "default".to_string(),
                    chart: Some(bad_chart.to_string()),
                    version: None,
                    values_yaml: None,
                    reuse_values: false,
                    reset_values: false,
                },
            )
            .await;
        assert!(
            matches!(res, Err(HelmError::InvalidInput(_))),
            "expected InvalidInput for upgrade chart={bad_chart:?}"
        );
    }
    for bad_ver in ["\n", "1.0.0\n", "   ", "../escape", "foo;rm"] {
        let res = svc
            .upgrade_release(
                &kc,
                &UpgradeReleaseReq {
                    release_name: "myrel".to_string(),
                    namespace: "default".to_string(),
                    chart: None,
                    version: Some(bad_ver.to_string()),
                    values_yaml: None,
                    reuse_values: false,
                    reset_values: false,
                },
            )
            .await;
        assert!(
            matches!(res, Err(HelmError::InvalidInput(_))),
            "expected InvalidInput for upgrade(chart=None) version={bad_ver:?}"
        );
    }

    // chart_readme / chart_values: pre-trim version & hardened chart_name.
    for bad_ver in ["\n", "valid\n", "   ", "../escape", "foo;rm"] {
        assert!(matches!(
            svc.chart_readme("bitnami", "nginx", Some(bad_ver)).await,
            Err(HelmError::InvalidInput(_))
        ));
        assert!(matches!(
            svc.chart_values("bitnami", "nginx", Some(bad_ver)).await,
            Err(HelmError::InvalidInput(_))
        ));
    }
    for bad_name in ["foo;rm", "javascript:alert(1)", "../escape", "-flag"] {
        assert!(matches!(
            svc.chart_readme("bitnami", bad_name, None).await,
            Err(HelmError::InvalidInput(_))
        ));
        assert!(matches!(
            svc.chart_versions("bitnami", bad_name).await,
            Err(HelmError::InvalidInput(_))
        ));
    }

    // list_charts: control chars in filter.repo rejected pre-trim.
    for bad_repo in ["\n", "bitnami\n", "\t", "bitnami\r\n"] {
        assert!(matches!(
            svc.list_charts(&ChartFilter {
                query: None,
                repo: Some(bad_repo.to_string()),
            })
            .await,
            Err(HelmError::InvalidInput(_))
        ));
    }

    // add_repo: empty / unclosed / malformed IPv6 brackets rejected without panic or spawn.
    for bad_url in [
        "https://[]/charts",
        "http://[]:8080/repo",
        "https://[::1/repo",
        "https://[::1]evil/charts",
    ] {
        assert!(matches!(
            svc.add_repo(&HelmRepoSpec::new("v6bad", bad_url)).await,
            Err(HelmError::InvalidInput(_))
        ));
    }

    assert!(
        !sentinel.exists(),
        "helm binary must NEVER be spawned for any rejected input"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn iter2_fifo_repositories_yaml_rejected_promptly_and_index_nulls_and_decimals_work() {
    let tmp = TestTempDir::new("iter2-fifo-index");

    // 1. FIFO repositories.yaml fails promptly without blocking Tokio pool.
    let fifo_path = tmp.path().join("repos.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("mkfifo");
    assert!(status.success());

    let fifo_svc = HelmService::new(HelmConfig {
        repository_config: Some(fifo_path),
        repository_cache: Some(tmp.path().join("cache")),
        auto_bootstrap_bitnami: false,
        ..HelmConfig::default()
    });
    let fifo_res = tokio::time::timeout(Duration::from_secs(2), fifo_svc.list_repos())
        .await
        .expect("FIFO repositories.yaml must NOT hang");
    assert!(matches!(fifo_res, Err(HelmError::InvalidInput(_))));

    // 2. End-to-end list_charts & chart_versions with null chart entry, unquoted decimals,
    //    YAML 1.1 keywords, 4-part versions, and ASCII-space-padded repo filter.
    let cfg = isolated_config(tmp.path());
    let repo_cfg = cfg.repository_config.clone().expect("cfg");
    let repo_cache = cfg.repository_cache.clone().expect("cache");
    std::fs::write(
        &repo_cfg,
        "apiVersion: \"\"\nrepositories:\n- name: corp\n  url: https://charts.corp.local\n",
    )
    .expect("write repos");
    std::fs::write(
        repo_cache.join("corp-index.yaml"),
        r#"apiVersion: v1
entries:
  broken-null: null
  demo:
  - null
  - name: demo
    version: 1.0
    appVersion: 2.10
    keywords: [no, off, on, yes]
  quad:
  - name: quad
    version: 1.2.3.2
  - name: quad
    version: 1.2.3.10
"#,
    )
    .expect("write index");

    let svc = HelmService::new(cfg);
    let charts = svc
        .list_charts(&ChartFilter {
            query: None,
            repo: Some("  corp  ".to_string()),
        })
        .await
        .expect("list charts");
    assert_eq!(charts.len(), 2);
    let demo = charts.iter().find(|c| c.name == "demo").expect("demo");
    assert_eq!(demo.version, "1.0");
    assert_eq!(demo.app_version.as_deref(), Some("2.10"));
    assert_eq!(demo.keywords, vec!["no", "off", "on", "yes"]);

    let quad_vers = svc.chart_versions("corp", "quad").await.expect("quad");
    let ver_strs: Vec<&str> = quad_vers.iter().map(|v| v.version.as_str()).collect();
    assert_eq!(ver_strs, vec!["1.2.3.10", "1.2.3.2"]);
}

// ---------------------------------------------------------------------------
// 7. Iteration 3 Regression Integration Tests (`<`/`>`/`"`, Schemeless Proxy, Release Stdout)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn iter3_angle_quote_redaction_live_helm_update_wiremock_500_and_validators() {
    let tmp = TestTempDir::new("iter3-angles");

    // 1. Live host `helm` `update_repos` with `<`, `>`, `"` in `repositories.yaml` must NEVER leak.
    for (idx, (secret, yaml_url)) in [
        (
            "Upd<Secret99",
            "'http://alice:Upd<Secret99@127.0.0.1:1/repo'",
        ),
        (
            "Upd>Secret99",
            "'http://alice:Upd>Secret99@127.0.0.1:1/repo'",
        ),
        (
            "Upd\"Secret99",
            "'http://alice:Upd\"Secret99@127.0.0.1:1/repo'",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let sub_dir = tmp.path().join(format!("live-upd-{idx}"));
        std::fs::create_dir_all(&sub_dir).expect("mkdir sub");
        let cfg = isolated_config(&sub_dir);
        let repo_cfg = cfg.repository_config.clone().expect("repo_cfg");
        std::fs::write(
            &repo_cfg,
            format!("apiVersion: \"\"\nrepositories:\n- name: bad{idx}\n  url: {yaml_url}\n"),
        )
        .expect("write repositories.yaml");

        let svc = HelmService::new(cfg);
        match svc.update_repos().await {
            Ok(stdout) => {
                assert!(
                    !stdout.contains(secret) && !stdout.contains("Secret99"),
                    "live helm update_repos Ok(stdout) leaked {secret}: {stdout}"
                );
            }
            Err(err) => {
                let disp = err.to_string();
                let dbg = format!("{err:?}");
                assert!(
                    !disp.contains(secret) && !disp.contains("Secret99"),
                    "live helm update_repos Display leaked {secret}: {disp}"
                );
                assert!(
                    !dbg.contains(secret) && !dbg.contains("Secret99"),
                    "live helm update_repos Debug leaked {secret}: {dbg}"
                );
                assert!(
                    disp.contains("[REDACTED]"),
                    "expected [REDACTED] marker in Display: {disp}"
                );
            }
        }
    }

    // 2a. Live `wiremock` HTTP 500 `fetch_public_repos` with RFC-3986-legal credentials.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/err500.json"))
        .respond_with(ResponseTemplate::new(500).set_body_string("upstream error"))
        .mount(&server)
        .await;

    for (auth_prefix, secret) in [
        ("alice:Http%3CSecret99@", "Http%3CSecret99"),
        ("alice:Http'Sec)ret]99@", "Http'Sec)ret]99"),
        ("alice:Päss99@", "Päss99"),
        ("Tok500Secret99@", "Tok500Secret99"),
    ] {
        let cred_url = server
            .uri()
            .replacen("http://", &format!("http://{auth_prefix}"), 1)
            + "/err500.json";
        let cfg = HelmConfig {
            public_repos_url: cred_url,
            ..HelmConfig::default()
        };
        let cfg_dbg = format!("{cfg:?}");
        assert!(
            !cfg_dbg.contains(secret),
            "HelmConfig::Debug leaked {secret}: {cfg_dbg}"
        );

        let svc = HelmService::new(cfg);
        let err = svc
            .fetch_public_repos()
            .await
            .expect_err("HTTP 500 must fail");
        assert!(matches!(err, HelmError::Http(_)));
        let disp = err.to_string();
        let dbg = format!("{err:?}");
        assert!(
            !disp.contains(secret),
            "HTTP Display leaked {secret}: {disp}"
        );
        assert!(!dbg.contains(secret), "HTTP Debug leaked {secret}: {dbg}");
        assert!(disp.contains("[REDACTED]"));
    }

    // 2b. Pre-flight Option V1 validation rejects malformed `public_repos_url` with `InvalidInput`,
    //     zero URL echoing, zero wiremock network hits, while `HelmConfig::Debug` STILL redacts.
    let zero_hit_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/err500.json"))
        .respond_with(ResponseTemplate::new(500).set_body_string("should never be hit"))
        .mount(&zero_hit_server)
        .await;

    let malformed_public_urls = vec![
        (
            zero_hit_server
                .uri()
                .replacen("http://", "http://alice:Http<Secret99@", 1)
                + "/err500.json",
            Some("Secret99"),
        ),
        (
            zero_hit_server
                .uri()
                .replacen("http://", "http://alice:Http>Secret99@", 1)
                + "/err500.json",
            Some("Secret99"),
        ),
        (
            zero_hit_server
                .uri()
                .replacen("http://", "http://alice:Http\"Secret99@", 1)
                + "/err500.json",
            Some("Secret99"),
        ),
        (
            zero_hit_server
                .uri()
                .replacen("http://", "http://alice:Pw SpaceSecret99@", 1)
                + "/err500.json",
            Some("SpaceSecret99"),
        ),
        (
            zero_hit_server
                .uri()
                .replacen("http://", "http://alice:Http\u{00A0}NbspSecret99@", 1)
                + "/err500.json",
            Some("NbspSecret99"),
        ),
        (
            zero_hit_server
                .uri()
                .replacen("http://", r"http://alice:80\BsSecret99@", 1)
                + "/err500.json",
            Some("BsSecret99"),
        ),
        (
            "oci://registry.example.com/charts/repos.json".to_string(),
            None,
        ),
        ("http://127.0.0.1:0/err500.json".to_string(), None),
        ("http://127.0.0.1:65536/err500.json".to_string(), None),
        ("http://[not-ipv6]/err500.json".to_string(), None),
        ("http://[fe80::1%eth0]:8080/err500.json".to_string(), None),
        (
            "http://[fe80::1%25%ZZ]:8080/err500.json".to_string(),
            None,
        ),
    ];

    for (bad_pub_url, secret_marker) in malformed_public_urls {
        let cfg = HelmConfig {
            public_repos_url: bad_pub_url.clone(),
            ..HelmConfig::default()
        };
        let cfg_dbg = format!("{cfg:?}");
        if let Some(marker) = secret_marker {
            assert!(
                !cfg_dbg.contains(marker),
                "HelmConfig::Debug leaked {marker} for {bad_pub_url}: {cfg_dbg}"
            );
            assert!(
                cfg_dbg.contains("[REDACTED]"),
                "HelmConfig::Debug missing [REDACTED] for {bad_pub_url}: {cfg_dbg}"
            );
        }

        let svc = HelmService::new(cfg);
        let err = svc
            .fetch_public_repos()
            .await
            .expect_err("malformed public_repos_url must be rejected pre-flight");
        assert!(
            matches!(err, HelmError::InvalidInput(_)),
            "expected InvalidInput for {bad_pub_url}: {err:?}"
        );
        if let Some(marker) = secret_marker {
            assert!(
                !err.to_string().contains(marker) && !format!("{err:?}").contains(marker),
                "InvalidInput leaked {marker} for {bad_pub_url}: {err:?}"
            );
        }
    }

    let received = zero_hit_server
        .received_requests()
        .await
        .expect("wiremock request log");
    assert!(
        received.is_empty(),
        "pre-flight rejected public_repos_url MUST send 0 requests, got {}",
        received.len()
    );

    // 3. `validate_repo_url` rejects `\`, raw `"`, `<`, `>`, out-of-range ports, `[not-ipv6]`,
    //    and non-RFC-6874 IPv6 zone IDs pre-spawn.
    let sentinel = tmp.path().join("iter3-spawned.log");
    let stub = write_executable_script(
        tmp.path(),
        "iter3-sentinel",
        &format!("#!/bin/sh\necho \"$*\" >> \"{}\"\nexit 0\n", sentinel.display()),
    );
    let val_svc = HelmService::new(HelmConfig {
        helm_binary: Some(stub),
        auto_bootstrap_bitnami: false,
        ..isolated_config(tmp.path())
    });

    for bad_url in [
        r"http://alice:80\BsSecret99@127.0.0.1:1/repo",
        r"https://charts.example.com/repo\sub",
        "http://alice:Pw<Secret99@127.0.0.1:1/repo",
        "http://alice:Pw>Secret99@127.0.0.1:1/repo",
        "http://alice:Pw\"Secret99@127.0.0.1:1/repo",
        "https://host:0/repo",
        "https://host:65536/repo",
        "https://host:99999999999/repo",
        "https://[::1]:0/repo",
        "https://[::1]:65536/repo",
        "https://[::1]:99999999999/repo",
        "https://[not-ipv6]/repo",
        "https://[fe80::1%eth0]:8080/repo",
        "https://[fe80::1%25%ZZ]:8080/repo",
        "https://[fe80::1%25eth%2]:8080/repo",
        "https://[fe80::1%25é]:8080/repo",
    ] {
        let err = val_svc
            .add_repo(&HelmRepoSpec::new("badurl", bad_url))
            .await
            .expect_err("invalid repo URL must be rejected pre-spawn");
        assert!(
            matches!(err, HelmError::InvalidInput(_)),
            "expected InvalidInput for {bad_url}: {err:?}"
        );
        assert!(
            !err.to_string().contains("Secret99"),
            "validation error must never echo URL secret"
        );
    }

    assert!(
        !sentinel.exists(),
        "helm binary must NEVER be spawned for rejected repo URLs"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn iter3_schemeless_proxy_and_release_stdout_scrubbing() {
    let tmp = TestTempDir::new("iter3-proxy-stdout");
    let kc = tmp.path().join("kc.yaml");
    std::fs::write(&kc, "apiVersion: v1\n").expect("kc");

    // 1. Schemeless `HTTPS_PROXY` (including trailing `://` in path/query/fragment/password &
    //    interior whitespace) redacted in HelmConfig::Debug, HelmService::Debug, and stderr.
    for (label, proxy_val, secret) in [
        (
            "userpass",
            "alice:NoSchemeSecret99@proxy.local:8080",
            "NoSchemeSecret99",
        ),
        (
            "token",
            "TokNoSchemeSecret99@proxy.local:8080",
            "TokNoSchemeSecret99",
        ),
        (
            "special",
            "alice:No<Scheme>\"Sec;1,2@proxy.local:8080",
            "No<Scheme>\"Sec;1,2",
        ),
        (
            "querysep",
            "alice:QuerySep99@proxy.local:8080/p?u=http://x",
            "QuerySep99",
        ),
        (
            "pathsep",
            "alice:PathSep2Secret99@proxy.local:8080/http://bar",
            "PathSep2Secret99",
        ),
        (
            "fragsep",
            "TokFragSecret99@proxy.local:8080#https://bar",
            "TokFragSecret99",
        ),
        (
            "pwsep",
            "alice:PwSepSecret99://foo@proxy.local:8080",
            "PwSepSecret99",
        ),
        (
            "spaces",
            "alice:Space Pw99@proxy.local:8080",
            "Space Pw99",
        ),
    ] {
        let echo_stub = write_executable_script(
            tmp.path(),
            &format!("echo-schemeless-{label}"),
            "#!/bin/sh\necho \"using proxy $HTTPS_PROXY\" >&2\nexit 1\n",
        );
        let cfg = HelmConfig {
            helm_binary: Some(echo_stub),
            https_proxy: Some(proxy_val.to_string()),
            auto_bootstrap_bitnami: false,
            ..isolated_config(tmp.path())
        };
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains(secret), "{label} HelmConfig::Debug leaked: {cfg_dbg}");
        assert!(cfg_dbg.contains("[REDACTED]@proxy.local:8080"));

        let svc = HelmService::new(cfg);
        let svc_dbg = format!("{svc:?}");
        assert!(!svc_dbg.contains(secret), "{label} HelmService::Debug leaked: {svc_dbg}");

        let err = svc.helm_env().await.expect_err("stub must fail");
        let disp = err.to_string();
        let dbg = format!("{err:?}");
        assert!(!disp.contains(secret), "{label} stderr Display leaked: {disp}");
        assert!(!dbg.contains(secret), "{label} stderr Debug leaked: {dbg}");
        assert!(disp.contains("[REDACTED]@proxy.local:8080"));
    }

    // 2. Non-credential schemeless proxy stays intact in HelmConfig::Debug.
    let plain_cfg = HelmConfig {
        https_proxy: Some("proxy.local:8080".to_string()),
        ..HelmConfig::default()
    };
    assert!(format!("{plain_cfg:?}").contains("proxy.local:8080"));

    // 3a. Schemeless `HTTPS_PROXY` (including trailing `://` in query/fragment) fails cleanly
    //     without leaking in `fetch_public_repos`.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ok.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string("[]"))
        .mount(&server)
        .await;
    for (proxy_val, secret) in [
        ("alice:FetchNoScheme99@127.0.0.1:1", "FetchNoScheme99"),
        ("TokFetchNoScheme99@127.0.0.1:1", "TokFetchNoScheme99"),
        ("alice:Fetch<NoScheme>99@127.0.0.1:1", "Fetch<NoScheme>99"),
        (
            "alice:QuerySep99@127.0.0.1:1/p?u=http://x",
            "QuerySep99",
        ),
        (
            "TokFragSecret99@127.0.0.1:1#https://bar",
            "TokFragSecret99",
        ),
    ] {
        let svc = HelmService::new(HelmConfig {
            public_repos_url: format!("{}/ok.json", server.uri()),
            https_proxy: Some(proxy_val.to_string()),
            public_repos_timeout: Duration::from_secs(2),
            ..HelmConfig::default()
        });
        let err = svc
            .fetch_public_repos()
            .await
            .expect_err("unreachable schemeless proxy must fail");
        assert!(matches!(err, HelmError::Http(_)));
        assert!(!err.to_string().contains(secret), "Display leaked: {err}");
        assert!(!format!("{err:?}").contains(secret), "Debug leaked: {err:?}");
    }

    // 3b. Pre-flight `InvalidInput` rejection of `https_proxy` with interior space, `\`, or control chars.
    for (bad_proxy, secret) in [
        ("alice:Space Pw99@127.0.0.1:1", "Space Pw99"),
        (r"http://alice:80\BsProxy99@127.0.0.1:1", "BsProxy99"),
        ("alice:Ctrl\nSecret99@127.0.0.1:1", "Secret99"),
    ] {
        let cfg = HelmConfig {
            public_repos_url: format!("{}/ok.json", server.uri()),
            https_proxy: Some(bad_proxy.to_string()),
            public_repos_timeout: Duration::from_secs(2),
            ..HelmConfig::default()
        };
        let cfg_dbg = format!("{cfg:?}");
        assert!(
            !cfg_dbg.contains(secret),
            "HelmConfig::Debug leaked {secret}: {cfg_dbg}"
        );
        let svc = HelmService::new(cfg);
        let err = svc
            .fetch_public_repos()
            .await
            .expect_err("invalid https_proxy must be rejected pre-flight");
        assert!(
            matches!(err, HelmError::InvalidInput(_)),
            "expected InvalidInput for proxy {bad_proxy:?}: {err:?}"
        );
        assert!(
            !err.to_string().contains(secret) && !format!("{err:?}").contains(secret),
            "InvalidInput leaked {secret}: {err:?}"
        );
    }

    // 4. Timeout with credential-bearing chart URL & schemeless proxy redacts `Timeout.command`.
    let slow_stub = write_executable_script(tmp.path(), "slow-iter3", "#!/bin/sh\nsleep 5\n");
    let timeout_svc = HelmService::new(HelmConfig {
        helm_binary: Some(slow_stub),
        https_proxy: Some("alice:ToProxySecret99@proxy.local:8080".to_string()),
        command_timeout: Duration::from_millis(120),
        auto_bootstrap_bitnami: false,
        ..isolated_config(tmp.path())
    });
    let to_err = timeout_svc
        .install_chart(
            &kc,
            &InstallChartReq {
                chart: "https://bob:ToChartSecret99@charts.local/app-1.0.0.tgz".to_string(),
                name: Some("rel-timeout".to_string()),
                namespace: "default".to_string(),
                version: None,
                values_yaml: None,
                create_namespace: false,
            },
        )
        .await
        .expect_err("must time out");
    assert!(matches!(to_err, HelmError::Timeout { .. }));
    assert!(!to_err.to_string().contains("ToChartSecret99"));
    assert!(!format!("{to_err:?}").contains("ToChartSecret99"));
    assert!(!to_err.to_string().contains("ToProxySecret99"));

    // 5. `install_chart`, `upgrade_release`, `rollback_release`, and `uninstall_release` scrub
    //    credential-bearing chart URLs & schemeless/schemed proxy secrets from returned Ok(stdout).
    let release_stdout_stub = write_executable_script(
        tmp.path(),
        "release-stdout-scrub",
        r#"#!/bin/sh
cmd="$1"
if [ "$cmd" = "install" ]; then
  echo "WARNING: using proxy $HTTPS_PROXY"
  echo "NAME: scrub-rel"
  echo "NAMESPACE: apps"
  echo "STATUS: deployed"
  echo "REVISION: 1"
  echo "NOTES:"
  echo "Installed chart $3 via $HTTPS_PROXY (bare ChartStdoutSecret99 and ProxyStdoutSecret99)"
  exit 0
fi
if [ "$cmd" = "upgrade" ]; then
  echo "Release \"scrub-rel\" upgraded from $3 via $HTTPS_PROXY (bare ChartStdoutSecret99)"
  exit 0
fi
if [ "$cmd" = "rollback" ]; then
  echo "Rollback was a success via $HTTPS_PROXY!"
  exit 0
fi
if [ "$cmd" = "uninstall" ]; then
  echo "release \"scrub-rel\" uninstalled via $HTTPS_PROXY"
  exit 0
fi
exit 0
"#,
    );

    let scrub_svc = HelmService::new(HelmConfig {
        helm_binary: Some(release_stdout_stub),
        https_proxy: Some("alice:ProxyStdoutSecret99@proxy.local:8080".to_string()),
        auto_bootstrap_bitnami: false,
        ..isolated_config(tmp.path())
    });

    let install_res = scrub_svc
        .install_chart(
            &kc,
            &InstallChartReq {
                chart: "https://bob:ChartStdoutSecret99@charts.local/app-1.0.0.tgz".to_string(),
                name: Some("scrub-rel".to_string()),
                namespace: "apps".to_string(),
                version: None,
                values_yaml: None,
                create_namespace: false,
            },
        )
        .await
        .expect("stub install ok");
    assert_eq!(install_res.release_name, "scrub-rel");
    assert_eq!(install_res.namespace, "apps");
    assert_eq!(install_res.revision, Some(1));
    assert_eq!(install_res.status, Some(HelmReleaseStatus::Deployed));
    assert!(!install_res.notes.contains("ChartStdoutSecret99"));
    assert!(!install_res.notes.contains("ProxyStdoutSecret99"));
    assert!(!install_res.raw_output.contains("ChartStdoutSecret99"));
    assert!(!install_res.raw_output.contains("ProxyStdoutSecret99"));
    assert!(
        install_res
            .notes
            .contains("https://bob:[REDACTED]@charts.local/app-1.0.0.tgz")
    );
    assert!(
        install_res
            .raw_output
            .contains("alice:[REDACTED]@proxy.local:8080")
    );

    let upgrade_out = scrub_svc
        .upgrade_release(
            &kc,
            &UpgradeReleaseReq {
                release_name: "scrub-rel".to_string(),
                namespace: "apps".to_string(),
                chart: Some(
                    "https://bob:ChartStdoutSecret99@charts.local/app-1.1.0.tgz".to_string(),
                ),
                version: None,
                values_yaml: None,
                reuse_values: false,
                reset_values: false,
            },
        )
        .await
        .expect("stub upgrade ok");
    assert!(!upgrade_out.contains("ChartStdoutSecret99"));
    assert!(!upgrade_out.contains("ProxyStdoutSecret99"));
    assert!(upgrade_out.contains("https://bob:[REDACTED]@charts.local/app-1.1.0.tgz"));
    assert!(upgrade_out.contains("alice:[REDACTED]@proxy.local:8080"));

    let rollback_out = scrub_svc
        .rollback_release(&kc, "apps", "scrub-rel", 1)
        .await
        .expect("stub rollback ok");
    assert!(!rollback_out.contains("ProxyStdoutSecret99"));
    assert!(rollback_out.contains("alice:[REDACTED]@proxy.local:8080"));

    let uninstall_out = scrub_svc
        .uninstall_release(&kc, "apps", "scrub-rel")
        .await
        .expect("stub uninstall ok");
    assert!(!uninstall_out.contains("ProxyStdoutSecret99"));
    assert!(uninstall_out.contains("alice:[REDACTED]@proxy.local:8080"));

    // Also verify schemed `https_proxy` secrets are scrubbed from install_chart & upgrade_release Ok(stdout).
    let schemed_proxy_svc = HelmService::new(HelmConfig {
        helm_binary: Some(tmp.path().join("release-stdout-scrub")),
        https_proxy: Some("https://carol:SchemedProxyStdout99@proxy.local:8443".to_string()),
        auto_bootstrap_bitnami: false,
        ..isolated_config(tmp.path())
    });
    let schemed_install = schemed_proxy_svc
        .install_chart(
            &kc,
            &InstallChartReq {
                chart: "https://bob:ChartStdoutSecret99@charts.local/app-1.0.0.tgz".to_string(),
                name: Some("scrub-rel".to_string()),
                namespace: "apps".to_string(),
                version: None,
                values_yaml: None,
                create_namespace: false,
            },
        )
        .await
        .expect("schemed proxy install ok");
    assert!(!schemed_install.notes.contains("SchemedProxyStdout99"));
    assert!(!schemed_install.raw_output.contains("SchemedProxyStdout99"));
    assert!(
        schemed_install
            .raw_output
            .contains("https://carol:[REDACTED]@proxy.local:8443")
    );

    let schemed_upgrade = schemed_proxy_svc
        .upgrade_release(
            &kc,
            &UpgradeReleaseReq {
                release_name: "scrub-rel".to_string(),
                namespace: "apps".to_string(),
                chart: Some(
                    "https://bob:ChartStdoutSecret99@charts.local/app-1.1.0.tgz".to_string(),
                ),
                version: None,
                values_yaml: None,
                reuse_values: false,
                reset_values: false,
            },
        )
        .await
        .expect("schemed proxy upgrade ok");
    assert!(!schemed_upgrade.contains("SchemedProxyStdout99"));
    assert!(schemed_upgrade.contains("https://carol:[REDACTED]@proxy.local:8443"));

    // 6. Extended release Ok(stdout) checks: `QuerySep99`, `PwSepSecret99://foo`, and `Space Pw99`
    //    are scrubbed across all 4 release mutations, unknown preamble URLs are redacted, AND
    //    `NOTES:` preserves `--password "$APP_PASSWORD"` and `postgresql://...:$POSTGRES_PASSWORD@...`.
    let mixed_notes_stub = write_executable_script(
        tmp.path(),
        "release-mixed-notes",
        r#"#!/bin/sh
cmd="$1"
if [ "$cmd" = "install" ]; then
  echo "WARNING: proxy=$HTTPS_PROXY unknown=https://u:UnknownPreambleSec99@corp.local/repo"
  echo "NAME: scrub-rel"
  echo "NAMESPACE: apps"
  echo "STATUS: deployed"
  echo "REVISION: 1"
  echo "NOTES:"
  echo "Proxy echo: $HTTPS_PROXY"
  echo 'mycli --host svc.local --password "$APP_PASSWORD"'
  echo 'psql postgresql://postgres:$POSTGRES_PASSWORD@my-rel-postgresql:5432/postgres'
  exit 0
fi
if [ "$cmd" = "upgrade" ]; then
  echo "WARNING: proxy=$HTTPS_PROXY unknown=https://u:UnknownPreambleSec99@corp.local/repo"
  echo "Release \"scrub-rel\" has been upgraded."
  echo "NOTES:"
  echo "Proxy echo: $HTTPS_PROXY"
  echo 'mycli --host svc.local --password "$APP_PASSWORD"'
  echo 'psql postgresql://postgres:$POSTGRES_PASSWORD@my-rel-postgresql:5432/postgres'
  exit 0
fi
if [ "$cmd" = "rollback" ]; then
  echo "Rollback ok via $HTTPS_PROXY --password \"\$APP_PASSWORD\""
  exit 0
fi
if [ "$cmd" = "uninstall" ]; then
  echo "release \"scrub-rel\" uninstalled via $HTTPS_PROXY --kube-token=\$KUBE_TOKEN"
  exit 0
fi
exit 0
"#,
    );

    for (proxy_val, secret_marker) in [
        (
            "alice:QuerySep99@proxy.local:8080/p?u=http://x",
            "QuerySep99",
        ),
        (
            "alice:PwSepSecret99://foo@proxy.local:8080",
            "PwSepSecret99",
        ),
        ("alice:Space Pw99@proxy.local:8080", "Space Pw99"),
    ] {
        let svc = HelmService::new(HelmConfig {
            helm_binary: Some(mixed_notes_stub.clone()),
            https_proxy: Some(proxy_val.to_string()),
            auto_bootstrap_bitnami: false,
            ..isolated_config(tmp.path())
        });

        let inst = svc
            .install_chart(
                &kc,
                &InstallChartReq {
                    chart: "bitnami/nginx".to_string(),
                    name: Some("scrub-rel".to_string()),
                    namespace: "apps".to_string(),
                    version: None,
                    values_yaml: None,
                    create_namespace: false,
                },
            )
            .await
            .expect("mixed install ok");
        assert!(!inst.notes.contains(secret_marker));
        assert!(!inst.raw_output.contains(secret_marker));
        assert!(!inst.raw_output.contains("UnknownPreambleSec99"));
        assert!(
            inst.raw_output
                .contains("https://u:[REDACTED]@corp.local/repo")
        );
        assert!(
            inst.notes
                .contains(r#"mycli --host svc.local --password "$APP_PASSWORD""#)
        );
        assert!(
            inst.notes
                .contains("psql postgresql://postgres:$POSTGRES_PASSWORD@my-rel-postgresql:5432/postgres")
        );

        let upg = svc
            .upgrade_release(
                &kc,
                &UpgradeReleaseReq {
                    release_name: "scrub-rel".to_string(),
                    namespace: "apps".to_string(),
                    chart: Some("bitnami/nginx".to_string()),
                    version: None,
                    values_yaml: None,
                    reuse_values: false,
                    reset_values: false,
                },
            )
            .await
            .expect("mixed upgrade ok");
        assert!(!upg.contains(secret_marker));
        assert!(!upg.contains("UnknownPreambleSec99"));
        assert!(upg.contains("https://u:[REDACTED]@corp.local/repo"));
        assert!(upg.contains(r#"mycli --host svc.local --password "$APP_PASSWORD""#));
        assert!(
            upg.contains(
                "psql postgresql://postgres:$POSTGRES_PASSWORD@my-rel-postgresql:5432/postgres"
            )
        );

        let rb = svc
            .rollback_release(&kc, "apps", "scrub-rel", 1)
            .await
            .expect("mixed rollback ok");
        assert!(!rb.contains(secret_marker));
        assert!(rb.contains(r#"--password "$APP_PASSWORD""#));

        let un = svc
            .uninstall_release(&kc, "apps", "scrub-rel")
            .await
            .expect("mixed uninstall ok");
        assert!(!un.contains(secret_marker));
        assert!(un.contains("--kube-token=$KUBE_TOKEN"));
    }
}

// ---------------------------------------------------------------------------
// 8. Iteration 4 Live `helm v3.22.2` Release `NOTES.txt` Fidelity Verification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn iter4_live_helm_release_notes_fidelity_matches_release_details() {
    let tmp = TestTempDir::new("iter4-live-notes");
    let (k8s_url, k8s_handle) = start_fake_k8s_server().await;
    let kc_path = write_test_kubeconfig(tmp.path(), &k8s_url);

    // Build a real local Helm v2 chart containing all 8 NOTES.txt fidelity patterns.
    let chart_dir = tmp.path().join("notes-fidelity-chart");
    std::fs::create_dir_all(chart_dir.join("templates")).expect("mkdir templates");
    std::fs::write(
        chart_dir.join("Chart.yaml"),
        "apiVersion: v2\nname: notes-fidelity-chart\nversion: 1.0.0\nappVersion: \"1.0.0\"\n",
    )
    .expect("write Chart.yaml");
    std::fs::write(chart_dir.join("values.yaml"), "label: v1\n").expect("write values.yaml");
    std::fs::write(
        chart_dir.join("templates/configmap.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-cm\ndata:\n  label: {{ .Values.label | quote }}\n",
    )
    .expect("write configmap.yaml");

    let expected_notes_patterns = [
        "helm upgrade {{ .Release.Name }} myrepo/notes-chart --set externalUrl=https://app.example.com,adminEmail=ops@example.com",
        r#"{"url":"https://app.example.com","contact":"ops@example.com"}"#,
        r#"<a href="https://docs.example.com">support@example.com</a>"#,
        r#"mycli --host svc.local --password "$APP_PASSWORD""#,
        "mycli --password <your-password>",
        "kubectl --kube-token=$KUBE_TOKEN get pods",
        "psql postgresql://postgres:$POSTGRES_PASSWORD@my-rel-postgresql:5432/postgres",
        "redis-cli -u redis://default:$REDIS_PASSWORD@my-rel-redis-master:6379",
        "git clone ssh://git@github.com/org/repo.git",
        "curl http://admin:changeme@localhost:8080",
    ];
    let notes_template = expected_notes_patterns.join("\n") + "\n";
    std::fs::write(chart_dir.join("templates/NOTES.txt"), &notes_template)
        .expect("write NOTES.txt");

    let chart_path_str = chart_dir.to_string_lossy().into_owned();

    // Verify byte-for-byte parity between `install_chart().notes`, `upgrade_release()` `NOTES:`,
    // and `release_details().notes.trim()` across: no proxy, plain proxy, and credentialed proxy.
    for (suffix, proxy_opt) in [
        ("noproxy", None),
        ("plainproxy", Some("proxy.local:8080".to_string())),
        (
            "credproxy",
            Some("alice:LiveProxySecret99@proxy.local:8080".to_string()),
        ),
    ] {
        let rel_name = format!("live-notes-{suffix}");
        let mut cfg = isolated_config(tmp.path());
        cfg.https_proxy = proxy_opt;
        let svc = HelmService::new(cfg);

        let install_res = svc
            .install_chart(
                &kc_path,
                &InstallChartReq {
                    chart: chart_path_str.clone(),
                    name: Some(rel_name.clone()),
                    namespace: "default".to_string(),
                    version: None,
                    values_yaml: Some("label: installed\n".to_string()),
                    create_namespace: false,
                },
            )
            .await
            .expect("live helm install with rich NOTES.txt");

        let details = svc
            .release_details(&kc_path, "default", &rel_name, true)
            .await
            .expect("live helm release_details");

        assert_eq!(
            install_res.notes,
            details.notes.trim(),
            "[{suffix}] install_chart().notes MUST equal release_details().notes.trim() byte-for-byte"
        );
        assert!(
            !install_res.notes.contains("[REDACTED]"),
            "[{suffix}] legitimate NOTES.txt must NOT be corrupted: {}",
            install_res.notes
        );

        let expected_rendered = notes_template.replace("{{ .Release.Name }}", &rel_name);
        assert_eq!(
            install_res.notes,
            expected_rendered.trim(),
            "[{suffix}] all 8 NOTES.txt fidelity patterns must survive verbatim"
        );

        let upgrade_out = svc
            .upgrade_release(
                &kc_path,
                &UpgradeReleaseReq {
                    release_name: rel_name.clone(),
                    namespace: "default".to_string(),
                    chart: Some(chart_path_str.clone()),
                    version: None,
                    values_yaml: Some("label: upgraded\n".to_string()),
                    reuse_values: false,
                    reset_values: false,
                },
            )
            .await
            .expect("live helm upgrade with rich NOTES.txt");

        let details_after_upgrade = svc
            .release_details(&kc_path, "default", &rel_name, true)
            .await
            .expect("live helm release_details after upgrade");
        let (_, upgrade_notes) = upgrade_out
            .split_once("NOTES:\n")
            .expect("upgrade stdout must contain NOTES: section");
        assert_eq!(
            upgrade_notes.trim(),
            details_after_upgrade.notes.trim(),
            "[{suffix}] upgrade_release() NOTES: MUST equal release_details().notes.trim() byte-for-byte"
        );
        assert!(
            !upgrade_notes.contains("[REDACTED]"),
            "[{suffix}] upgrade NOTES.txt must NOT be corrupted: {upgrade_notes}"
        );
    }

    k8s_handle.abort();
}

// ---------------------------------------------------------------------------
// 9. Iteration 5 Live `helm v3.22.2` Repo Update Redaction, Defense-in-Depth,
//    & CRLF `NOTES.txt` 3-Way Parity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn iter5_live_helm_repo_update_redacts_wrapped_urls_and_repositories_yaml_secrets() {
    let tmp = TestTempDir::new("iter5-live-repo-update");
    let repo_server = MockServer::start().await;
    let empty_index = "apiVersion: v1\nentries: {}\ngenerated: \"2025-01-01T00:00:00Z\"\n";

    // `/repo/index.yaml`: succeed once for `helm repo add`, then fail with 500 on `helm repo update`
    // so real `helm v3.22.2` prints `Unable to get an update from the "..." chart repository (<url>):`.
    Mock::given(method("GET"))
        .and(path("/repo/index.yaml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(empty_index))
        .up_to_n_times(1)
        .mount(&repo_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repo/index.yaml"))
        .respond_with(ResponseTemplate::new(500).set_body_string("upstream error"))
        .mount(&repo_server)
        .await;

    // `/ed-repo/index.yaml`: succeeds on both `add_repo` and `update_repos` with Basic Auth
    // password `"ED"`, ensuring `Update Complete.` is emitted and never corrupted.
    Mock::given(method("GET"))
        .and(path("/ed-repo/index.yaml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(empty_index))
        .mount(&repo_server)
        .await;

    let cfg = isolated_config(tmp.path());
    let repo_cfg_path = cfg
        .repository_config
        .clone()
        .expect("isolated_config sets repository_config");
    let svc = HelmService::new(cfg.clone());

    let port = repo_server.address().port();
    let bang_url = format!("http://alice:8080)!E2eLiveSecret99@127.0.0.1:{port}/repo");
    let add_bang_out = svc
        .add_repo(&HelmRepoSpec::new("live-bang", &bang_url))
        .await
        .expect("live helm repo add with `8080)!E2eLiveSecret99` password");
    assert!(!add_bang_out.contains("E2eLiveSecret99"));

    let mut ed_spec = HelmRepoSpec::new("live-ed", format!("{}/ed-repo", repo_server.uri()));
    ed_spec.username = Some("eduser".to_string());
    ed_spec.password = Some("ED".to_string());
    svc.add_repo(&ed_spec)
        .await
        .expect("live helm repo add with short password ED");

    // Append all remaining Gate 4 wrapped-URL & Basic Auth repositories directly into
    // `repositories.yaml` and run live `helm v3.22.2` `repo update`.
    let existing_yaml = std::fs::read_to_string(&repo_cfg_path).expect("read repositories.yaml");
    let extra_repos = r#"- name: live-dot
  url: "http://alice:1234).Secret99@nonexistent.invalid/charts"
- name: live-dotted
  url: "http://john.doe:1234,Secret99@127.0.0.1"
- name: live-semi
  url: "http://tok.prod;Secret99@127.0.0.1"
- name: live-multiat
  url: "http://alice:p@corp.com,Secret99@127.0.0.1"
- name: live-basic
  url: "http://127.0.0.1:1/basic"
  username: bob
  password: BasicAuthSecret99
"#;
    std::fs::write(&repo_cfg_path, format!("{existing_yaml}{extra_repos}"))
        .expect("append repos to repositories.yaml");

    let update_out = match svc.update_repos().await {
        Ok(stdout) => stdout,
        Err(HelmError::CommandFailed { stderr, .. }) => stderr,
        Err(other) => panic!("unexpected update_repos error: {other:?}"),
    };

    for secret in ["E2eLiveSecret99", "Secret99", "BasicAuthSecret99"] {
        assert!(
            !update_out.contains(secret),
            "live `helm repo update` leaked `{secret}` in:\n{update_out}"
        );
    }
    assert!(
        update_out.contains("Update Complete."),
        "short password `ED` must NOT corrupt `Update Complete.`:\n{update_out}"
    );
    assert!(
        !update_out.contains("[R[REDACTED]"),
        "short password `ED` must NOT corrupt `[REDACTED]` markers:\n{update_out}"
    );
    assert!(
        update_out.contains(&format!("(http://alice:[REDACTED]@127.0.0.1:{port}/repo):")),
        "expected redacted bang URL in live update output:\n{update_out}"
    );
    assert!(
        update_out.contains("(http://alice:[REDACTED]@nonexistent.invalid/charts):"),
        "expected redacted dot URL in live update output:\n{update_out}"
    );
    assert!(
        update_out.contains("(http://john.doe:[REDACTED]@127.0.0.1):"),
        "expected redacted dotted-user URL in live update output:\n{update_out}"
    );
    assert!(
        update_out.contains("(http://[REDACTED]@127.0.0.1):"),
        "expected redacted dotted-token URL in live update output:\n{update_out}"
    );
    assert!(
        update_out.contains("(http://alice:[REDACTED]@127.0.0.1):"),
        "expected redacted multi-@ URL in live update output:\n{update_out}"
    );

    // Defense-in-depth verification with stub `helm`:
    // - `update_repos` scrubs BasicAuthSecret99 on BOTH Ok(stdout) and Err(stderr) without
    //   corrupting `[REDACTED]` or `Update Complete.` even when `password: "ED"` is present.
    // - `chart_readme` / `install_chart` scrub repo BasicAuthSecret99 on Err(stderr) while
    //   leaving Ok(stdout) README.md / NOTES.txt completely untouched.
    // - Unix FIFO `repositories.yaml` never hangs `update_repos`.
    #[cfg(unix)]
    {
        let stub_dir = TestTempDir::new("iter5-defense-stub");
        let stub_cfg = isolated_config(stub_dir.path());
        let stub_repo_cfg = stub_cfg
            .repository_config
            .clone()
            .expect("stub repository_config");
        std::fs::write(
            &stub_repo_cfg,
            r#"apiVersion: ""
repositories:
- name: corp
  url: "http://alice:RepoUrlSecret99@127.0.0.1:1/charts"
  username: bob
  password: BasicAuthSecret99
- name: edrepo
  url: "http://127.0.0.1:1/ed"
  username: eduser
  password: ED
"#,
        )
        .expect("write stub repositories.yaml");

        let ok_stub = write_executable_script(
            stub_dir.path(),
            "helm-defense-ok",
            r##"#!/bin/sh
if [ "$1" = "repo" ] && [ "$2" = "update" ]; then
  echo "already [REDACTED] leaked BasicAuthSecret99 and RepoUrlSecret99"
  echo "Update Complete. ⎈Happy Helming!⎈"
  exit 0
fi
if [ "$1" = "show" ] && [ "$2" = "readme" ]; then
  echo "# Chart README mentioning BasicAuthSecret99 verbatim"
  exit 0
fi
if [ "$1" = "install" ]; then
  echo "NAME: demo"
  echo "NAMESPACE: default"
  echo "STATUS: deployed"
  echo "REVISION: 1"
  echo "NOTES:"
  echo "Chart notes mentioning BasicAuthSecret99 verbatim"
  exit 0
fi
exit 0
"##,
        );
        let fail_stub = write_executable_script(
            stub_dir.path(),
            "helm-defense-fail",
            r#"#!/bin/sh
echo "stderr failed with BasicAuthSecret99 and RepoUrlSecret99 and [REDACTED]" >&2
exit 1
"#,
        );

        let kc = stub_dir.path().join("kubeconfig.yaml");
        std::fs::write(&kc, "apiVersion: v1\nkind: Config\n").expect("write dummy kc");

        let ok_svc = HelmService::new(HelmConfig {
            helm_binary: Some(ok_stub.clone()),
            ..stub_cfg.clone()
        });
        let ok_update = ok_svc.update_repos().await.expect("stub update ok");
        assert!(!ok_update.contains("BasicAuthSecret99"));
        assert!(!ok_update.contains("RepoUrlSecret99"));
        assert!(ok_update.contains("Update Complete."));
        assert!(!ok_update.contains("[R[REDACTED]"));

        // `chart_readme` Ok(stdout) and `install_chart` NOTES.txt remain untouched.
        let readme = ok_svc
            .chart_readme("corp", "demo", None)
            .await
            .expect("stub readme ok");
        assert!(readme.contains("BasicAuthSecret99"));
        let installed = ok_svc
            .install_chart(
                &kc,
                &InstallChartReq {
                    chart: "corp/demo".to_string(),
                    name: Some("demo".to_string()),
                    namespace: "default".to_string(),
                    version: None,
                    values_yaml: None,
                    create_namespace: false,
                },
            )
            .await
            .expect("stub install ok");
        assert!(installed.notes.contains("BasicAuthSecret99"));

        // Failing `update_repos`, `chart_readme`, `install_chart`, `upgrade_release` all scrub stderr.
        let fail_svc = HelmService::new(HelmConfig {
            helm_binary: Some(fail_stub),
            ..stub_cfg.clone()
        });
        let update_err = fail_svc.update_repos().await.expect_err("stub update fail");
        assert!(!update_err.to_string().contains("BasicAuthSecret99"));
        assert!(!update_err.to_string().contains("RepoUrlSecret99"));
        assert!(!update_err.to_string().contains("[R[REDACTED]"));

        let readme_err = fail_svc
            .chart_readme("corp", "demo", None)
            .await
            .expect_err("stub readme fail");
        assert!(!readme_err.to_string().contains("BasicAuthSecret99"));
        assert!(!readme_err.to_string().contains("RepoUrlSecret99"));

        let install_err = fail_svc
            .install_chart(
                &kc,
                &InstallChartReq {
                    chart: "corp/demo".to_string(),
                    name: Some("demo".to_string()),
                    namespace: "default".to_string(),
                    version: None,
                    values_yaml: None,
                    create_namespace: false,
                },
            )
            .await
            .expect_err("stub install fail");
        assert!(!install_err.to_string().contains("BasicAuthSecret99"));
        assert!(!install_err.to_string().contains("RepoUrlSecret99"));

        let upgrade_err = fail_svc
            .upgrade_release(
                &kc,
                &UpgradeReleaseReq {
                    release_name: "demo".to_string(),
                    namespace: "default".to_string(),
                    chart: Some("corp/demo".to_string()),
                    version: None,
                    values_yaml: None,
                    reuse_values: false,
                    reset_values: false,
                },
            )
            .await
            .expect_err("stub upgrade fail");
        assert!(!upgrade_err.to_string().contains("BasicAuthSecret99"));
        assert!(!upgrade_err.to_string().contains("RepoUrlSecret99"));

        // Unix FIFO `repositories.yaml` must NOT hang `update_repos`.
        let fifo_path = stub_dir.path().join("repositories.fifo");
        let mkfifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("spawn mkfifo");
        assert!(mkfifo_status.success(), "mkfifo failed");
        let fifo_svc = HelmService::new(HelmConfig {
            helm_binary: Some(ok_stub),
            repository_config: Some(fifo_path),
            ..stub_cfg
        });
        let fifo_res = tokio::time::timeout(Duration::from_secs(5), fifo_svc.update_repos())
            .await
            .expect("FIFO repositories.yaml must not hang update_repos")
            .expect("stub update ok with FIFO repo config");
        assert!(fifo_res.contains("Update Complete."));
    }
}

#[tokio::test]
async fn iter5_live_helm_crlf_notes_three_way_parity() {
    let tmp = TestTempDir::new("iter5-live-crlf-notes");
    let (k8s_url, k8s_handle) = start_fake_k8s_server().await;
    let kc_path = write_test_kubeconfig(tmp.path(), &k8s_url);

    let chart_dir = tmp.path().join("crlf-notes-chart");
    std::fs::create_dir_all(chart_dir.join("templates")).expect("mkdir templates");
    std::fs::write(
        chart_dir.join("Chart.yaml"),
        "apiVersion: v2\nname: crlf-notes-chart\nversion: 1.0.0\nappVersion: \"1.0.0\"\n",
    )
    .expect("write Chart.yaml");
    std::fs::write(chart_dir.join("values.yaml"), "label: v1\n").expect("write values.yaml");
    std::fs::write(
        chart_dir.join("templates/configmap.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-cm\ndata:\n  label: {{ .Values.label | quote }}\n",
    )
    .expect("write configmap.yaml");

    // All 8 NOTES.txt fidelity patterns separated by CRLF including blank `\r\n\r\n` lines
    // and trailing `\r\n`.
    let crlf_notes_template = [
        "1. Upgrade:",
        "   helm upgrade {{ .Release.Name }} myrepo/notes-chart --set externalUrl=https://app.example.com,adminEmail=ops@example.com",
        "",
        "2. JSON & HTML:",
        r#"   {"url":"https://app.example.com","contact":"ops@example.com"}"#,
        r#"   <a href="https://docs.example.com">support@example.com</a>"#,
        "",
        "3. CLI & URIs:",
        r#"   mycli --host svc.local --password "$APP_PASSWORD""#,
        "   mycli --password <your-password>",
        "   kubectl --kube-token=$KUBE_TOKEN get pods",
        "   psql postgresql://postgres:$POSTGRES_PASSWORD@my-rel-postgresql:5432/postgres",
        "   redis-cli -u redis://default:$REDIS_PASSWORD@my-rel-redis-master:6379",
        "   git clone ssh://git@github.com/org/repo.git",
        "   curl http://admin:changeme@localhost:8080",
    ]
    .join("\r\n")
        + "\r\n";
    assert!(crlf_notes_template.contains("\r\n\r\n"));
    std::fs::write(chart_dir.join("templates/NOTES.txt"), &crlf_notes_template)
        .expect("write CRLF NOTES.txt");

    let chart_path_str = chart_dir.to_string_lossy().into_owned();
    let rel_name = "live-crlf-rel";
    let svc = HelmService::new(isolated_config(tmp.path()));

    let install_res = svc
        .install_chart(
            &kc_path,
            &InstallChartReq {
                chart: chart_path_str.clone(),
                name: Some(rel_name.to_string()),
                namespace: "default".to_string(),
                version: None,
                values_yaml: Some("label: installed\n".to_string()),
                create_namespace: false,
            },
        )
        .await
        .expect("live helm install with CRLF NOTES.txt");

    let details = svc
        .release_details(&kc_path, "default", rel_name, true)
        .await
        .expect("live helm release_details with CRLF NOTES.txt");

    let upgrade_out = svc
        .upgrade_release(
            &kc_path,
            &UpgradeReleaseReq {
                release_name: rel_name.to_string(),
                namespace: "default".to_string(),
                chart: Some(chart_path_str),
                version: None,
                values_yaml: Some("label: upgraded\n".to_string()),
                reuse_values: false,
                reset_values: false,
            },
        )
        .await
        .expect("live helm upgrade with CRLF NOTES.txt");

    let details_after_upgrade = svc
        .release_details(&kc_path, "default", rel_name, true)
        .await
        .expect("live helm release_details after CRLF upgrade");

    let (_, upgrade_notes) = upgrade_out
        .split_once("NOTES:\n")
        .expect("upgrade stdout must contain LF-normalized NOTES: header");

    let expected_lf = crlf_notes_template
        .replace("{{ .Release.Name }}", rel_name)
        .replace("\r\n", "\n");

    assert!(!install_res.notes.contains('\r'), "install notes had CR");
    assert!(!details.notes.contains('\r'), "details notes had CR");
    assert!(!upgrade_out.contains('\r'), "upgrade output had CR");
    assert!(!install_res.notes.contains("[REDACTED]"));
    assert!(!upgrade_notes.contains("[REDACTED]"));

    assert_eq!(
        install_res.notes,
        details.notes.trim(),
        "install_chart().notes MUST equal release_details().notes.trim() on CRLF chart"
    );
    assert_eq!(
        upgrade_notes.trim(),
        details_after_upgrade.notes.trim(),
        "upgrade_release() NOTES: MUST equal release_details().notes.trim() on CRLF chart"
    );
    assert_eq!(
        install_res.notes,
        expected_lf.trim(),
        "all 8 fidelity patterns + blank lines must match normalized LF verbatim"
    );

    k8s_handle.abort();
}

// ---------------------------------------------------------------------------
// 10. Iteration 6 Live `helm v3.22.2` HTTP 302 Redirect Query-Scheme &
//     Wrapped `WARNING:` Preamble Integration Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn iter6_live_helm_http_302_redirect_query_scheme_and_wrapped_preambles() {
    let tmp = TestTempDir::new("iter6-live-302-redirect");
    let repo_server = MockServer::start().await;
    let empty_index = "apiVersion: v1\nentries: {}\ngenerated: \"2025-01-01T00:00:00Z\"\n";
    let redirect_location =
        "http://api.token,Secret99@nonexistent.invalid/charts/index.yaml?mirror=http://mirror.invalid";

    // `/add-redir/index.yaml`: always redirects 302 to a credentialed URL containing a nested
    // query scheme `?mirror=http://mirror.invalid`, testing live `add_repo()` stderr redaction
    // with ZERO secrets configured in `HelmRepoSpec` or `repositories.yaml`.
    Mock::given(method("GET"))
        .and(path("/add-redir/index.yaml"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", redirect_location))
        .mount(&repo_server)
        .await;

    // `/healthy/index.yaml`: always returns 200 so `helm repo update` exits 0 (`Ok(stdout)`)
    // even while `/repo/index.yaml` fails after following the 302 redirect.
    Mock::given(method("GET"))
        .and(path("/healthy/index.yaml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(empty_index))
        .mount(&repo_server)
        .await;

    // `/repo/index.yaml`: succeeds once for clean `add_repo()`, then responds 302 on `update_repos()`.
    Mock::given(method("GET"))
        .and(path("/repo/index.yaml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(empty_index))
        .up_to_n_times(1)
        .mount(&repo_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repo/index.yaml"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", redirect_location))
        .mount(&repo_server)
        .await;

    let svc = HelmService::new(isolated_config(tmp.path()));

    // 1. Live `add_repo()` on clean uncredentialed URL redirected via 302 -> `Err(CommandFailed)`.
    let add_err = svc
        .add_repo(&HelmRepoSpec::new(
            "redir-add",
            format!("{}/add-redir", repo_server.uri()),
        ))
        .await
        .expect_err("302 redirect to nonexistent.invalid must fail add_repo");
    let HelmError::CommandFailed { stderr, .. } = &add_err else {
        panic!("expected CommandFailed from live add_repo 302 redirect, got: {add_err:?}");
    };
    assert!(
        !stderr.contains("api.token,Secret99") && !stderr.contains("Secret99"),
        "live `helm repo add` 302 redirect leaked credential in stderr:\n{stderr}"
    );
    assert!(
        stderr.contains(
            "http://[REDACTED]@nonexistent.invalid/charts/index.yaml?mirror=http://mirror.invalid"
        ),
        "expected redacted 302 redirect URL with `?mirror=http://...` in add_repo stderr:\n{stderr}"
    );

    // 2. Live `update_repos()` with clean uncredentialed `/healthy` + `/repo` (302 on update)
    //    -> `Ok(stdout)` with redacted redirect URL and zero plaintext secret leak.
    svc.add_repo(&HelmRepoSpec::new(
        "healthy",
        format!("{}/healthy", repo_server.uri()),
    ))
    .await
    .expect("add healthy repo");
    svc.add_repo(&HelmRepoSpec::new(
        "redir-update",
        format!("{}/repo", repo_server.uri()),
    ))
    .await
    .expect("add clean redirecting repo");

    let update_stdout = svc
        .update_repos()
        .await
        .expect("update_repos with one healthy repo and one 302-failing repo returns Ok(stdout)");
    assert!(
        !update_stdout.contains("api.token,Secret99") && !update_stdout.contains("Secret99"),
        "live `helm repo update` 302 redirect leaked credential in stdout:\n{update_stdout}"
    );
    assert!(
        update_stdout.contains(
            "http://[REDACTED]@nonexistent.invalid/charts/index.yaml?mirror=http://mirror.invalid"
        ),
        "expected redacted 302 redirect URL with `?mirror=http://...` in update_repos stdout:\n{update_stdout}"
    );

    // 3. `install_chart` (and `upgrade_release`) `WARNING:` preambles with outer-bracketed URL
    //    and `),(...` reopen password, verifying full preamble redaction + intact `NOTES.txt`.
    #[cfg(unix)]
    {
        let stub_dir = TestTempDir::new("iter6-warning-preambles");
        let stub_cfg = isolated_config(stub_dir.path());
        let stub_bin = write_executable_script(
            stub_dir.path(),
            "helm-iter6-warnings",
            r#"#!/bin/sh
echo "WARNING: Get \"http://tok.prod),Secret99@127.0.0.1:8080/repo\": dial tcp"
echo "WARNING: Get \"http://alice:8080),(Secret99B@127.0.0.1:8080/repo\": dial tcp"
if [ "$1" = "install" ]; then
  echo "NAME: demo"
  echo "NAMESPACE: default"
  echo "STATUS: deployed"
  echo "REVISION: 1"
  echo "NOTES:"
  echo "Visit (outer (see (https://app.example.com),ops@example.com)) for help."
  exit 0
fi
if [ "$1" = "upgrade" ]; then
  echo "Release \"demo\" has been upgraded."
  echo "NOTES:"
  echo "Visit (outer (see (https://app.example.com),ops@example.com)) for help."
  exit 0
fi
exit 0
"#,
        );
        let kc = stub_dir.path().join("kubeconfig.yaml");
        std::fs::write(&kc, "apiVersion: v1\nkind: Config\n").expect("write dummy kc");

        let stub_svc = HelmService::new(HelmConfig {
            helm_binary: Some(stub_bin),
            ..stub_cfg
        });

        let install_res = stub_svc
            .install_chart(
                &kc,
                &InstallChartReq {
                    chart: "local/demo".to_string(),
                    name: Some("demo".to_string()),
                    namespace: "default".to_string(),
                    version: None,
                    values_yaml: None,
                    create_namespace: false,
                },
            )
            .await
            .expect("stub install_chart with WARNING preambles");
        assert!(
            !install_res.raw_output.contains("Secret99")
                && !install_res.raw_output.contains("Secret99B"),
            "install_chart WARNING preamble leaked secret:\n{}",
            install_res.raw_output
        );
        assert!(
            install_res
                .raw_output
                .contains("WARNING: Get \"http://[REDACTED]@127.0.0.1:8080/repo\": dial tcp"),
            "expected Go %q WARNING preamble to be redacted:\n{}",
            install_res.raw_output
        );
        assert!(
            install_res
                .raw_output
                .contains("WARNING: Get \"http://alice:[REDACTED]@127.0.0.1:8080/repo\": dial tcp"),
            "expected second Go %q WARNING preamble to be redacted:\n{}",
            install_res.raw_output
        );
        assert_eq!(
            install_res.notes,
            "Visit (outer (see (https://app.example.com),ops@example.com)) for help."
        );

        let upgrade_out = stub_svc
            .upgrade_release(
                &kc,
                &UpgradeReleaseReq {
                    release_name: "demo".to_string(),
                    namespace: "default".to_string(),
                    chart: Some("local/demo".to_string()),
                    version: None,
                    values_yaml: None,
                    reuse_values: false,
                    reset_values: false,
                },
            )
            .await
            .expect("stub upgrade_release with WARNING preambles");
        assert!(
            !upgrade_out.contains("Secret99") && !upgrade_out.contains("Secret99B"),
            "upgrade_release WARNING preamble leaked secret:\n{upgrade_out}"
        );
        assert!(
            upgrade_out
                .contains("WARNING: Get \"http://[REDACTED]@127.0.0.1:8080/repo\": dial tcp")
        );
        assert!(
            upgrade_out
                .contains("WARNING: Get \"http://alice:[REDACTED]@127.0.0.1:8080/repo\": dial tcp")
        );
        assert!(
            upgrade_out
                .contains("Visit (outer (see (https://app.example.com),ops@example.com)) for help.")
        );
    }
}

// ---------------------------------------------------------------------------
// 11. Iteration 7 Live `helm v3.22.2` HTTP 302 Redirect Empty/Malformed Ports,
//     RFC 3986 `%XX`/`~` Hosts, & Cluster A/B/C `WARNING:` Preamble Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn iter7_live_helm_http_302_redirect_empty_port_pct_and_malformed_ports() {
    let tmp = TestTempDir::new("iter7-live-302-redirects");
    let repo_server = MockServer::start().await;
    let empty_index = "apiVersion: v1\nentries: {}\ngenerated: \"2025-01-01T00:00:00Z\"\n";

    // All 11 live HTTP 302 `Location:` targets (plus `~` reg-name) tested against real host
    // `helm v3.22.2` with clean uncredentialed repo specs (ZERO secrets in `repositories.yaml`).
    let redirect_cases: &[(&str, &str, &str, &str)] = &[
        (
            "empty-fqdn",
            "http://tok.prod,LiveEmptyPort99@nonexistent.invalid:/charts/index.yaml",
            "LiveEmptyPort99",
            "[REDACTED]@nonexistent.invalid:/charts/index.yaml",
        ),
        (
            "empty-ipv4",
            "http://tok.prod,LiveEmptyIpv499@127.0.0.1:/charts/index.yaml",
            "LiveEmptyIpv499",
            "[REDACTED]@127.0.0.1:/charts/index.yaml",
        ),
        (
            "empty-ipv6",
            "http://api.token,LiveIpv6Empty99@[::1]:/index.yaml",
            "LiveIpv6Empty99",
            "[REDACTED]@[::1]:/index.yaml",
        ),
        (
            "empty-nopath",
            "http://tok.prod,LiveEmptyNoPath99@nonexistent.invalid:",
            "LiveEmptyNoPath99",
            "[REDACTED]@nonexistent.invalid:",
        ),
        (
            "big-nopath",
            "http://tok.prod,LiveBigNoPath99@nonexistent.invalid:99999",
            "LiveBigNoPath99",
            "[REDACTED]@nonexistent.invalid:99999",
        ),
        (
            "big-ipv4-nopath",
            "http://tok.prod,LiveBigIpv4NoPath99@127.0.0.1:99999",
            "LiveBigIpv4NoPath99",
            "[REDACTED]@127.0.0.1:99999",
        ),
        (
            "zero-ipv4-nopath",
            "http://tok.prod,LiveZeroIpv4NoPath99@127.0.0.1:0",
            "LiveZeroIpv4NoPath99",
            "[REDACTED]@127.0.0.1:0",
        ),
        (
            "pct-regname",
            "http://api.token,LivePctReg99@b%C3%BCcher.example.invalid/index.yaml",
            "LivePctReg99",
            "[REDACTED]@b%C3%BCcher.example.invalid/index.yaml",
        ),
        (
            "tilde-regname",
            "http://api.token,LiveTildeReg99@my~host.example.invalid/index.yaml",
            "LiveTildeReg99",
            "[REDACTED]@my~host.example.invalid/index.yaml",
        ),
        (
            "abc-tok",
            "http://api.token,LiveAbcTok99@nonexistent.invalid:abc/index.yaml",
            "LiveAbcTok99",
            "[REDACTED]@nonexistent.invalid:abc/index.yaml",
        ),
        (
            "abc-user",
            "http://john.doe:1234,LiveAbcUser99@nonexistent.invalid:abc/index.yaml",
            "LiveAbcUser99",
            "john.doe:[REDACTED]@nonexistent.invalid:abc/index.yaml",
        ),
        (
            "abc-nopath",
            "http://api.token,LiveAbcNoPath99@nonexistent.invalid:abc",
            "LiveAbcNoPath99",
            "[REDACTED]@nonexistent.invalid:abc",
        ),
    ];

    // Mount `/healthy/index.yaml` returning 200 so `update_repos()` exits 0 (`Ok(stdout)`).
    Mock::given(method("GET"))
        .and(path("/healthy/index.yaml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(empty_index))
        .mount(&repo_server)
        .await;

    for &(slug, location, _, _) in redirect_cases {
        // `/add-<slug>/index.yaml` always redirects 302 -> tests live `add_repo()` stderr.
        Mock::given(method("GET"))
            .and(path(format!("/add-{slug}/index.yaml")))
            .respond_with(ResponseTemplate::new(302).insert_header("location", location))
            .mount(&repo_server)
            .await;

        // `/upd-<slug>/index.yaml` succeeds once on `add_repo()`, then redirects 302 on `update_repos()`.
        Mock::given(method("GET"))
            .and(path(format!("/upd-{slug}/index.yaml")))
            .respond_with(ResponseTemplate::new(200).set_body_string(empty_index))
            .up_to_n_times(1)
            .mount(&repo_server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/upd-{slug}/index.yaml")))
            .respond_with(ResponseTemplate::new(302).insert_header("location", location))
            .mount(&repo_server)
            .await;
    }

    let svc = HelmService::new(isolated_config(tmp.path()));

    // 1. Live `add_repo()` against every 302 redirect target -> `Err(CommandFailed)` with 0 leaks.
    for &(slug, _location, secret, expected_redacted) in redirect_cases {
        let err = svc
            .add_repo(&HelmRepoSpec::new(
                format!("add-{slug}"),
                format!("{}/add-{slug}", repo_server.uri()),
            ))
            .await
            .expect_err("302 redirect target must fail add_repo");
        let HelmError::CommandFailed { stderr, .. } = &err else {
            panic!("expected CommandFailed from live add_repo 302 `{slug}`, got: {err:?}");
        };
        assert!(
            !stderr.contains(secret),
            "live `helm repo add` 302 `{slug}` leaked `{secret}` in stderr:\n{stderr}"
        );
        assert!(
            stderr.contains(expected_redacted),
            "live `helm repo add` 302 `{slug}` missing `{expected_redacted}` in stderr:\n{stderr}"
        );
    }

    // 2. Register clean `/healthy` + all clean `/upd-<slug>` repos (zero secrets in repositories.yaml),
    //    then run live `update_repos()` -> `Ok(stdout)` with every redirect redacted and 0 leaks.
    svc.add_repo(&HelmRepoSpec::new(
        "healthy",
        format!("{}/healthy", repo_server.uri()),
    ))
    .await
    .expect("add healthy repo");
    for &(slug, _, _, _) in redirect_cases {
        svc.add_repo(&HelmRepoSpec::new(
            format!("upd-{slug}"),
            format!("{}/upd-{slug}", repo_server.uri()),
        ))
        .await
        .unwrap_or_else(|e| panic!("add clean repo `upd-{slug}` failed: {e:?}"));
    }

    let update_stdout = svc
        .update_repos()
        .await
        .expect("live update_repos with healthy + 302-failing repos returns Ok(stdout)");
    for &(slug, _location, secret, expected_redacted) in redirect_cases {
        assert!(
            !update_stdout.contains(secret),
            "live `helm repo update` 302 `{slug}` leaked `{secret}` in stdout:\n{update_stdout}"
        );
        assert!(
            update_stdout.contains(expected_redacted),
            "live `helm repo update` 302 `{slug}` missing `{expected_redacted}` in stdout:\n{update_stdout}"
        );
    }

    // 3. `install_chart()` and `upgrade_release()` `WARNING:` preamble verification across
    //    Cluster A (unwrapped trailing delims), Cluster B (reverse poisoning), and Cluster C (KvValue).
    #[cfg(unix)]
    {
        let stub_dir = TestTempDir::new("iter7-warning-preambles");
        let stub_cfg = isolated_config(stub_dir.path());
        let stub_bin = write_executable_script(
            stub_dir.path(),
            "helm-iter7-warnings",
            r#"#!/bin/sh
echo "WARNING: Get \"https://john.doe:1234,WarnA1Secret99@127.0.0.1:8080\": err"
echo "WARNING: Get \"https://john.doe:1234,WarnA1bSecret99@charts.example.invalid\": err"
echo "WARNING: Get \"http://tok.prod),WarnB2Secret99@charts.example.com/repo\": err"
echo "WARNING: Get \"http://u:p(1WarnB2b@proxy:8080\": err"
echo "WARNING: Get \"http://alice:8080',k='WarnC3Secret99@charts.example.com:8080/repo\": err"
if [ "$1" = "install" ]; then
  echo "NAME: demo"
  echo "NAMESPACE: default"
  echo "STATUS: deployed"
  echo "REVISION: 1"
  echo "NOTES:"
  echo "Contact (see (https://app.example.com),ops@example.com) still happy :)"
  exit 0
fi
if [ "$1" = "upgrade" ]; then
  echo "Release \"demo\" has been upgraded."
  echo "NOTES:"
  echo "Contact (see (https://app.example.com),ops@example.com) still happy :)"
  exit 0
fi
exit 0
"#,
        );
        let kc = stub_dir.path().join("kubeconfig.yaml");
        std::fs::write(&kc, "apiVersion: v1\nkind: Config\n").expect("write dummy kc");

        let stub_svc = HelmService::new(HelmConfig {
            helm_binary: Some(stub_bin),
            ..stub_cfg
        });

        let install_res = stub_svc
            .install_chart(
                &kc,
                &InstallChartReq {
                    chart: "local/demo".to_string(),
                    name: Some("demo".to_string()),
                    namespace: "default".to_string(),
                    version: None,
                    values_yaml: None,
                    create_namespace: false,
                },
            )
            .await
            .expect("stub install_chart with iter7 WARNING preambles");
        for leaked in [
            "WarnA1Secret99",
            "WarnA1bSecret99",
            "WarnB2Secret99",
            "WarnB2b",
            "WarnC3Secret99",
        ] {
            assert!(
                !install_res.raw_output.contains(leaked),
                "install_chart WARNING preamble leaked `{leaked}`:\n{}",
                install_res.raw_output
            );
        }
        assert!(
            install_res
                .raw_output
                .contains("WARNING: Get \"https://john.doe:[REDACTED]@127.0.0.1:8080\": err")
        );
        assert!(install_res.raw_output.contains(
            "WARNING: Get \"https://john.doe:[REDACTED]@charts.example.invalid\": err"
        ));
        assert!(install_res.raw_output.contains(
            "WARNING: Get \"http://[REDACTED]@charts.example.com/repo\": err"
        ));
        assert!(
            install_res
                .raw_output
                .contains("WARNING: Get \"http://u:[REDACTED]@proxy:8080\": err")
        );
        assert!(install_res.raw_output.contains(
            "WARNING: Get \"http://alice:[REDACTED]@charts.example.com:8080/repo\": err"
        ));
        assert_eq!(
            install_res.notes,
            "Contact (see (https://app.example.com),ops@example.com) still happy :)"
        );

        let upgrade_out = stub_svc
            .upgrade_release(
                &kc,
                &UpgradeReleaseReq {
                    release_name: "demo".to_string(),
                    namespace: "default".to_string(),
                    chart: Some("local/demo".to_string()),
                    version: None,
                    values_yaml: None,
                    reuse_values: false,
                    reset_values: false,
                },
            )
            .await
            .expect("stub upgrade_release with iter7 WARNING preambles");
        for leaked in [
            "WarnA1Secret99",
            "WarnA1bSecret99",
            "WarnB2Secret99",
            "WarnB2b",
            "WarnC3Secret99",
        ] {
            assert!(
                !upgrade_out.contains(leaked),
                "upgrade_release WARNING preamble leaked `{leaked}`:\n{upgrade_out}"
            );
        }
        assert!(
            upgrade_out
                .contains("Contact (see (https://app.example.com),ops@example.com) still happy :)")
        );
    }
}



