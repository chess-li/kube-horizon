//! Pod and Service port-forward manager with TCP-to-K8s-API tunneling (Feature F14).

use std::collections::HashMap;
use std::sync::Arc;

use k8s_openapi::api::core::v1::{Pod, Service};
use kh_core::{PersistedPortForward, PortForwardStatus};
use kube::api::{Api, ListParams};
use parking_lot::Mutex;
use tokio::io::copy_bidirectional;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::{KubeError, KubeResult};
use crate::manager::{CancellationToken, ClusterConnectionContext};

/// Specification for starting or editing a port-forward tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortForwardSpec {
    /// Target kind: `"pod"` or `"service"`.
    pub kind: String,
    pub namespace: String,
    pub name: String,
    /// Remote container or service port.
    pub remote_port: u16,
    /// Desired local port (`0` allocates an ephemeral free port).
    pub local_port: u16,
    /// Browser launch protocol (`"http"` or `"https"`).
    pub protocol: String,
}

impl PortForwardSpec {
    pub fn from_persisted(p: &PersistedPortForward) -> Self {
        Self {
            kind: p.kind.clone(),
            namespace: p.namespace.clone(),
            name: p.name.clone(),
            remote_port: p.port,
            local_port: p.forward_port,
            protocol: p.protocol.clone(),
        }
    }

    pub fn to_persisted(&self, bound_local_port: u16, status: PortForwardStatus) -> PersistedPortForward {
        PersistedPortForward {
            kind: self.kind.clone(),
            namespace: self.namespace.clone(),
            name: self.name.clone(),
            port: self.remote_port,
            forward_port: bound_local_port,
            protocol: self.protocol.clone(),
            status,
        }
    }
}

/// Live or stopped port-forward session snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePortForward {
    pub id: String,
    pub spec: PortForwardSpec,
    /// Actual bound local port (`0` if stopped).
    pub bound_local_port: u16,
    pub status: PortForwardStatus,
    pub error: Option<String>,
}

struct PortForwardEntry {
    info: ActivePortForward,
    cancel: Option<CancellationToken>,
    task: Option<JoinHandle<()>>,
}

/// Manages active TCP port-forwards for a single connected cluster.
pub struct PortForwardManager {
    ctx: Arc<ClusterConnectionContext>,
    entries: Mutex<HashMap<String, PortForwardEntry>>,
}

impl PortForwardManager {
    pub fn new(ctx: Arc<ClusterConnectionContext>) -> Self {
        Self {
            ctx,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Lists all registered port-forwards sorted deterministically by namespace/name/port.
    pub fn list(&self) -> Vec<ActivePortForward> {
        let mut out: Vec<ActivePortForward> = self
            .entries
            .lock()
            .values()
            .map(|e| e.info.clone())
            .collect();
        out.sort_by(|a, b| {
            (&a.spec.namespace, &a.spec.name, a.spec.remote_port)
                .cmp(&(&b.spec.namespace, &b.spec.name, b.spec.remote_port))
        });
        out
    }

    /// Starts a local TCP listener tunneling connections to the target Pod or Service.
    pub async fn start(&self, spec: PortForwardSpec) -> KubeResult<ActivePortForward> {
        let (target_pod, target_port) = resolve_target_pod(&self.ctx, &spec).await?;
        let listener = TcpListener::bind(("127.0.0.1", spec.local_port))
            .await
            .map_err(KubeError::io_without_path)?;
        let bound_port = listener
            .local_addr()
            .map_err(KubeError::io_without_path)?
            .port();

        let id = Uuid::new_v4().to_string();
        let cancel = self.ctx.cancellation_token.child_token();
        let info = ActivePortForward {
            id: id.clone(),
            spec: spec.clone(),
            bound_local_port: bound_port,
            status: PortForwardStatus::Active,
            error: None,
        };

        let ctx = Arc::clone(&self.ctx);
        let cancel_loop = cancel.clone();
        let namespace = spec.namespace.clone();
        let task = tokio::spawn(async move {
            let pods: Api<Pod> = Api::namespaced(ctx.kube_client.clone(), &namespace);
            loop {
                let accepted = tokio::select! {
                    _ = cancel_loop.cancelled() => return,
                    res = listener.accept() => match res {
                        Ok((stream, _)) => stream,
                        Err(_) => return,
                    }
                };

                let pods_conn = pods.clone();
                let pod_name = target_pod.clone();
                let conn_cancel = cancel_loop.clone();
                tokio::spawn(async move {
                    let mut client_stream = accepted;
                    let mut pf = match pods_conn.portforward(&pod_name, &[target_port]).await {
                        Ok(pf) => pf,
                        Err(_) => return,
                    };
                    let Some(mut upstream) = pf.take_stream(target_port) else {
                        return;
                    };
                    tokio::select! {
                        _ = conn_cancel.cancelled() => {}
                        _ = copy_bidirectional(&mut client_stream, &mut upstream) => {}
                    }
                    let _ = pf.join().await;
                });
            }
        });

        self.entries.lock().insert(
            id,
            PortForwardEntry {
                info: info.clone(),
                cancel: Some(cancel),
                task: Some(task),
            },
        );
        Ok(info)
    }

    /// Stops an active port-forward tunnel while keeping its entry listed as `Disabled`.
    pub fn stop(&self, id: &str) -> KubeResult<ActivePortForward> {
        let mut entries = self.entries.lock();
        let entry = entries
            .get_mut(id)
            .ok_or_else(|| KubeError::Discovery(format!("port-forward '{id}' not found")))?;
        if let Some(cancel) = entry.cancel.take() {
            cancel.cancel();
        }
        if let Some(task) = entry.task.take() {
            task.abort();
        }
        entry.info.status = PortForwardStatus::Disabled;
        entry.info.bound_local_port = 0;
        Ok(entry.info.clone())
    }

    /// Removes a port-forward entry completely (stopping it first if active).
    pub fn remove(&self, id: &str) {
        let removed = self.entries.lock().remove(id);
        if let Some(entry) = removed {
            if let Some(cancel) = entry.cancel {
                cancel.cancel();
            }
            if let Some(task) = entry.task {
                task.abort();
            }
        }
    }

    /// Restarts an existing port-forward entry with updated configuration.
    pub async fn edit(&self, id: &str, new_spec: PortForwardSpec) -> KubeResult<ActivePortForward> {
        self.remove(id);
        self.start(new_spec).await
    }

    /// Stops and clears all active port-forwards immediately.
    pub fn stop_all(&self) {
        let drained: Vec<PortForwardEntry> = self.entries.lock().drain().map(|(_, v)| v).collect();
        for entry in drained {
            if let Some(cancel) = entry.cancel {
                cancel.cancel();
            }
            if let Some(task) = entry.task {
                task.abort();
            }
        }
    }
}

impl Drop for PortForwardManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

async fn resolve_target_pod(
    ctx: &ClusterConnectionContext,
    spec: &PortForwardSpec,
) -> KubeResult<(String, u16)> {
    let kind_lc = spec.kind.trim().to_ascii_lowercase();
    if kind_lc != "service" && kind_lc != "svc" {
        return Ok((spec.name.clone(), spec.remote_port));
    }

    let services: Api<Service> = Api::namespaced(ctx.kube_client.clone(), &spec.namespace);
    let svc = services
        .get(&spec.name)
        .await
        .map_err(|e| KubeError::Kube(Box::new(e)))?;

    let svc_spec = svc.spec.ok_or_else(|| {
        KubeError::Discovery(format!(
            "service '{}/{}' has no spec",
            spec.namespace, spec.name
        ))
    })?;
    let selector = svc_spec.selector.unwrap_or_default();
    if selector.is_empty() {
        return Err(KubeError::Discovery(format!(
            "service '{}/{}' has no pod selector",
            spec.namespace, spec.name
        )));
    }

    let label_selector = selector
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");

    let pods: Api<Pod> = Api::namespaced(ctx.kube_client.clone(), &spec.namespace);
    let pod_list = pods
        .list(&ListParams::default().labels(&label_selector))
        .await
        .map_err(|e| KubeError::Kube(Box::new(e)))?;

    let pod = pod_list
        .items
        .into_iter()
        .find(|p| {
            p.status
                .as_ref()
                .and_then(|s| s.phase.as_deref())
                .is_some_and(|ph| ph == "Running")
        })
        .ok_or_else(|| {
            KubeError::Discovery(format!(
                "no Running pod found matching selector '{label_selector}' for service '{}/{}'",
                spec.namespace, spec.name
            ))
        })?;

    let pod_name = pod
        .metadata
        .name
        .ok_or_else(|| KubeError::Discovery("matched pod missing metadata.name".to_string()))?;

    let target_port = svc_spec
        .ports
        .unwrap_or_default()
        .into_iter()
        .find(|p| p.port as u16 == spec.remote_port)
        .and_then(|p| p.target_port)
        .and_then(|tp| match tp {
            k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(n) => {
                u16::try_from(n).ok()
            }
            k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::String(port_name) => {
                pod.spec.as_ref().and_then(|ps| {
                    ps.containers.iter().find_map(|c| {
                        c.ports.as_ref().and_then(|ports| {
                            ports.iter().find_map(|cp| {
                                if cp.name.as_deref() == Some(port_name.as_str()) {
                                    u16::try_from(cp.container_port).ok()
                                } else {
                                    None
                                }
                            })
                        })
                    })
                })
            }
        })
        .unwrap_or(spec.remote_port);

    Ok((pod_name, target_port))
}
