//! Prometheus metrics auto-detection (5 providers: `lens`, `helm`, `helm14`, `operator`,
//! `stacklight`), K8s service proxy range queries with 5x linear retry (no retry on 4xx),
//! bounded time-series output, and optional `metrics-server` fallback (Feature F15).

use std::sync::Arc;
use std::time::Duration;

use kh_core::{ClusterPrometheusProvider, MetricSeriesRing};
use parking_lot::RwLock;
use serde_json::Value;

use crate::client::append_query_params;
use crate::error::{KubeError, KubeResult};
use crate::manager::ClusterConnectionContext;

/// Maximum retry attempts on transient 5xx/transport errors (never retries 4xx).
pub const PROMETHEUS_MAX_RETRIES: usize = 5;

/// Default bounded point count returned per metric series.
pub const DEFAULT_METRIC_POINTS: usize = 60;

/// Discovered or manually configured Prometheus proxy target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrometheusTarget {
    pub provider: String,
    pub namespace: String,
    pub service_name: String,
    pub port: u16,
    pub prefix: String,
}

impl PrometheusTarget {
    pub fn from_address(address: &str, provider: &str, prefix: &str) -> Option<Self> {
        let trimmed = address.trim();
        let (ns, rest) = trimmed.split_once('/')?;
        let (svc, port_str) = rest.split_once(':')?;
        let port = port_str.trim().parse::<u16>().ok()?;
        if ns.trim().is_empty() || svc.trim().is_empty() {
            return None;
        }
        Some(Self {
            provider: provider.to_string(),
            namespace: ns.trim().to_string(),
            service_name: svc.trim().to_string(),
            port,
            prefix: prefix.trim_end_matches('/').to_string(),
        })
    }

    pub fn proxy_base_path(&self) -> String {
        format!(
            "/api/v1/namespaces/{}/services/{}:{}/proxy{}",
            self.namespace, self.service_name, self.port, self.prefix
        )
    }
}

/// Snapshot of Cluster Overview CPU/Memory/Pod metrics.
#[derive(Debug, Clone, Default)]
pub struct ClusterOverviewMetrics {
    pub cpu_usage_cores: f64,
    pub cpu_capacity_cores: f64,
    pub memory_usage_bytes: f64,
    pub memory_capacity_bytes: f64,
    pub memory_requests_bytes: f64,
    pub memory_limits_bytes: f64,
    pub cpu_requests_cores: f64,
    pub cpu_limits_cores: f64,
    pub pod_running_count: u64,
    pub pod_capacity: u64,
    pub cpu_series: MetricSeriesRing,
    pub memory_series: MetricSeriesRing,
    pub source_label: String,
}

/// Multi-series metrics payload for individual resources (Nodes, Pods, Workloads, Ingress, PVC, NS).
#[derive(Debug, Clone, Default)]
pub struct ResourceMetricsBundle {
    pub series: Vec<(String, MetricSeriesRing)>,
    pub source_label: String,
}

/// Client querying Prometheus through the Kubernetes Service Proxy (with `metrics-server` fallback).
pub struct MetricsClient {
    ctx: Arc<ClusterConnectionContext>,
    cached_target: RwLock<Option<PrometheusTarget>>,
}

impl MetricsClient {
    pub fn new(ctx: Arc<ClusterConnectionContext>) -> Self {
        let manual = ctx.preferences.prometheus.as_ref().map(|prom| {
            let provider = ctx
                .preferences
                .prometheus_provider
                .as_ref()
                .map(|p: &ClusterPrometheusProvider| p.provider_type.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("manual")
                .to_string();
            let prefix = if prom.prefix.is_empty() {
                String::new()
            } else if prom.prefix.starts_with('/') {
                prom.prefix.trim_end_matches('/').to_string()
            } else {
                format!("/{}", prom.prefix.trim_end_matches('/'))
            };
            PrometheusTarget {
                provider,
                namespace: prom.namespace.clone(),
                service_name: prom.service.clone(),
                port: prom.port,
                prefix,
            }
        });
        Self {
            ctx,
            cached_target: RwLock::new(manual),
        }
    }

    pub fn cached_target(&self) -> Option<PrometheusTarget> {
        self.cached_target.read().clone()
    }

    /// Probes cluster Services to auto-detect one of the 5 supported Prometheus providers.
    pub async fn detect_provider(&self) -> Option<PrometheusTarget> {
        if let Some(existing) = self.cached_target.read().clone() {
            return Some(existing);
        }

        let url = format!("{}/api/v1/services", self.ctx.api_base_url.trim_end_matches('/'));
        let resp = self
            .ctx
            .http_request(reqwest::Method::GET, &url)
            .timeout(self.ctx.request_timeout)
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body: Value = resp.json().await.ok()?;
        let items = body.get("items")?.as_array()?;

        let mut candidates: Vec<PrometheusTarget> = Vec::new();
        for svc in items {
            let ns = svc
                .pointer("/metadata/namespace")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let name = svc
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let port = svc
                .pointer("/spec/ports/0/port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(9090);

            let provider = match (ns, name) {
                ("lens-metrics", "prometheus") => Some("lens"),
                (_, n) if n == "prometheus-server" => Some("helm"),
                (_, n) if n.ends_with("-prometheus-server") => Some("helm14"),
                (_, n) if n == "prometheus-operated" || n.contains("kube-prometheus-stack-prometheus") => {
                    Some("operator")
                }
                ("stacklight", n) if n.contains("prometheus") => Some("stacklight"),
                _ => None,
            };

            if let Some(provider) = provider {
                candidates.push(PrometheusTarget {
                    provider: provider.to_string(),
                    namespace: ns.to_string(),
                    service_name: name.to_string(),
                    port,
                    prefix: String::new(),
                });
            }
        }

        candidates.sort_by_key(|c| match c.provider.as_str() {
            "lens" => 0,
            "operator" => 1,
            "helm" => 2,
            "helm14" => 3,
            "stacklight" => 4,
            _ => 5,
        });

        let found = candidates.into_iter().next();
        if let Some(ref target) = found {
            *self.cached_target.write() = Some(target.clone());
        }
        found
    }

    /// Queries Prometheus `/api/v1/query_range` with up to 5 linear retries (no retry on 4xx).
    pub async fn query_range(
        &self,
        target: &PrometheusTarget,
        query: &str,
        start_secs: i64,
        end_secs: i64,
        step_secs: u64,
    ) -> KubeResult<MetricSeriesRing> {
        let base_url = format!(
            "{}{}/api/v1/query_range",
            self.ctx.api_base_url.trim_end_matches('/'),
            target.proxy_base_path()
        );
        let url = append_query_params(
            &base_url,
            &[
                ("query", query.to_string()),
                ("start", start_secs.to_string()),
                ("end", end_secs.to_string()),
                ("step", format!("{step_secs}s")),
            ],
        );

        let mut last_err = None;
        for attempt in 1..=PROMETHEUS_MAX_RETRIES {
            let resp = self
                .ctx
                .http_request(reqwest::Method::GET, &url)
                .timeout(self.ctx.request_timeout)
                .send()
                .await;

            match resp {
                Ok(r) => {
                    let status = r.status().as_u16();
                    let text = r.text().await.map_err(KubeError::Reqwest)?;
                    if status >= 400 {
                        let err = KubeError::from_http_response(status, &text);
                        if (400..500).contains(&status) {
                            return Err(err);
                        }
                        last_err = Some(err);
                    } else {
                        let v: Value = serde_json::from_str(&text).map_err(KubeError::Json)?;
                        return Ok(parse_prometheus_matrix(&v));
                    }
                }
                Err(e) => {
                    last_err = Some(KubeError::Reqwest(e));
                }
            }

            if attempt < PROMETHEUS_MAX_RETRIES {
                tokio::time::sleep(Duration::from_millis(attempt as u64 * 250)).await;
            }
        }

        Err(last_err.unwrap_or_else(|| KubeError::Discovery("prometheus query failed".to_string())))
    }

    /// Queries cluster overview metrics via Prometheus or falls back to `metrics-server`.
    pub async fn query_cluster_overview(&self, range_secs: i64) -> ClusterOverviewMetrics {
        let now = jiff::Timestamp::now().as_second();
        let start = now.saturating_sub(range_secs.max(60));
        let step = ((range_secs.max(60) as u64) / DEFAULT_METRIC_POINTS as u64).max(15);

        if let Some(target) = self.detect_provider().await {
            let cpu_q = "sum(rate(node_cpu_seconds_total{mode!=\"idle\"}[5m]))";
            let mem_q = "sum(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes)";
            let cpu_series = self
                .query_range(&target, cpu_q, start, now, step)
                .await
                .unwrap_or_else(|_| MetricSeriesRing::new(120));
            let memory_series = self
                .query_range(&target, mem_q, start, now, step)
                .await
                .unwrap_or_else(|_| MetricSeriesRing::new(120));
            let cpu_usage_cores = cpu_series
                .latest()
                .map(|(_, v)| f64::from(v))
                .unwrap_or(0.0);
            let memory_usage_bytes = memory_series
                .latest()
                .map(|(_, v)| f64::from(v))
                .unwrap_or(0.0);
            return ClusterOverviewMetrics {
                cpu_usage_cores,
                memory_usage_bytes,
                cpu_series,
                memory_series,
                source_label: format!("{} ({}/{})", target.provider, target.namespace, target.service_name),
                ..ClusterOverviewMetrics::default()
            };
        }

        let url = format!(
            "{}/apis/metrics.k8s.io/v1beta1/nodes",
            self.ctx.api_base_url.trim_end_matches('/')
        );
        if let Ok(resp) = self
            .ctx
            .http_request(reqwest::Method::GET, &url)
            .timeout(self.ctx.request_timeout)
            .send()
            .await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
        {
            let mut cpu_sum = 0.0f64;
            let mut mem_sum = 0.0f64;
            if let Some(items) = val.get("items").and_then(Value::as_array) {
                for node in items {
                    if let Some(cpu) = node.pointer("/usage/cpu").and_then(Value::as_str) {
                        cpu_sum += parse_k8s_cpu_cores(cpu);
                    }
                    if let Some(mem) = node.pointer("/usage/memory").and_then(Value::as_str) {
                        mem_sum += parse_k8s_bytes(mem);
                    }
                }
            }
            let mut cpu_series = MetricSeriesRing::new(120);
            cpu_series.push(now, cpu_sum as f32);
            let mut memory_series = MetricSeriesRing::new(120);
            memory_series.push(now, mem_sum as f32);
            return ClusterOverviewMetrics {
                cpu_usage_cores: cpu_sum,
                memory_usage_bytes: mem_sum,
                cpu_series,
                memory_series,
                source_label: "metrics-server".to_string(),
                ..ClusterOverviewMetrics::default()
            };
        }

        ClusterOverviewMetrics {
            source_label: "No metrics provider detected".to_string(),
            ..ClusterOverviewMetrics::default()
        }
    }

    /// Queries metrics for a specific resource view (Nodes, Pods, Workloads, Ingress, PVC, NS).
    pub async fn query_resource_metrics(
        &self,
        resource_label: &str,
        namespace: Option<&str>,
        name: &str,
        range_secs: i64,
    ) -> ResourceMetricsBundle {
        let Some(target) = self.detect_provider().await else {
            return ResourceMetricsBundle {
                series: Vec::new(),
                source_label: "No Prometheus provider detected".to_string(),
            };
        };
        let now = jiff::Timestamp::now().as_second();
        let start = now.saturating_sub(range_secs.max(60));
        let step = ((range_secs.max(60) as u64) / DEFAULT_METRIC_POINTS as u64).max(15);

        let ns = namespace.unwrap_or(".*");
        let queries: Vec<(&str, String)> = match resource_label {
            "Nodes" => vec![
                ("CPU (cores)", format!("sum(rate(node_cpu_seconds_total{{mode!=\"idle\",node=\"{name}\"}}[5m]))")),
                ("Memory (MiB)", format!("sum(node_memory_MemTotal_bytes{{node=\"{name}\"}} - node_memory_MemAvailable_bytes{{node=\"{name}\"}}) / 1048576")),
            ],
            "Persistent Volume Claims" => vec![
                ("Disk Used (MiB)", format!("sum(kubelet_volume_stats_used_bytes{{namespace=\"{ns}\",persistentvolumeclaim=\"{name}\"}}) / 1048576")),
            ],
            "Ingresses" => vec![
                ("Requests/s", format!("sum(rate(nginx_ingress_controller_requests{{namespace=\"{ns}\",ingress=\"{name}\"}}[5m]))")),
            ],
            "Namespaces" => vec![
                ("CPU (cores)", format!("sum(rate(container_cpu_usage_seconds_total{{namespace=\"{name}\"}}[5m]))")),
                ("Memory (MiB)", format!("sum(container_memory_working_set_bytes{{namespace=\"{name}\"}}) / 1048576")),
            ],
            _ => vec![
                ("CPU (cores)", format!("sum(rate(container_cpu_usage_seconds_total{{namespace=\"{ns}\",pod=~\"{name}.*\"}}[5m]))")),
                ("Memory (MiB)", format!("sum(container_memory_working_set_bytes{{namespace=\"{ns}\",pod=~\"{name}.*\"}}) / 1048576")),
            ],
        };

        let mut series = Vec::new();
        for (title, promql) in queries {
            if let Ok(ring) = self.query_range(&target, &promql, start, now, step).await {
                series.push((title.to_string(), ring));
            }
        }
        ResourceMetricsBundle {
            series,
            source_label: target.provider,
        }
    }
}

fn parse_prometheus_matrix(v: &Value) -> MetricSeriesRing {
    let mut ring = MetricSeriesRing::new(120);
    if let Some(values) = v.pointer("/data/result/0/values").and_then(Value::as_array) {
        for pair in values {
            if let Some(arr) = pair.as_array()
                && arr.len() >= 2
                && let Some(ts) = arr[0].as_f64()
                && let Some(val_str) = arr[1].as_str()
                && let Ok(val) = val_str.parse::<f32>()
                && val.is_finite()
            {
                ring.push(ts as i64, val);
            }
        }
    }
    ring
}

/// Parses Kubernetes CPU quantities (`"1500m"`, `"250000n"`, `"2"`) into cores.
pub fn parse_k8s_cpu_cores(raw: &str) -> f64 {
    let s = raw.trim();
    if let Some(n) = s.strip_suffix('n') {
        n.parse::<f64>().unwrap_or(0.0) / 1_000_000_000.0
    } else if let Some(u) = s.strip_suffix('u') {
        u.parse::<f64>().unwrap_or(0.0) / 1_000_000.0
    } else if let Some(m) = s.strip_suffix('m') {
        m.parse::<f64>().unwrap_or(0.0) / 1_000.0
    } else {
        s.parse::<f64>().unwrap_or(0.0)
    }
}

/// Parses Kubernetes memory/storage quantities (`"512Mi"`, `"2Gi"`, `"1024Ki"`) into bytes.
pub fn parse_k8s_bytes(raw: &str) -> f64 {
    let s = raw.trim();
    let (num, mult) = if let Some(v) = s.strip_suffix("Ki") {
        (v, 1024.0)
    } else if let Some(v) = s.strip_suffix("Mi") {
        (v, 1024.0 * 1024.0)
    } else if let Some(v) = s.strip_suffix("Gi") {
        (v, 1024.0_f64.powi(3))
    } else if let Some(v) = s.strip_suffix("Ti") {
        (v, 1024.0_f64.powi(4))
    } else if let Some(v) = s.strip_suffix('K') {
        (v, 1000.0)
    } else if let Some(v) = s.strip_suffix('M') {
        (v, 1_000_000.0)
    } else if let Some(v) = s.strip_suffix('G') {
        (v, 1_000_000_000.0)
    } else {
        (s, 1.0)
    };
    num.parse::<f64>().unwrap_or(0.0) * mult
}
