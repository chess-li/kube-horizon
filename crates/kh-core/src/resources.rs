//! Kubernetes cluster resource kinds, compact memory-safe summaries,
//! ingest metadata stripping, and the Appendix A cluster sidebar tree model.
//!
//! Mirrors upstream OpenLens (`v6.5.0` `master` @ `f1a960fd`) sidebar hierarchy,
//! RBAC visibility rules, CRD group line-breaking (`U+200B`), and exact
//! `tableId` / route identifiers while enforcing Kube Horizon's `< 500 MB` RSS
//! guardrails (stripping `managedFields` and `last-applied-configuration`).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::extensions::ExtensionSidebarItemHook;
use crate::persistence::deserialize_null_default;
use crate::theme::{RgbaColor, UiPalette, WorkloadStatusKind};

/// Total number of built-in OpenLens cluster views.
pub const BUILTIN_RESOURCE_COUNT: usize = 43;

/// Heavy Kubernetes metadata field stripped immediately on ingest.
pub const MANAGED_FIELDS_KEY: &str = "managedFields";

/// Heavy `kubectl` annotation key stripped immediately on ingest.
pub const LAST_APPLIED_ANNOTATION_KEY: &str = "kubectl.kubernetes.io/last-applied-configuration";

/// Sidebar ID for the top-level `Cluster` overview item.
pub const SIDEBAR_CLUSTER_ID: &str = "sidebar-item-cluster-overview";
/// Sidebar ID for the top-level `Nodes` item.
pub const SIDEBAR_NODES_ID: &str = "sidebar-item-nodes";
/// Sidebar ID for the top-level `Workloads` group.
pub const SIDEBAR_WORKLOADS_ID: &str = "sidebar-item-workloads";
/// Sidebar ID for the top-level `Config` group.
pub const SIDEBAR_CONFIG_ID: &str = "sidebar-item-config";
/// Sidebar ID for the top-level `Network` group.
pub const SIDEBAR_NETWORK_ID: &str = "sidebar-item-network";
/// Sidebar ID for the top-level `Storage` group.
pub const SIDEBAR_STORAGE_ID: &str = "sidebar-item-storage";
/// Sidebar ID for the top-level `Namespaces` item.
pub const SIDEBAR_NAMESPACES_ID: &str = "sidebar-item-namespaces";
/// Sidebar ID for the top-level `Events` item.
pub const SIDEBAR_EVENTS_ID: &str = "sidebar-item-events";
/// Sidebar ID for the top-level `Helm` group.
pub const SIDEBAR_HELM_ID: &str = "sidebar-item-helm";
/// Sidebar ID for the top-level `Access Control` group.
pub const SIDEBAR_ACCESS_CONTROL_ID: &str = "sidebar-item-user-management";
/// Sidebar ID for the top-level `Custom Resources` group.
pub const SIDEBAR_CUSTOM_RESOURCES_ID: &str = "sidebar-item-custom-resources";

/// All 43 built-in cluster views plus dynamic Custom Resource instances.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceKind {
    /// Cluster Overview (`/overview`).
    ClusterOverview,
    /// Nodes (`/nodes`).
    Nodes,
    /// Workloads Overview (`/workloads`).
    WorkloadsOverview,
    /// Pods (`/pods`).
    Pods,
    /// Deployments (`/deployments`).
    Deployments,
    /// DaemonSets (`/daemonsets`).
    DaemonSets,
    /// StatefulSets (`/statefulsets`).
    StatefulSets,
    /// ReplicaSets (`/replicasets`).
    ReplicaSets,
    /// ReplicationControllers (`/replication-controllers`).
    ReplicationControllers,
    /// Jobs (`/jobs`).
    Jobs,
    /// CronJobs (`/cronjobs`).
    CronJobs,
    /// ConfigMaps (`/configmaps`).
    ConfigMaps,
    /// Secrets (`/secrets`).
    Secrets,
    /// ResourceQuotas (`/resourcequotas`).
    ResourceQuotas,
    /// LimitRanges (`/limitranges`).
    LimitRanges,
    /// HorizontalPodAutoscalers (`/hpa`).
    HorizontalPodAutoscalers,
    /// VerticalPodAutoscalers (`/vpa`).
    VerticalPodAutoscalers,
    /// PodDisruptionBudgets (`/poddisruptionbudgets`).
    PodDisruptionBudgets,
    /// PriorityClasses (`/priorityclasses`).
    PriorityClasses,
    /// RuntimeClasses (`/runtimeclasses`).
    RuntimeClasses,
    /// Leases (`/leases`).
    Leases,
    /// MutatingWebhookConfigurations (`/mutatingwebhookconfigurations`).
    MutatingWebhookConfigurations,
    /// ValidatingWebhookConfigurations (`/validatingwebhookconfigurations`).
    ValidatingWebhookConfigurations,
    /// Services (`/services`).
    Services,
    /// Endpoints (`/endpoints`).
    Endpoints,
    /// Ingresses (`/ingresses`).
    Ingresses,
    /// IngressClasses (`/ingress-classes`).
    IngressClasses,
    /// NetworkPolicies (`/network-policies`).
    NetworkPolicies,
    /// Port Forwarding (`/port-forwards`).
    PortForwarding,
    /// PersistentVolumeClaims (`/persistent-volume-claims`).
    PersistentVolumeClaims,
    /// PersistentVolumes (`/persistent-volumes`).
    PersistentVolumes,
    /// StorageClasses (`/storage-classes`).
    StorageClasses,
    /// Namespaces (`/namespaces`).
    Namespaces,
    /// Events (`/events`).
    Events,
    /// Helm Charts (`/helm/charts`).
    HelmCharts,
    /// Helm Releases (`/helm/releases`).
    HelmReleases,
    /// ServiceAccounts (`/service-accounts`).
    ServiceAccounts,
    /// ClusterRoles (`/cluster-roles`).
    ClusterRoles,
    /// Roles (`/roles`).
    Roles,
    /// ClusterRoleBindings (`/cluster-role-bindings`).
    ClusterRoleBindings,
    /// RoleBindings (`/role-bindings`).
    RoleBindings,
    /// PodSecurityPolicies (`/pod-security-policies`).
    PodSecurityPolicies,
    /// CustomResourceDefinitions (`/crd/definitions`).
    CustomResourceDefinitions,
    /// Dynamic Custom Resource view (`/crd/{group}/{plural}`).
    Custom {
        /// API group (e.g., `"cert-manager.io"`).
        group: String,
        /// Served preferred version (e.g., `"v1"`).
        version: String,
        /// Plural resource name (e.g., `"certificates"`).
        plural: String,
        /// PascalCase Kubernetes kind (e.g., `"Certificate"`).
        kind: String,
        /// Whether resources are namespaced (`spec.scope == "Namespaced"`).
        namespaced: bool,
    },
}

/// Canonical ordered slice of all 43 built-in cluster views matching Appendix A.
pub const ALL_BUILTIN_RESOURCES: &[ResourceKind] = &[
    ResourceKind::ClusterOverview,
    ResourceKind::Nodes,
    ResourceKind::WorkloadsOverview,
    ResourceKind::Pods,
    ResourceKind::Deployments,
    ResourceKind::DaemonSets,
    ResourceKind::StatefulSets,
    ResourceKind::ReplicaSets,
    ResourceKind::ReplicationControllers,
    ResourceKind::Jobs,
    ResourceKind::CronJobs,
    ResourceKind::ConfigMaps,
    ResourceKind::Secrets,
    ResourceKind::ResourceQuotas,
    ResourceKind::LimitRanges,
    ResourceKind::HorizontalPodAutoscalers,
    ResourceKind::VerticalPodAutoscalers,
    ResourceKind::PodDisruptionBudgets,
    ResourceKind::PriorityClasses,
    ResourceKind::RuntimeClasses,
    ResourceKind::Leases,
    ResourceKind::MutatingWebhookConfigurations,
    ResourceKind::ValidatingWebhookConfigurations,
    ResourceKind::Services,
    ResourceKind::Endpoints,
    ResourceKind::Ingresses,
    ResourceKind::IngressClasses,
    ResourceKind::NetworkPolicies,
    ResourceKind::PortForwarding,
    ResourceKind::PersistentVolumeClaims,
    ResourceKind::PersistentVolumes,
    ResourceKind::StorageClasses,
    ResourceKind::Namespaces,
    ResourceKind::Events,
    ResourceKind::HelmCharts,
    ResourceKind::HelmReleases,
    ResourceKind::ServiceAccounts,
    ResourceKind::ClusterRoles,
    ResourceKind::Roles,
    ResourceKind::ClusterRoleBindings,
    ResourceKind::RoleBindings,
    ResourceKind::PodSecurityPolicies,
    ResourceKind::CustomResourceDefinitions,
];

impl ResourceKind {
    /// Returns the canonical slice of all 43 built-in cluster views.
    pub fn all_builtins() -> &'static [ResourceKind] {
        ALL_BUILTIN_RESOURCES
    }

    /// Exact Appendix A / `PROJECT.md` display label for the view.
    pub fn display_name(&self) -> Cow<'_, str> {
        match self {
            Self::ClusterOverview => Cow::Borrowed("Cluster"),
            Self::Nodes => Cow::Borrowed("Nodes"),
            Self::WorkloadsOverview => Cow::Borrowed("Overview"),
            Self::Pods => Cow::Borrowed("Pods"),
            Self::Deployments => Cow::Borrowed("Deployments"),
            Self::DaemonSets => Cow::Borrowed("Daemon Sets"),
            Self::StatefulSets => Cow::Borrowed("Stateful Sets"),
            Self::ReplicaSets => Cow::Borrowed("Replica Sets"),
            Self::ReplicationControllers => Cow::Borrowed("Replication Controllers"),
            Self::Jobs => Cow::Borrowed("Jobs"),
            Self::CronJobs => Cow::Borrowed("Cron Jobs"),
            Self::ConfigMaps => Cow::Borrowed("Config Maps"),
            Self::Secrets => Cow::Borrowed("Secrets"),
            Self::ResourceQuotas => Cow::Borrowed("Resource Quotas"),
            Self::LimitRanges => Cow::Borrowed("Limit Ranges"),
            Self::HorizontalPodAutoscalers => Cow::Borrowed("Horizontal Pod Autoscalers"),
            Self::VerticalPodAutoscalers => Cow::Borrowed("Vertical Pod Autoscalers"),
            Self::PodDisruptionBudgets => Cow::Borrowed("Pod Disruption Budgets"),
            Self::PriorityClasses => Cow::Borrowed("Priority Classes"),
            Self::RuntimeClasses => Cow::Borrowed("Runtime Classes"),
            Self::Leases => Cow::Borrowed("Leases"),
            Self::MutatingWebhookConfigurations => Cow::Borrowed("Mutating Webhook Configs"),
            Self::ValidatingWebhookConfigurations => Cow::Borrowed("Validating Webhook Configs"),
            Self::Services => Cow::Borrowed("Services"),
            Self::Endpoints => Cow::Borrowed("Endpoints"),
            Self::Ingresses => Cow::Borrowed("Ingresses"),
            Self::IngressClasses => Cow::Borrowed("Ingress Classes"),
            Self::NetworkPolicies => Cow::Borrowed("Network Policies"),
            Self::PortForwarding => Cow::Borrowed("Port Forwarding"),
            Self::PersistentVolumeClaims => Cow::Borrowed("Persistent Volume Claims"),
            Self::PersistentVolumes => Cow::Borrowed("Persistent Volumes"),
            Self::StorageClasses => Cow::Borrowed("Storage Classes"),
            Self::Namespaces => Cow::Borrowed("Namespaces"),
            Self::Events => Cow::Borrowed("Events"),
            Self::HelmCharts => Cow::Borrowed("Charts"),
            Self::HelmReleases => Cow::Borrowed("Releases"),
            Self::ServiceAccounts => Cow::Borrowed("Service Accounts"),
            Self::ClusterRoles => Cow::Borrowed("Cluster Roles"),
            Self::Roles => Cow::Borrowed("Roles"),
            Self::ClusterRoleBindings => Cow::Borrowed("Cluster Role Bindings"),
            Self::RoleBindings => Cow::Borrowed("Role Bindings"),
            Self::PodSecurityPolicies => Cow::Borrowed("Pod Security Policies"),
            Self::CustomResourceDefinitions => Cow::Borrowed("Definitions"),
            Self::Custom { kind, .. } => Cow::Owned(format_crd_kind(kind)),
        }
    }

    /// Upstream OpenLens sidebar item ID.
    pub fn sidebar_id(&self) -> Cow<'_, str> {
        match self {
            Self::ClusterOverview => Cow::Borrowed(SIDEBAR_CLUSTER_ID),
            Self::Nodes => Cow::Borrowed(SIDEBAR_NODES_ID),
            Self::WorkloadsOverview => Cow::Borrowed("sidebar-item-workloads-overview"),
            Self::Pods => Cow::Borrowed("sidebar-item-pods"),
            Self::Deployments => Cow::Borrowed("sidebar-item-deployments"),
            Self::DaemonSets => Cow::Borrowed("sidebar-item-daemon-sets"),
            Self::StatefulSets => Cow::Borrowed("sidebar-item-stateful-sets"),
            Self::ReplicaSets => Cow::Borrowed("sidebar-item-replica-sets"),
            Self::ReplicationControllers => Cow::Borrowed("sidebar-item-replication-controller"),
            Self::Jobs => Cow::Borrowed("sidebar-item-jobs"),
            Self::CronJobs => Cow::Borrowed("sidebar-item-cron-jobs"),
            Self::ConfigMaps => Cow::Borrowed("sidebar-item-config-maps"),
            Self::Secrets => Cow::Borrowed("sidebar-item-secrets"),
            Self::ResourceQuotas => Cow::Borrowed("sidebar-item-resource-quotas"),
            Self::LimitRanges => Cow::Borrowed("sidebar-item-limit-ranges"),
            Self::HorizontalPodAutoscalers => {
                Cow::Borrowed("sidebar-item-horizontal-pod-autoscalers")
            }
            Self::VerticalPodAutoscalers => Cow::Borrowed("sidebar-item-vertical-pod-autoscalers"),
            Self::PodDisruptionBudgets => Cow::Borrowed("sidebar-item-pod-disruption-budgets"),
            Self::PriorityClasses => Cow::Borrowed("sidebar-item-priority-classes"),
            Self::RuntimeClasses => Cow::Borrowed("sidebar-item-runtime-classes"),
            Self::Leases => Cow::Borrowed("sidebar-item-leases"),
            Self::MutatingWebhookConfigurations => {
                Cow::Borrowed("sidebar-item-mutating-webhook-configurations")
            }
            Self::ValidatingWebhookConfigurations => {
                Cow::Borrowed("sidebar-item-validating-webhook-configurations")
            }
            Self::Services => Cow::Borrowed("sidebar-item-services"),
            Self::Endpoints => Cow::Borrowed("sidebar-item-endpoints"),
            Self::Ingresses => Cow::Borrowed("sidebar-item-ingresses"),
            Self::IngressClasses => Cow::Borrowed("sidebar-item-ingress-classes"),
            Self::NetworkPolicies => Cow::Borrowed("sidebar-item-network-policies"),
            Self::PortForwarding => Cow::Borrowed("sidebar-item-port-forwards"),
            Self::PersistentVolumeClaims => Cow::Borrowed("sidebar-item-persistent-volume-claims"),
            Self::PersistentVolumes => Cow::Borrowed("sidebar-item-persistent-volumes"),
            Self::StorageClasses => Cow::Borrowed("sidebar-item-storage-classes"),
            Self::Namespaces => Cow::Borrowed(SIDEBAR_NAMESPACES_ID),
            Self::Events => Cow::Borrowed(SIDEBAR_EVENTS_ID),
            Self::HelmCharts => Cow::Borrowed("sidebar-item-helm-charts"),
            Self::HelmReleases => Cow::Borrowed("sidebar-item-helm-releases"),
            Self::ServiceAccounts => Cow::Borrowed("sidebar-item-service-accounts"),
            Self::ClusterRoles => Cow::Borrowed("sidebar-item-cluster-roles"),
            Self::Roles => Cow::Borrowed("sidebar-item-roles"),
            Self::ClusterRoleBindings => Cow::Borrowed("sidebar-item-cluster-role-bindings"),
            Self::RoleBindings => Cow::Borrowed("sidebar-item-role-bindings"),
            Self::PodSecurityPolicies => Cow::Borrowed("sidebar-item-pod-security-policies"),
            Self::CustomResourceDefinitions => {
                Cow::Borrowed("sidebar-item-custom-resource-definitions")
            }
            Self::Custom { group, plural, .. } => {
                Cow::Owned(format!("sidebar-item-custom-resource-group-{group}/{plural}"))
            }
        }
    }

    /// Canonical cluster route path.
    pub fn route_path(&self) -> Cow<'_, str> {
        match self {
            Self::ClusterOverview => Cow::Borrowed("/overview"),
            Self::Nodes => Cow::Borrowed("/nodes"),
            Self::WorkloadsOverview => Cow::Borrowed("/workloads"),
            Self::Pods => Cow::Borrowed("/pods"),
            Self::Deployments => Cow::Borrowed("/deployments"),
            Self::DaemonSets => Cow::Borrowed("/daemonsets"),
            Self::StatefulSets => Cow::Borrowed("/statefulsets"),
            Self::ReplicaSets => Cow::Borrowed("/replicasets"),
            Self::ReplicationControllers => Cow::Borrowed("/replication-controllers"),
            Self::Jobs => Cow::Borrowed("/jobs"),
            Self::CronJobs => Cow::Borrowed("/cronjobs"),
            Self::ConfigMaps => Cow::Borrowed("/configmaps"),
            Self::Secrets => Cow::Borrowed("/secrets"),
            Self::ResourceQuotas => Cow::Borrowed("/resourcequotas"),
            Self::LimitRanges => Cow::Borrowed("/limitranges"),
            Self::HorizontalPodAutoscalers => Cow::Borrowed("/hpa"),
            Self::VerticalPodAutoscalers => Cow::Borrowed("/vpa"),
            Self::PodDisruptionBudgets => Cow::Borrowed("/poddisruptionbudgets"),
            Self::PriorityClasses => Cow::Borrowed("/priorityclasses"),
            Self::RuntimeClasses => Cow::Borrowed("/runtimeclasses"),
            Self::Leases => Cow::Borrowed("/leases"),
            Self::MutatingWebhookConfigurations => Cow::Borrowed("/mutatingwebhookconfigurations"),
            Self::ValidatingWebhookConfigurations => {
                Cow::Borrowed("/validatingwebhookconfigurations")
            }
            Self::Services => Cow::Borrowed("/services"),
            Self::Endpoints => Cow::Borrowed("/endpoints"),
            Self::Ingresses => Cow::Borrowed("/ingresses"),
            Self::IngressClasses => Cow::Borrowed("/ingress-classes"),
            Self::NetworkPolicies => Cow::Borrowed("/network-policies"),
            Self::PortForwarding => Cow::Borrowed("/port-forwards"),
            Self::PersistentVolumeClaims => Cow::Borrowed("/persistent-volume-claims"),
            Self::PersistentVolumes => Cow::Borrowed("/persistent-volumes"),
            Self::StorageClasses => Cow::Borrowed("/storage-classes"),
            Self::Namespaces => Cow::Borrowed("/namespaces"),
            Self::Events => Cow::Borrowed("/events"),
            Self::HelmCharts => Cow::Borrowed("/helm/charts"),
            Self::HelmReleases => Cow::Borrowed("/helm/releases"),
            Self::ServiceAccounts => Cow::Borrowed("/service-accounts"),
            Self::ClusterRoles => Cow::Borrowed("/cluster-roles"),
            Self::Roles => Cow::Borrowed("/roles"),
            Self::ClusterRoleBindings => Cow::Borrowed("/cluster-role-bindings"),
            Self::RoleBindings => Cow::Borrowed("/role-bindings"),
            Self::PodSecurityPolicies => Cow::Borrowed("/pod-security-policies"),
            Self::CustomResourceDefinitions => Cow::Borrowed("/crd/definitions"),
            Self::Custom { group, plural, .. } => Cow::Owned(format!("/crd/{group}/{plural}")),
        }
    }

    /// Upstream OpenLens `tableId` used in `hiddenTableColumns` and `table_settings`.
    ///
    /// Preserves verbatim upstream identifiers including `"workloads_pods"`,
    /// `"configuration_distribution_budgets"`, `"network_ingress_classess"`,
    /// `"config_mutating_webhook_configurations"`, and
    /// `"config_validating_webhook_configurations"`.
    pub fn table_id(&self) -> Cow<'_, str> {
        match self {
            Self::ClusterOverview => Cow::Borrowed("cluster_issues"),
            Self::Nodes => Cow::Borrowed("nodes"),
            Self::WorkloadsOverview => Cow::Borrowed("workloads_overview"),
            Self::Pods => Cow::Borrowed("workloads_pods"),
            Self::Deployments => Cow::Borrowed("workload_deployments"),
            Self::DaemonSets => Cow::Borrowed("workload_daemonsets"),
            Self::StatefulSets => Cow::Borrowed("workload_statefulsets"),
            Self::ReplicaSets => Cow::Borrowed("workload_replicasets"),
            Self::ReplicationControllers => Cow::Borrowed("workload_replication_controllers"),
            Self::Jobs => Cow::Borrowed("workload_jobs"),
            Self::CronJobs => Cow::Borrowed("workload_cronjobs"),
            Self::ConfigMaps => Cow::Borrowed("configuration_configmaps"),
            Self::Secrets => Cow::Borrowed("configuration_secrets"),
            Self::ResourceQuotas => Cow::Borrowed("configuration_quotas"),
            Self::LimitRanges => Cow::Borrowed("configuration_limitranges"),
            Self::HorizontalPodAutoscalers => Cow::Borrowed("configuration_hpa"),
            Self::VerticalPodAutoscalers => Cow::Borrowed("configuration_vpa"),
            Self::PodDisruptionBudgets => Cow::Borrowed("configuration_distribution_budgets"),
            Self::PriorityClasses => Cow::Borrowed("configuration_priority_classes"),
            Self::RuntimeClasses => Cow::Borrowed("configuration_runtime_classes"),
            Self::Leases => Cow::Borrowed("configuration_leases"),
            Self::MutatingWebhookConfigurations => {
                Cow::Borrowed("config_mutating_webhook_configurations")
            }
            Self::ValidatingWebhookConfigurations => {
                Cow::Borrowed("config_validating_webhook_configurations")
            }
            Self::Services => Cow::Borrowed("network_services"),
            Self::Endpoints => Cow::Borrowed("network_endpoints"),
            Self::Ingresses => Cow::Borrowed("network_ingresses"),
            Self::IngressClasses => Cow::Borrowed("network_ingress_classess"),
            Self::NetworkPolicies => Cow::Borrowed("network_policies"),
            Self::PortForwarding => Cow::Borrowed("port_forwards"),
            Self::PersistentVolumeClaims => Cow::Borrowed("storage_volume_claims"),
            Self::PersistentVolumes => Cow::Borrowed("storage_volumes"),
            Self::StorageClasses => Cow::Borrowed("storage_classes"),
            Self::Namespaces => Cow::Borrowed("namespaces"),
            Self::Events => Cow::Borrowed("events"),
            Self::HelmCharts => Cow::Borrowed("helm_charts"),
            Self::HelmReleases => Cow::Borrowed("helm_releases"),
            Self::ServiceAccounts => Cow::Borrowed("access_service_accounts"),
            Self::ClusterRoles => Cow::Borrowed("access_cluster_roles"),
            Self::Roles => Cow::Borrowed("access_roles"),
            Self::ClusterRoleBindings => Cow::Borrowed("access_cluster_role_bindings"),
            Self::RoleBindings => Cow::Borrowed("access_role_bindings"),
            Self::PodSecurityPolicies => Cow::Borrowed("access_pod_security_policies"),
            Self::CustomResourceDefinitions => Cow::Borrowed("crd"),
            Self::Custom { .. } => Cow::Borrowed("crd_resources"),
        }
    }

    /// Primary RBAC key in upstream `formatKubeApiResource` format (`"group/plural"` or `"plural"`
    /// for core `v1`), or `None` for the 4 always-visible views (`WorkloadsOverview`,
    /// `PortForwarding`, `HelmCharts`, `HelmReleases`).
    pub fn rbac_resource_key(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::WorkloadsOverview
            | Self::PortForwarding
            | Self::HelmCharts
            | Self::HelmReleases => None,
            Self::ClusterOverview | Self::Nodes => Some(Cow::Borrowed("nodes")),
            Self::Pods => Some(Cow::Borrowed("pods")),
            Self::Deployments => Some(Cow::Borrowed("apps/deployments")),
            Self::DaemonSets => Some(Cow::Borrowed("apps/daemonsets")),
            Self::StatefulSets => Some(Cow::Borrowed("apps/statefulsets")),
            Self::ReplicaSets => Some(Cow::Borrowed("apps/replicasets")),
            Self::ReplicationControllers => Some(Cow::Borrowed("replicationcontrollers")),
            Self::Jobs => Some(Cow::Borrowed("batch/jobs")),
            Self::CronJobs => Some(Cow::Borrowed("batch/cronjobs")),
            Self::ConfigMaps => Some(Cow::Borrowed("configmaps")),
            Self::Secrets => Some(Cow::Borrowed("secrets")),
            Self::ResourceQuotas => Some(Cow::Borrowed("resourcequotas")),
            Self::LimitRanges => Some(Cow::Borrowed("limitranges")),
            Self::HorizontalPodAutoscalers => {
                Some(Cow::Borrowed("autoscaling/horizontalpodautoscalers"))
            }
            Self::VerticalPodAutoscalers => {
                Some(Cow::Borrowed("autoscaling.k8s.io/verticalpodautoscalers"))
            }
            Self::PodDisruptionBudgets => Some(Cow::Borrowed("policy/poddisruptionbudgets")),
            Self::PriorityClasses => Some(Cow::Borrowed("scheduling.k8s.io/priorityclasses")),
            Self::RuntimeClasses => Some(Cow::Borrowed("node.k8s.io/runtimeclasses")),
            Self::Leases => Some(Cow::Borrowed("coordination.k8s.io/leases")),
            Self::MutatingWebhookConfigurations => Some(Cow::Borrowed(
                "admissionregistration.k8s.io/mutatingwebhookconfigurations",
            )),
            Self::ValidatingWebhookConfigurations => Some(Cow::Borrowed(
                "admissionregistration.k8s.io/validatingwebhookconfigurations",
            )),
            Self::Services => Some(Cow::Borrowed("services")),
            Self::Endpoints => Some(Cow::Borrowed("endpoints")),
            Self::Ingresses => Some(Cow::Borrowed("networking.k8s.io/ingresses")),
            Self::IngressClasses => Some(Cow::Borrowed("networking.k8s.io/ingressclasses")),
            Self::NetworkPolicies => Some(Cow::Borrowed("networking.k8s.io/networkpolicies")),
            Self::PersistentVolumeClaims => Some(Cow::Borrowed("persistentvolumeclaims")),
            Self::PersistentVolumes => Some(Cow::Borrowed("persistentvolumes")),
            Self::StorageClasses => Some(Cow::Borrowed("storage.k8s.io/storageclasses")),
            Self::Namespaces => Some(Cow::Borrowed("namespaces")),
            Self::Events => Some(Cow::Borrowed("events")),
            Self::ServiceAccounts => Some(Cow::Borrowed("serviceaccounts")),
            Self::ClusterRoles => Some(Cow::Borrowed("rbac.authorization.k8s.io/clusterroles")),
            Self::Roles => Some(Cow::Borrowed("rbac.authorization.k8s.io/roles")),
            Self::ClusterRoleBindings => {
                Some(Cow::Borrowed("rbac.authorization.k8s.io/clusterrolebindings"))
            }
            Self::RoleBindings => Some(Cow::Borrowed("rbac.authorization.k8s.io/rolebindings")),
            Self::PodSecurityPolicies => Some(Cow::Borrowed("policy/podsecuritypolicies")),
            Self::CustomResourceDefinitions => Some(Cow::Borrowed(
                "apiextensions.k8s.io/customresourcedefinitions",
            )),
            Self::Custom { group, plural, .. } => {
                if group.is_empty() {
                    Some(Cow::Borrowed(plural.as_str()))
                } else {
                    Some(Cow::Owned(format!("{group}/{plural}")))
                }
            }
        }
    }

    /// Fallback RBAC keys checked in addition to [`Self::rbac_resource_key`].
    pub fn rbac_fallback_keys(&self) -> &'static [&'static str] {
        match self {
            Self::Ingresses => &["extensions/ingresses"],
            _ => &[],
        }
    }

    /// Kubernetes API group (`Some("")` for core `v1`, `None` for composite/non-K8s views).
    pub fn api_group(&self) -> Option<&str> {
        match self {
            Self::ClusterOverview
            | Self::WorkloadsOverview
            | Self::PortForwarding
            | Self::HelmCharts
            | Self::HelmReleases => None,
            Self::Nodes
            | Self::Pods
            | Self::ReplicationControllers
            | Self::ConfigMaps
            | Self::Secrets
            | Self::ResourceQuotas
            | Self::LimitRanges
            | Self::Services
            | Self::Endpoints
            | Self::PersistentVolumeClaims
            | Self::PersistentVolumes
            | Self::Namespaces
            | Self::Events
            | Self::ServiceAccounts => Some(""),
            Self::Deployments | Self::DaemonSets | Self::StatefulSets | Self::ReplicaSets => {
                Some("apps")
            }
            Self::Jobs | Self::CronJobs => Some("batch"),
            Self::HorizontalPodAutoscalers => Some("autoscaling"),
            Self::VerticalPodAutoscalers => Some("autoscaling.k8s.io"),
            Self::PodDisruptionBudgets | Self::PodSecurityPolicies => Some("policy"),
            Self::PriorityClasses => Some("scheduling.k8s.io"),
            Self::RuntimeClasses => Some("node.k8s.io"),
            Self::Leases => Some("coordination.k8s.io"),
            Self::MutatingWebhookConfigurations | Self::ValidatingWebhookConfigurations => {
                Some("admissionregistration.k8s.io")
            }
            Self::Ingresses | Self::IngressClasses | Self::NetworkPolicies => {
                Some("networking.k8s.io")
            }
            Self::StorageClasses => Some("storage.k8s.io"),
            Self::ClusterRoles | Self::Roles | Self::ClusterRoleBindings | Self::RoleBindings => {
                Some("rbac.authorization.k8s.io")
            }
            Self::CustomResourceDefinitions => Some("apiextensions.k8s.io"),
            Self::Custom { group, .. } => Some(group.as_str()),
        }
    }

    /// Preferred default Kubernetes `apiVersion` (or `None` for composite/non-K8s views).
    pub fn default_api_version(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::ClusterOverview
            | Self::WorkloadsOverview
            | Self::PortForwarding
            | Self::HelmCharts
            | Self::HelmReleases => None,
            Self::Nodes
            | Self::Pods
            | Self::ReplicationControllers
            | Self::ConfigMaps
            | Self::Secrets
            | Self::ResourceQuotas
            | Self::LimitRanges
            | Self::Services
            | Self::Endpoints
            | Self::PersistentVolumeClaims
            | Self::PersistentVolumes
            | Self::Namespaces
            | Self::Events
            | Self::ServiceAccounts => Some(Cow::Borrowed("v1")),
            Self::Deployments | Self::DaemonSets | Self::StatefulSets | Self::ReplicaSets => {
                Some(Cow::Borrowed("apps/v1"))
            }
            Self::Jobs | Self::CronJobs => Some(Cow::Borrowed("batch/v1")),
            Self::HorizontalPodAutoscalers => Some(Cow::Borrowed("autoscaling/v2")),
            Self::VerticalPodAutoscalers => Some(Cow::Borrowed("autoscaling.k8s.io/v1")),
            Self::PodDisruptionBudgets => Some(Cow::Borrowed("policy/v1")),
            Self::PriorityClasses => Some(Cow::Borrowed("scheduling.k8s.io/v1")),
            Self::RuntimeClasses => Some(Cow::Borrowed("node.k8s.io/v1")),
            Self::Leases => Some(Cow::Borrowed("coordination.k8s.io/v1")),
            Self::MutatingWebhookConfigurations | Self::ValidatingWebhookConfigurations => {
                Some(Cow::Borrowed("admissionregistration.k8s.io/v1"))
            }
            Self::Ingresses | Self::IngressClasses | Self::NetworkPolicies => {
                Some(Cow::Borrowed("networking.k8s.io/v1"))
            }
            Self::StorageClasses => Some(Cow::Borrowed("storage.k8s.io/v1")),
            Self::ClusterRoles | Self::Roles | Self::ClusterRoleBindings | Self::RoleBindings => {
                Some(Cow::Borrowed("rbac.authorization.k8s.io/v1"))
            }
            Self::PodSecurityPolicies => Some(Cow::Borrowed("policy/v1beta1")),
            Self::CustomResourceDefinitions => Some(Cow::Borrowed("apiextensions.k8s.io/v1")),
            Self::Custom { group, version, .. } => {
                let group = group.trim();
                let version = version.trim();
                if version.is_empty() {
                    None
                } else if group.is_empty() || version.contains('/') {
                    Some(Cow::Borrowed(version))
                } else {
                    Some(Cow::Owned(format!("{group}/{version}")))
                }
            }
        }
    }

    /// Kubernetes plural resource name (or `None` for composite/non-K8s views).
    pub fn plural(&self) -> Option<&str> {
        match self {
            Self::ClusterOverview
            | Self::WorkloadsOverview
            | Self::PortForwarding
            | Self::HelmCharts
            | Self::HelmReleases => None,
            Self::Nodes => Some("nodes"),
            Self::Pods => Some("pods"),
            Self::Deployments => Some("deployments"),
            Self::DaemonSets => Some("daemonsets"),
            Self::StatefulSets => Some("statefulsets"),
            Self::ReplicaSets => Some("replicasets"),
            Self::ReplicationControllers => Some("replicationcontrollers"),
            Self::Jobs => Some("jobs"),
            Self::CronJobs => Some("cronjobs"),
            Self::ConfigMaps => Some("configmaps"),
            Self::Secrets => Some("secrets"),
            Self::ResourceQuotas => Some("resourcequotas"),
            Self::LimitRanges => Some("limitranges"),
            Self::HorizontalPodAutoscalers => Some("horizontalpodautoscalers"),
            Self::VerticalPodAutoscalers => Some("verticalpodautoscalers"),
            Self::PodDisruptionBudgets => Some("poddisruptionbudgets"),
            Self::PriorityClasses => Some("priorityclasses"),
            Self::RuntimeClasses => Some("runtimeclasses"),
            Self::Leases => Some("leases"),
            Self::MutatingWebhookConfigurations => Some("mutatingwebhookconfigurations"),
            Self::ValidatingWebhookConfigurations => Some("validatingwebhookconfigurations"),
            Self::Services => Some("services"),
            Self::Endpoints => Some("endpoints"),
            Self::Ingresses => Some("ingresses"),
            Self::IngressClasses => Some("ingressclasses"),
            Self::NetworkPolicies => Some("networkpolicies"),
            Self::PersistentVolumeClaims => Some("persistentvolumeclaims"),
            Self::PersistentVolumes => Some("persistentvolumes"),
            Self::StorageClasses => Some("storageclasses"),
            Self::Namespaces => Some("namespaces"),
            Self::Events => Some("events"),
            Self::ServiceAccounts => Some("serviceaccounts"),
            Self::ClusterRoles => Some("clusterroles"),
            Self::Roles => Some("roles"),
            Self::ClusterRoleBindings => Some("clusterrolebindings"),
            Self::RoleBindings => Some("rolebindings"),
            Self::PodSecurityPolicies => Some("podsecuritypolicies"),
            Self::CustomResourceDefinitions => Some("customresourcedefinitions"),
            Self::Custom { plural, .. } => Some(plural.as_str()),
        }
    }

    /// Returns `true` if this view represents a single Kubernetes API resource type.
    pub fn is_k8s_resource(&self) -> bool {
        self.plural().is_some()
    }

    /// Returns `true` when this resource/view is scoped to Kubernetes namespaces.
    pub fn is_namespaced(&self) -> bool {
        match self {
            Self::ClusterOverview
            | Self::Nodes
            | Self::PriorityClasses
            | Self::RuntimeClasses
            | Self::MutatingWebhookConfigurations
            | Self::ValidatingWebhookConfigurations
            | Self::IngressClasses
            | Self::PersistentVolumes
            | Self::StorageClasses
            | Self::Namespaces
            | Self::HelmCharts
            | Self::ClusterRoles
            | Self::ClusterRoleBindings
            | Self::PodSecurityPolicies
            | Self::CustomResourceDefinitions => false,
            Self::WorkloadsOverview
            | Self::Pods
            | Self::Deployments
            | Self::DaemonSets
            | Self::StatefulSets
            | Self::ReplicaSets
            | Self::ReplicationControllers
            | Self::Jobs
            | Self::CronJobs
            | Self::ConfigMaps
            | Self::Secrets
            | Self::ResourceQuotas
            | Self::LimitRanges
            | Self::HorizontalPodAutoscalers
            | Self::VerticalPodAutoscalers
            | Self::PodDisruptionBudgets
            | Self::Leases
            | Self::Services
            | Self::Endpoints
            | Self::Ingresses
            | Self::NetworkPolicies
            | Self::PortForwarding
            | Self::PersistentVolumeClaims
            | Self::Events
            | Self::HelmReleases
            | Self::ServiceAccounts
            | Self::Roles
            | Self::RoleBindings => true,
            Self::Custom { namespaced, .. } => *namespaced,
        }
    }

    /// Reverse-resolves a built-in cluster route path to its [`ResourceKind`].
    pub fn from_route_path(path: &str) -> Option<Self> {
        let trimmed = path.trim();
        let normalized = if trimmed.len() > 1 {
            trimmed.trim_end_matches('/')
        } else {
            trimmed
        };

        for kind in ALL_BUILTIN_RESOURCES {
            if kind.route_path() == normalized {
                return Some(kind.clone());
            }
        }

        if normalized.starts_with("/port-forwards/") {
            return Some(Self::PortForwarding);
        }
        if normalized.starts_with("/helm/charts/") {
            return Some(Self::HelmCharts);
        }
        if normalized.starts_with("/helm/releases/") {
            return Some(Self::HelmReleases);
        }

        None
    }
}

/// Compact semantic severity used for resource table status cells and badges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusSeverity {
    /// Healthy / Running / Ready / Succeeded.
    Ok,
    /// Informational / Progressing / Creating.
    Info,
    /// Pending / Waiting / Degraded.
    Warning,
    /// Failed / Error / CrashLoopBackOff / Evicted.
    Error,
    /// Terminating / Terminated / Suspended.
    Terminated,
    /// Unrecognized or unset status.
    #[default]
    Unknown,
}

impl StatusSeverity {
    /// Resolves this severity to its Lens semantic color token in `palette`.
    pub fn color(self, palette: &UiPalette) -> RgbaColor {
        match self {
            Self::Ok => palette.color_ok,
            Self::Info => palette.color_info,
            Self::Warning => palette.color_warning,
            Self::Error => palette.color_error,
            Self::Terminated => palette.color_terminated,
            Self::Unknown => palette.color_vague,
        }
    }
}

impl From<WorkloadStatusKind> for StatusSeverity {
    fn from(kind: WorkloadStatusKind) -> Self {
        match kind {
            WorkloadStatusKind::Running
            | WorkloadStatusKind::Scheduled
            | WorkloadStatusKind::Ready
            | WorkloadStatusKind::Initialized
            | WorkloadStatusKind::DeploymentAvailable
            | WorkloadStatusKind::Succeeded
            | WorkloadStatusKind::Completed
            | WorkloadStatusKind::JobComplete
            | WorkloadStatusKind::CronJobScheduled => Self::Ok,
            WorkloadStatusKind::ContainerCreating
            | WorkloadStatusKind::ContainersReady
            | WorkloadStatusKind::DeploymentProgressing => Self::Info,
            WorkloadStatusKind::Pending | WorkloadStatusKind::Waiting => Self::Warning,
            WorkloadStatusKind::Failed
            | WorkloadStatusKind::Evicted
            | WorkloadStatusKind::CrashLoopBackOff
            | WorkloadStatusKind::Error
            | WorkloadStatusKind::Unschedulable
            | WorkloadStatusKind::DeploymentReplicaFailure
            | WorkloadStatusKind::JobFailed => Self::Error,
            WorkloadStatusKind::Terminating
            | WorkloadStatusKind::Terminated
            | WorkloadStatusKind::CronJobSuspended => Self::Terminated,
            WorkloadStatusKind::Unknown => Self::Unknown,
        }
    }
}

/// Compact owner reference extracted from `metadata.ownerReferences`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRefSummary {
    /// Owner API version (e.g., `"apps/v1"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub api_version: String,
    /// Owner kind (e.g., `"ReplicaSet"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub kind: String,
    /// Owner object name.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    /// Owner UID.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub uid: String,
    /// Whether this owner is the managing controller.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub controller: bool,
}

/// Compact memory-safe summary of a Kubernetes object held in table stores.
///
/// Intentionally omits `metadata.managedFields`, full `metadata.annotations`,
/// and raw `spec` payloads so multi-cluster tables stay well below `< 500 MB` RSS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSummary {
    /// Kubernetes object UID (`metadata.uid`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub uid: String,
    /// View / resource kind.
    pub kind: ResourceKind,
    /// Object `apiVersion`.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub api_version: String,
    /// Object `metadata.name`.
    pub name: String,
    /// Optional `metadata.namespace`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Optional RFC 3339 `metadata.creationTimestamp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Compact label map (`metadata.labels`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub labels: BTreeMap<String, String>,
    /// Count of annotations only (never stores raw annotation payloads).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub annotations_count: usize,
    /// Human-readable status string (e.g., `"Running"`, `"Pending"`, `"Active"`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub status: String,
    /// Semantic severity derived from `status`.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub status_severity: StatusSeverity,
    /// Compact owner references (`metadata.ownerReferences`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub owner_refs: Vec<OwnerRefSummary>,
    /// View-specific pre-formatted column strings (or CRD printer columns).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub extra_columns: Vec<String>,
}

impl ResourceSummary {
    /// Extracts a compact [`ResourceSummary`] from a raw Kubernetes JSON object.
    ///
    /// Returns `None` if `value` is not a JSON object or lacks a non-empty `metadata.name`.
    pub fn from_k8s_json(kind: ResourceKind, value: &Value) -> Option<Self> {
        let root = value.as_object()?;
        let meta = root.get("metadata")?.as_object()?;
        let name = meta
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .to_string();

        let uid = meta
            .get("uid")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_string();

        let api_version = root
            .get("apiVersion")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(Cow::Borrowed)
            .or_else(|| kind.default_api_version())
            .map(Cow::into_owned)
            .unwrap_or_default();

        let namespace = meta
            .get("namespace")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let created_at = meta
            .get("creationTimestamp")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let mut labels = BTreeMap::new();
        if let Some(label_map) = meta.get("labels").and_then(Value::as_object) {
            for (k, v) in label_map {
                if let Some(val) = v.as_str() {
                    labels.insert(k.clone(), val.to_string());
                }
            }
        }

        let annotations_count = meta
            .get("annotations")
            .and_then(Value::as_object)
            .map_or(0, serde_json::Map::len);

        let mut owner_refs = Vec::new();
        if let Some(owners) = meta.get("ownerReferences").and_then(Value::as_array) {
            for entry in owners {
                if let Some(obj) = entry.as_object() {
                    owner_refs.push(OwnerRefSummary {
                        api_version: obj
                            .get("apiVersion")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        kind: obj
                            .get("kind")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        name: obj
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        uid: obj
                            .get("uid")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        controller: obj
                            .get("controller")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    });
                }
            }
        }

        let status = extract_status_text(root, meta);
        let status_severity = if status.eq_ignore_ascii_case("active")
            || status.eq_ignore_ascii_case("bound")
        {
            StatusSeverity::Ok
        } else {
            StatusSeverity::from(WorkloadStatusKind::from_status_str(&status))
        };

        Some(Self {
            uid,
            kind,
            api_version,
            name,
            namespace,
            created_at,
            labels,
            annotations_count,
            status,
            status_severity,
            owner_refs,
            extra_columns: Vec::new(),
        })
    }
}

fn extract_status_text(
    root: &serde_json::Map<String, Value>,
    meta: &serde_json::Map<String, Value>,
) -> String {
    if meta
        .get("deletionTimestamp")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        return "Terminating".to_string();
    }

    if let Some(status_obj) = root.get("status").and_then(Value::as_object) {
        if let Some(waiting_reason) = status_obj
            .get("containerStatuses")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find_map(|cs| {
                cs.get("state")
                    .and_then(|s| s.get("waiting"))
                    .and_then(|w| w.get("reason"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
        {
            return waiting_reason.to_string();
        }
        if let Some(phase) = status_obj
            .get("phase")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return phase.to_string();
        }
        if let Some(reason) = status_obj
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return reason.to_string();
        }
        if let Some(conditions) = status_obj.get("conditions").and_then(Value::as_array) {
            for cond in conditions.iter().rev() {
                if let Some(cond_obj) = cond.as_object()
                    && cond_obj
                        .get("status")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .is_some_and(|s| s.eq_ignore_ascii_case("true"))
                    && let Some(cond_type) = cond_obj
                        .get("type")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    return cond_type.to_string();
                }
            }
        }
    }

    String::new()
}

fn strip_single_object_metadata(obj: &mut Value) -> bool {
    let Some(meta) = obj
        .as_object_mut()
        .and_then(|map| map.get_mut("metadata"))
        .and_then(Value::as_object_mut)
    else {
        return false;
    };

    let removed_managed_fields = meta.remove(MANAGED_FIELDS_KEY).is_some();
    let removed_last_applied = meta
        .get_mut("annotations")
        .and_then(Value::as_object_mut)
        .is_some_and(|annotations| annotations.remove(LAST_APPLIED_ANNOTATION_KEY).is_some());

    removed_managed_fields || removed_last_applied
}

/// Strips `metadata.managedFields` and
/// `metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"]` in place.
///
/// Safely handles single Kubernetes objects, `*List` envelopes (`items[]`), and
/// Watch event envelopes (`object`) at bounded O(1) depth so deeply nested arbitrary
/// JSON never risks stack overflow and `ConfigMap.data` / `spec` are never mutated.
///
/// Returns `true` if at least one heavy metadata field was removed.
pub fn strip_heavy_metadata(obj: &mut Value) -> bool {
    let mut removed = strip_single_object_metadata(obj);

    if let Some(root) = obj.as_object_mut() {
        if let Some(items) = root.get_mut("items").and_then(Value::as_array_mut) {
            for item in items {
                if strip_single_object_metadata(item) {
                    removed = true;
                }
            }
        }
        if let Some(watch_obj) = root.get_mut("object")
            && strip_single_object_metadata(watch_obj)
        {
            removed = true;
        }
    }

    removed
}

/// Sidebar icon descriptor matching upstream OpenLens SVG and Material icons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SidebarIcon {
    /// Custom bundled SVG icon name (e.g., `"kube"`, `"nodes"`, `"workloads"`, `"helm"`).
    Svg(String),
    /// Material icon name (e.g., `"list"`, `"device_hub"`, `"storage"`).
    Material(String),
}

/// Metadata describing a discovered Kubernetes CustomResourceDefinition for sidebar rendering.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CrdSidebarEntry {
    /// API group (e.g., `"cert-manager.io"`).
    pub group: String,
    /// Preferred served API version (e.g., `"v1"`).
    pub version: String,
    /// Plural resource name (e.g., `"certificates"`).
    pub plural: String,
    /// PascalCase kind name (e.g., `"Certificate"`).
    pub kind: String,
    /// Whether instances are namespaced.
    pub namespaced: bool,
}

/// Node in the Cluster Sidebar hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidebarNode {
    /// Stable sidebar item ID matching upstream OpenLens (`sidebar-item-*`).
    pub id: String,
    /// Display label (exact Appendix A label or formatted CRD group/kind title).
    pub title: String,
    /// Sort order matching upstream `orderNumber`.
    pub order: i32,
    /// Optional icon (top-level categories and extension items).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<SidebarIcon>,
    /// Target route path (`None` for collapsible category groups).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// Associated built-in or dynamic [`ResourceKind`] (`None` for groups and extensions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_kind: Option<ResourceKind>,
    /// Ordered child sidebar nodes.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub children: Vec<SidebarNode>,
}

/// Formats a CRD DNS group name for narrow sidebar wrapping by inserting
/// `U+200B` (ZERO WIDTH SPACE) immediately before every `.`.
///
/// Mirrors upstream `group.replaceAll(".", "\u200b.")` while remaining idempotent
/// if a dot is already preceded by `U+200B`.
pub fn format_crd_group_title(group: &str) -> String {
    let mut out = String::with_capacity(group.len() + 8);
    let mut prev_was_zwsp = false;
    for ch in group.chars() {
        if ch == '.' && !prev_was_zwsp {
            out.push('\u{200b}');
        }
        out.push(ch);
        prev_was_zwsp = ch == '\u{200b}';
    }
    out
}

/// Splits a PascalCase / CamelCase CRD `kind` into display words matching upstream
/// `/(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/` in pure Rust.
pub fn format_crd_kind(kind: &str) -> String {
    let chars: Vec<char> = kind.chars().collect();
    let mut out = String::with_capacity(kind.len() + 8);
    for (i, &curr) in chars.iter().enumerate() {
        if i > 0 {
            let prev = chars[i - 1];
            let next = chars.get(i + 1).copied();
            let split_lower_upper = prev.is_ascii_lowercase() && curr.is_ascii_uppercase();
            let split_acronym = prev.is_ascii_uppercase()
                && curr.is_ascii_uppercase()
                && next.is_some_and(|n| n.is_ascii_lowercase());
            if split_lower_upper || split_acronym {
                out.push(' ');
            }
        }
        out.push(curr);
    }
    out
}

fn matches_rbac_key(allowed: &HashSet<String>, key: &str) -> bool {
    if allowed.contains(key) {
        return true;
    }
    if let Some((group, _)) = key.split_once('/') {
        let wildcard = format!("{group}/*");
        if allowed.contains(&wildcard) {
            return true;
        }
    }
    false
}

/// Checks whether `kind` should be visible given discovered RBAC `allowed_resources`.
///
/// - `None` indicates unrestricted / pre-discovery visibility (returns `true`).
/// - `Some(allowed)` always allows the 4 non-K8s views (`WorkloadsOverview`,
///   `PortForwarding`, `HelmCharts`, `HelmReleases`), accepts `"*"` / `"*/*"` wildcards,
///   matches primary [`ResourceKind::rbac_resource_key`] plus any [`ResourceKind::rbac_fallback_keys`]
///   and `"{group}/*"` group wildcards.
pub fn is_resource_allowed(
    kind: &ResourceKind,
    allowed_resources: Option<&HashSet<String>>,
) -> bool {
    let Some(allowed) = allowed_resources else {
        return true;
    };

    let Some(primary_key) = kind.rbac_resource_key() else {
        return true;
    };

    if allowed.contains("*") || allowed.contains("*/*") {
        return true;
    }

    if matches_rbac_key(allowed, primary_key.as_ref()) {
        return true;
    }

    for &fallback in kind.rbac_fallback_keys() {
        if matches_rbac_key(allowed, fallback) {
            return true;
        }
    }

    false
}

/// Returns the default landing route when opening a cluster frame.
///
/// Navigates to `"/overview"` when `nodes` are allowed (Cluster Overview visible),
/// otherwise falls back to always-visible `"/workloads"`.
pub fn default_cluster_start_route(allowed_resources: Option<&HashSet<String>>) -> &'static str {
    if is_resource_allowed(&ResourceKind::ClusterOverview, allowed_resources) {
        "/overview"
    } else {
        "/workloads"
    }
}

fn leaf_node(kind: ResourceKind, order: i32, icon: Option<SidebarIcon>) -> SidebarNode {
    SidebarNode {
        id: kind.sidebar_id().into_owned(),
        title: kind.display_name().into_owned(),
        order,
        icon,
        route: Some(kind.route_path().into_owned()),
        resource_kind: Some(kind),
        children: Vec::new(),
    }
}

fn build_crd_group_nodes(
    allowed_resources: Option<&HashSet<String>>,
    crds: &[CrdSidebarEntry],
) -> Vec<SidebarNode> {
    // Deduplicate by trimmed (group, plural) and sort deterministically ascending by (group, plural).
    let mut grouped: BTreeMap<&str, BTreeMap<&str, (&str, &str, bool)>> = BTreeMap::new();
    for crd in crds {
        let group = crd.group.trim();
        let version = crd.version.trim();
        let plural = crd.plural.trim();
        let kind = crd.kind.trim();
        if group.is_empty() || plural.is_empty() || kind.is_empty() {
            continue;
        }
        grouped
            .entry(group)
            .or_default()
            .entry(plural)
            .or_insert((version, kind, crd.namespaced));
    }

    let mut group_nodes = Vec::new();
    for (group_idx, (group, entries)) in grouped.into_iter().enumerate() {
        let mut child_nodes = Vec::new();
        for (leaf_idx, (plural, (version, kind, namespaced))) in entries.into_iter().enumerate() {
            let resource_kind = ResourceKind::Custom {
                group: group.to_string(),
                version: version.to_string(),
                plural: plural.to_string(),
                kind: kind.to_string(),
                namespaced,
            };
            if !is_resource_allowed(&resource_kind, allowed_resources) {
                continue;
            }
            let order = i32::try_from(leaf_idx).unwrap_or(i32::MAX);
            child_nodes.push(leaf_node(resource_kind, order, None));
        }

        if child_nodes.is_empty() {
            continue;
        }

        let order = i32::try_from(group_idx + 1).unwrap_or(i32::MAX);
        group_nodes.push(SidebarNode {
            id: format!("sidebar-item-custom-resource-group-{group}"),
            title: format_crd_group_title(group),
            order,
            icon: None,
            route: None,
            resource_kind: None,
            children: child_nodes,
        });
    }

    group_nodes
}

fn build_raw_sidebar_tree(
    allowed_resources: Option<&HashSet<String>>,
    crds: &[CrdSidebarEntry],
) -> Vec<(SidebarNode, bool)> {
    let mut top: Vec<(SidebarNode, bool)> = Vec::with_capacity(11);

    // 1. Cluster (direct leaf, order 10)
    if is_resource_allowed(&ResourceKind::ClusterOverview, allowed_resources) {
        top.push((
            leaf_node(
                ResourceKind::ClusterOverview,
                10,
                Some(SidebarIcon::Svg("kube".to_string())),
            ),
            false,
        ));
    }

    // 2. Nodes (direct leaf, order 20 — tie-breaker before Workloads)
    if is_resource_allowed(&ResourceKind::Nodes, allowed_resources) {
        top.push((
            leaf_node(
                ResourceKind::Nodes,
                20,
                Some(SidebarIcon::Svg("nodes".to_string())),
            ),
            false,
        ));
    }

    // 3. Workloads (parent group, order 20)
    let workloads_spec: &[(ResourceKind, i32)] = &[
        (ResourceKind::WorkloadsOverview, 10),
        (ResourceKind::Pods, 20),
        (ResourceKind::Deployments, 30),
        (ResourceKind::DaemonSets, 40),
        (ResourceKind::StatefulSets, 50),
        (ResourceKind::ReplicaSets, 60),
        (ResourceKind::ReplicationControllers, 61),
        (ResourceKind::Jobs, 70),
        (ResourceKind::CronJobs, 80),
    ];
    top.push((
        build_group_node(
            SIDEBAR_WORKLOADS_ID,
            "Workloads",
            20,
            SidebarIcon::Svg("workloads".to_string()),
            workloads_spec,
            allowed_resources,
        ),
        true,
    ));

    // 4. Config (parent group, order 40)
    let config_spec: &[(ResourceKind, i32)] = &[
        (ResourceKind::ConfigMaps, 10),
        (ResourceKind::Secrets, 20),
        (ResourceKind::ResourceQuotas, 30),
        (ResourceKind::LimitRanges, 40),
        (ResourceKind::HorizontalPodAutoscalers, 50),
        (ResourceKind::VerticalPodAutoscalers, 50),
        (ResourceKind::PodDisruptionBudgets, 60),
        (ResourceKind::PriorityClasses, 70),
        (ResourceKind::RuntimeClasses, 70),
        (ResourceKind::Leases, 80),
        (ResourceKind::MutatingWebhookConfigurations, 100),
        (ResourceKind::ValidatingWebhookConfigurations, 100),
    ];
    top.push((
        build_group_node(
            SIDEBAR_CONFIG_ID,
            "Config",
            40,
            SidebarIcon::Material("list".to_string()),
            config_spec,
            allowed_resources,
        ),
        true,
    ));

    // 5. Network (parent group, order 50)
    let network_spec: &[(ResourceKind, i32)] = &[
        (ResourceKind::Services, 10),
        (ResourceKind::Endpoints, 20),
        (ResourceKind::Ingresses, 30),
        (ResourceKind::IngressClasses, 31),
        (ResourceKind::NetworkPolicies, 40),
        (ResourceKind::PortForwarding, 50),
    ];
    top.push((
        build_group_node(
            SIDEBAR_NETWORK_ID,
            "Network",
            50,
            SidebarIcon::Material("device_hub".to_string()),
            network_spec,
            allowed_resources,
        ),
        true,
    ));

    // 6. Storage (parent group, order 60)
    let storage_spec: &[(ResourceKind, i32)] = &[
        (ResourceKind::PersistentVolumeClaims, 10),
        (ResourceKind::PersistentVolumes, 20),
        (ResourceKind::StorageClasses, 30),
    ];
    top.push((
        build_group_node(
            SIDEBAR_STORAGE_ID,
            "Storage",
            60,
            SidebarIcon::Material("storage".to_string()),
            storage_spec,
            allowed_resources,
        ),
        true,
    ));

    // 7. Namespaces (direct leaf, order 70)
    if is_resource_allowed(&ResourceKind::Namespaces, allowed_resources) {
        top.push((
            leaf_node(
                ResourceKind::Namespaces,
                70,
                Some(SidebarIcon::Material("layers".to_string())),
            ),
            false,
        ));
    }

    // 8. Events (direct leaf, order 80)
    if is_resource_allowed(&ResourceKind::Events, allowed_resources) {
        top.push((
            leaf_node(
                ResourceKind::Events,
                80,
                Some(SidebarIcon::Material("access_time".to_string())),
            ),
            false,
        ));
    }

    // 9. Helm (parent group, order 90)
    let helm_spec: &[(ResourceKind, i32)] = &[
        (ResourceKind::HelmCharts, 10),
        (ResourceKind::HelmReleases, 20),
    ];
    top.push((
        build_group_node(
            SIDEBAR_HELM_ID,
            "Helm",
            90,
            SidebarIcon::Svg("helm".to_string()),
            helm_spec,
            allowed_resources,
        ),
        true,
    ));

    // 10. Access Control (parent group, order 100)
    let access_spec: &[(ResourceKind, i32)] = &[
        (ResourceKind::ServiceAccounts, 10),
        (ResourceKind::ClusterRoles, 20),
        (ResourceKind::Roles, 30),
        (ResourceKind::ClusterRoleBindings, 40),
        (ResourceKind::RoleBindings, 50),
        (ResourceKind::PodSecurityPolicies, 60),
    ];
    top.push((
        build_group_node(
            SIDEBAR_ACCESS_CONTROL_ID,
            "Access Control",
            100,
            SidebarIcon::Material("security".to_string()),
            access_spec,
            allowed_resources,
        ),
        true,
    ));

    // 11. Custom Resources (parent group, order 110)
    let mut crd_children = Vec::new();
    if is_resource_allowed(&ResourceKind::CustomResourceDefinitions, allowed_resources) {
        crd_children.push(leaf_node(ResourceKind::CustomResourceDefinitions, 0, None));
    }
    crd_children.extend(build_crd_group_nodes(allowed_resources, crds));
    top.push((
        SidebarNode {
            id: SIDEBAR_CUSTOM_RESOURCES_ID.to_string(),
            title: "Custom Resources".to_string(),
            order: 110,
            icon: Some(SidebarIcon::Material("extension".to_string())),
            route: None,
            resource_kind: None,
            children: crd_children,
        },
        true,
    ));

    top
}

fn build_group_node(
    id: &str,
    title: &str,
    order: i32,
    icon: SidebarIcon,
    children_spec: &[(ResourceKind, i32)],
    allowed_resources: Option<&HashSet<String>>,
) -> SidebarNode {
    let mut children = Vec::new();
    for (kind, child_order) in children_spec {
        if is_resource_allowed(kind, allowed_resources) {
            children.push(leaf_node(kind.clone(), *child_order, None));
        }
    }
    SidebarNode {
        id: id.to_string(),
        title: title.to_string(),
        order,
        icon: Some(icon),
        route: None,
        resource_kind: None,
        children,
    }
}

/// Builds the complete Appendix A Cluster Sidebar tree with RBAC auto-hide and dynamic CRDs.
///
/// Parent categories whose children are all hidden by RBAC are automatically omitted.
pub fn build_sidebar_tree(
    allowed_resources: Option<&HashSet<String>>,
    crds: &[CrdSidebarEntry],
) -> Vec<SidebarNode> {
    build_sidebar_tree_with_extensions(allowed_resources, crds, &[])
}

/// Builds the Appendix A Cluster Sidebar tree and attaches declarative extension sidebar items.
///
/// - Extension items with blank `id`, `title`, or `route` are ignored.
/// - Built-in sidebar IDs cannot be overwritten by extension items.
/// - Items with `parent_id: None` attach at top level; items with `parent_id: Some(pid)` attach
///   to the matching built-in or extension parent node (unknown `parent_id` is safely ignored).
/// - All sibling lists are stably sorted by `order`, preserving Appendix A tie-breakers.
pub fn build_sidebar_tree_with_extensions(
    allowed_resources: Option<&HashSet<String>>,
    crds: &[CrdSidebarEntry],
    extension_items: &[ExtensionSidebarItemHook],
) -> Vec<SidebarNode> {
    let mut top = build_raw_sidebar_tree(allowed_resources, crds);

    let mut seen_ids: HashSet<String> = HashSet::new();
    // Unconditionally reserve all 43 built-in view IDs and all 7 built-in parent group IDs
    // so RBAC-hidden built-in items can never be hijacked by extension hooks.
    for kind in ALL_BUILTIN_RESOURCES {
        seen_ids.insert(kind.sidebar_id().into_owned());
    }
    for group_id in [
        SIDEBAR_WORKLOADS_ID,
        SIDEBAR_CONFIG_ID,
        SIDEBAR_NETWORK_ID,
        SIDEBAR_STORAGE_ID,
        SIDEBAR_HELM_ID,
        SIDEBAR_ACCESS_CONTROL_ID,
        SIDEBAR_CUSTOM_RESOURCES_ID,
    ] {
        seen_ids.insert(group_id.to_string());
    }
    for (node, _) in &top {
        collect_node_ids(node, &mut seen_ids);
    }

    // Pass 1: attach valid top-level extension items.
    let mut deferred_children: Vec<&ExtensionSidebarItemHook> = Vec::new();
    for hook in extension_items {
        let id = hook.id.trim();
        let title = hook.title.trim();
        let route = hook.route.trim();
        if id.is_empty() || title.is_empty() || route.is_empty() {
            continue;
        }
        let parent_id = hook
            .parent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if parent_id.is_none() {
            if !seen_ids.insert(id.to_string()) {
                continue;
            }
            top.push((
                SidebarNode {
                    id: id.to_string(),
                    title: title.to_string(),
                    order: hook.order,
                    icon: hook
                        .icon
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|m| SidebarIcon::Material(m.to_string())),
                    route: Some(route.to_string()),
                    resource_kind: None,
                    children: Vec::new(),
                },
                false,
            ));
        } else {
            deferred_children.push(hook);
        }
    }

    // Pass 2: attach valid child extension items to matching parents using a fixpoint loop
    // so arbitrarily nested extension hierarchies attach regardless of registration order,
    // while genuine orphans and cycles are dropped cleanly in bounded passes.
    let mut pending = deferred_children;
    loop {
        let mut remaining = Vec::new();
        let mut progress = false;

        for hook in pending {
            let id = hook.id.trim();
            let title = hook.title.trim();
            let route = hook.route.trim();
            let Some(parent_id) = hook
                .parent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if seen_ids.contains(id) || id == parent_id {
                continue;
            }
            let child = SidebarNode {
                id: id.to_string(),
                title: title.to_string(),
                order: hook.order,
                icon: hook
                    .icon
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|m| SidebarIcon::Material(m.to_string())),
                route: Some(route.to_string()),
                resource_kind: None,
                children: Vec::new(),
            };
            if attach_extension_child(&mut top, parent_id, child) {
                seen_ids.insert(id.to_string());
                progress = true;
            } else {
                remaining.push(hook);
            }
        }

        if !progress || remaining.is_empty() {
            break;
        }
        pending = remaining;
    }

    // Prune parent groups that have zero visible children and sort stably by `order`.
    let mut result: Vec<SidebarNode> = top
        .into_iter()
        .filter(|(node, is_group)| !*is_group || !node.children.is_empty())
        .map(|(mut node, _)| {
            sort_node_children(&mut node);
            node
        })
        .collect();

    result.sort_by_key(|n| n.order);
    result
}

fn collect_node_ids(node: &SidebarNode, ids: &mut HashSet<String>) {
    ids.insert(node.id.clone());
    for child in &node.children {
        collect_node_ids(child, ids);
    }
}

fn attach_extension_child(
    nodes: &mut [(SidebarNode, bool)],
    parent_id: &str,
    child: SidebarNode,
) -> bool {
    for (node, _) in nodes.iter_mut() {
        if node.id == parent_id {
            node.children.push(child);
            return true;
        }
        if attach_extension_child_in_vec(&mut node.children, parent_id, &child) {
            return true;
        }
    }
    false
}

fn attach_extension_child_in_vec(
    nodes: &mut [SidebarNode],
    parent_id: &str,
    child: &SidebarNode,
) -> bool {
    for node in nodes.iter_mut() {
        if node.id == parent_id {
            node.children.push(child.clone());
            return true;
        }
        if attach_extension_child_in_vec(&mut node.children, parent_id, child) {
            return true;
        }
    }
    false
}

fn sort_node_children(node: &mut SidebarNode) {
    node.children.sort_by_key(|c| c.order);
    for child in &mut node.children {
        sort_node_children(child);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::LensTheme;
    use serde_json::json;

    #[test]
    fn all_43_builtin_views_and_50_project_labels_match_verbatim() {
        const {
            assert!(ALL_BUILTIN_RESOURCES.len() == BUILTIN_RESOURCE_COUNT);
            assert!(BUILTIN_RESOURCE_COUNT == 43);
        }

        let tree = build_sidebar_tree(None, &[]);
        assert_eq!(tree.len(), 11);

        // Flatten every visible node label in pre-order traversal.
        let mut labels = Vec::new();
        let mut leaf_kinds = Vec::new();
        for top in &tree {
            labels.push(top.title.clone());
            if let Some(kind) = &top.resource_kind {
                leaf_kinds.push(kind.clone());
            }
            for child in &top.children {
                labels.push(child.title.clone());
                if let Some(kind) = &child.resource_kind {
                    leaf_kinds.push(kind.clone());
                }
            }
        }

        // Exact 50 labels from PROJECT.md:176 in exact Appendix A order.
        let expected_50 = vec![
            "Cluster",
            "Nodes",
            "Workloads",
            "Overview",
            "Pods",
            "Deployments",
            "Daemon Sets",
            "Stateful Sets",
            "Replica Sets",
            "Replication Controllers",
            "Jobs",
            "Cron Jobs",
            "Config",
            "Config Maps",
            "Secrets",
            "Resource Quotas",
            "Limit Ranges",
            "Horizontal Pod Autoscalers",
            "Vertical Pod Autoscalers",
            "Pod Disruption Budgets",
            "Priority Classes",
            "Runtime Classes",
            "Leases",
            "Mutating Webhook Configs",
            "Validating Webhook Configs",
            "Network",
            "Services",
            "Endpoints",
            "Ingresses",
            "Ingress Classes",
            "Network Policies",
            "Port Forwarding",
            "Storage",
            "Persistent Volume Claims",
            "Persistent Volumes",
            "Storage Classes",
            "Namespaces",
            "Events",
            "Helm",
            "Charts",
            "Releases",
            "Access Control",
            "Service Accounts",
            "Cluster Roles",
            "Roles",
            "Cluster Role Bindings",
            "Role Bindings",
            "Pod Security Policies",
            "Custom Resources",
            "Definitions",
        ];
        assert_eq!(labels.len(), 50);
        assert_eq!(labels, expected_50);
        assert_eq!(leaf_kinds.len(), 43);
        assert_eq!(leaf_kinds.as_slice(), ResourceKind::all_builtins());

        // Every route path is unique, starts with '/', and round-trips via from_route_path.
        let mut seen_routes = HashSet::new();
        let mut seen_ids = HashSet::new();
        for kind in ResourceKind::all_builtins() {
            let route = kind.route_path();
            assert!(route.starts_with('/'), "route missing leading '/': {route}");
            assert!(seen_routes.insert(route.clone()), "duplicate route: {route}");
            assert!(
                seen_ids.insert(kind.sidebar_id().into_owned()),
                "duplicate sidebar_id: {}",
                kind.sidebar_id()
            );
            assert_eq!(ResourceKind::from_route_path(&route), Some(kind.clone()));
            assert_eq!(
                ResourceKind::from_route_path(&format!("{route}/")),
                Some(kind.clone())
            );
        }

        // Verify parameterized subpath resolution and verbatim upstream tableIds.
        assert_eq!(
            ResourceKind::from_route_path("/helm/charts/bitnami/nginx"),
            Some(ResourceKind::HelmCharts)
        );
        assert_eq!(
            ResourceKind::from_route_path("/helm/releases/default/my-rel"),
            Some(ResourceKind::HelmReleases)
        );
        assert_eq!(
            ResourceKind::from_route_path("/port-forwards/8080"),
            Some(ResourceKind::PortForwarding)
        );
        assert_eq!(ResourceKind::Pods.table_id(), "workloads_pods");
        assert_eq!(
            ResourceKind::PodDisruptionBudgets.table_id(),
            "configuration_distribution_budgets"
        );
        assert_eq!(
            ResourceKind::IngressClasses.table_id(),
            "network_ingress_classess"
        );
        assert_eq!(
            ResourceKind::MutatingWebhookConfigurations.table_id(),
            "config_mutating_webhook_configurations"
        );
        assert_eq!(
            ResourceKind::ValidatingWebhookConfigurations.table_id(),
            "config_validating_webhook_configurations"
        );
        assert_eq!(ResourceKind::CustomResourceDefinitions.table_id(), "crd");
    }

    #[test]
    fn rbac_auto_hide_always_visible_views_fallbacks_and_start_route() {
        // Empty RBAC set: ONLY the 4 always-visible views across 3 top-level groups remain!
        let empty: HashSet<String> = HashSet::new();
        let tree = build_sidebar_tree(Some(&empty), &[]);
        let top_titles: Vec<&str> = tree.iter().map(|n| n.title.as_str()).collect();
        assert_eq!(top_titles, vec!["Workloads", "Network", "Helm"]);
        assert_eq!(
            tree[0].children.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(),
            vec!["Overview"]
        );
        assert_eq!(
            tree[1].children.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(),
            vec!["Port Forwarding"]
        );
        assert_eq!(
            tree[2].children.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(),
            vec!["Charts", "Releases"]
        );
        assert_eq!(default_cluster_start_route(Some(&empty)), "/workloads");
        assert_eq!(default_cluster_start_route(None), "/overview");

        // Fallback RBAC key `extensions/ingresses` enables Ingresses.
        let mut subset = HashSet::new();
        subset.insert("extensions/ingresses".to_string());
        subset.insert("nodes".to_string());
        subset.insert("apps/*".to_string());
        assert_eq!(default_cluster_start_route(Some(&subset)), "/overview");
        assert!(is_resource_allowed(&ResourceKind::Ingresses, Some(&subset)));
        assert!(is_resource_allowed(&ResourceKind::Deployments, Some(&subset)));
        assert!(is_resource_allowed(&ResourceKind::DaemonSets, Some(&subset)));
        assert!(!is_resource_allowed(&ResourceKind::Pods, Some(&subset)));
        assert!(!is_resource_allowed(&ResourceKind::Secrets, Some(&subset)));

        // Wildcard '*' allows everything.
        let mut wild = HashSet::new();
        wild.insert("*".to_string());
        assert_eq!(build_sidebar_tree(Some(&wild), &[]).len(), 11);
    }

    #[test]
    fn crd_group_u200b_wrapping_kind_splitting_dedup_and_rbac_hiding() {
        assert_eq!(format_crd_group_title(""), "");
        assert_eq!(format_crd_group_title("single"), "single");
        assert_eq!(
            format_crd_group_title("cert-manager.io"),
            "cert-manager\u{200b}.io"
        );
        assert_eq!(
            format_crd_group_title("a.b.c.d"),
            "a\u{200b}.b\u{200b}.c\u{200b}.d"
        );
        assert_eq!(format_crd_group_title(".lead."), "\u{200b}.lead\u{200b}.");
        assert_eq!(format_crd_group_title("a..b"), "a\u{200b}.\u{200b}.b");
        // Idempotent on already-broken strings.
        assert_eq!(
            format_crd_group_title("cert-manager\u{200b}.io"),
            "cert-manager\u{200b}.io"
        );

        assert_eq!(format_crd_kind("Widget"), "Widget");
        assert_eq!(format_crd_kind("PodMonitor"), "Pod Monitor");
        assert_eq!(format_crd_kind("CertificateRequest"), "Certificate Request");
        assert_eq!(format_crd_kind("HTTPProxy"), "HTTP Proxy");
        assert_eq!(format_crd_kind("APIService"), "API Service");
        assert_eq!(format_crd_kind("IngressRouteTCP"), "Ingress Route TCP");
        assert_eq!(format_crd_kind("MyCRDResource"), "My CRD Resource");
        assert_eq!(format_crd_kind("CRD"), "CRD");
        assert_eq!(format_crd_kind(""), "");

        let crds = vec![
            CrdSidebarEntry {
                group: "traefik.containo.us".to_string(),
                version: "v1alpha1".to_string(),
                plural: "ingressroutes".to_string(),
                kind: "IngressRouteTCP".to_string(),
                namespaced: true,
            },
            CrdSidebarEntry {
                group: "cert-manager.io".to_string(),
                version: "v1".to_string(),
                plural: "certificates".to_string(),
                kind: "Certificate".to_string(),
                namespaced: true,
            },
            // Duplicate (group, plural) must be deduplicated.
            CrdSidebarEntry {
                group: "cert-manager.io".to_string(),
                version: "v1".to_string(),
                plural: "certificates".to_string(),
                kind: "Certificate".to_string(),
                namespaced: true,
            },
            CrdSidebarEntry {
                group: "cert-manager.io".to_string(),
                version: "v1".to_string(),
                plural: "certificaterequests".to_string(),
                kind: "CertificateRequest".to_string(),
                namespaced: true,
            },
        ];

        // Full tree: Definitions (order 0), then cert-manager.io (order 1), then traefik (order 2).
        let tree = build_sidebar_tree(None, &crds);
        let cr_node = tree
            .iter()
            .find(|n| n.id == SIDEBAR_CUSTOM_RESOURCES_ID)
            .expect("Custom Resources node must exist");
        assert_eq!(cr_node.children.len(), 3);
        assert_eq!(cr_node.children[0].title, "Definitions");
        assert_eq!(cr_node.children[0].order, 0);
        assert_eq!(cr_node.children[1].title, "cert-manager\u{200b}.io");
        assert_eq!(cr_node.children[1].order, 1);
        assert_eq!(
            cr_node.children[1]
                .children
                .iter()
                .map(|c| (c.title.as_str(), c.route.as_deref()))
                .collect::<Vec<_>>(),
            vec![
                (
                    "Certificate Request",
                    Some("/crd/cert-manager.io/certificaterequests")
                ),
                ("Certificate", Some("/crd/cert-manager.io/certificates")),
            ]
        );
        assert_eq!(cr_node.children[2].title, "traefik\u{200b}.containo\u{200b}.us");
        assert_eq!(cr_node.children[2].children[0].title, "Ingress Route TCP");

        // RBAC denies Definitions and traefik, allows only cert-manager.io/certificates:
        // Custom Resources stays visible with ONLY cert-manager.io -> Certificate.
        let mut allowed = HashSet::new();
        allowed.insert("cert-manager.io/certificates".to_string());
        // Ensure cross-group plural does NOT leak to traefik.
        allowed.insert("other.io/ingressroutes".to_string());
        let restricted = build_sidebar_tree(Some(&allowed), &crds);
        let cr_restricted = restricted
            .iter()
            .find(|n| n.id == SIDEBAR_CUSTOM_RESOURCES_ID)
            .expect("Custom Resources remains visible when a CRD is allowed");
        assert_eq!(cr_restricted.children.len(), 1);
        assert_eq!(cr_restricted.children[0].title, "cert-manager\u{200b}.io");
        assert_eq!(cr_restricted.children[0].children.len(), 1);
        assert_eq!(cr_restricted.children[0].children[0].title, "Certificate");
    }

    #[test]
    fn extension_sidebar_items_attach_and_ignore_invalid_hooks() {
        let hooks = vec![
            // Blank ID -> ignored
            ExtensionSidebarItemHook {
                id: "   ".to_string(),
                parent_id: None,
                title: "Bad".to_string(),
                route: "/bad".to_string(),
                order: 1,
                icon: None,
            },
            // Attempt to shadow built-in -> ignored
            ExtensionSidebarItemHook {
                id: SIDEBAR_NODES_ID.to_string(),
                parent_id: None,
                title: "Shadow".to_string(),
                route: "/shadow".to_string(),
                order: 1,
                icon: None,
            },
            // Valid top-level extension item
            ExtensionSidebarItemHook {
                id: "ext-security".to_string(),
                parent_id: None,
                title: "Security Scan".to_string(),
                route: "/ext/security".to_string(),
                order: 95,
                icon: Some("shield".to_string()),
            },
            // Valid child attached to Config
            ExtensionSidebarItemHook {
                id: "ext-config-audit".to_string(),
                parent_id: Some(SIDEBAR_CONFIG_ID.to_string()),
                title: "Config Audit".to_string(),
                route: "/ext/config-audit".to_string(),
                order: 15,
                icon: None,
            },
            // Unknown parent -> safely ignored
            ExtensionSidebarItemHook {
                id: "ext-orphan".to_string(),
                parent_id: Some("does-not-exist".to_string()),
                title: "Orphan".to_string(),
                route: "/ext/orphan".to_string(),
                order: 10,
                icon: None,
            },
        ];

        let tree = build_sidebar_tree_with_extensions(None, &[], &hooks);
        let top_ids: Vec<&str> = tree.iter().map(|n| n.id.as_str()).collect();
        let helm_pos = top_ids.iter().position(|&id| id == SIDEBAR_HELM_ID).unwrap();
        let ext_pos = top_ids.iter().position(|&id| id == "ext-security").unwrap();
        let access_pos = top_ids
            .iter()
            .position(|&id| id == SIDEBAR_ACCESS_CONTROL_ID)
            .unwrap();
        assert!(helm_pos < ext_pos && ext_pos < access_pos);
        assert!(!top_ids.contains(&"ext-orphan"));

        let config = tree.iter().find(|n| n.id == SIDEBAR_CONFIG_ID).unwrap();
        assert_eq!(config.children[0].title, "Config Maps");
        assert_eq!(config.children[1].title, "Config Audit");
        assert_eq!(config.children[2].title, "Secrets");
    }

    #[test]
    fn strip_heavy_metadata_and_compact_resource_summary() {
        let mut pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "uid": "pod-uid-1",
                "name": "nginx-0",
                "namespace": "default",
                "creationTimestamp": "2026-12-25T10:00:00Z",
                "labels": { "app": "nginx" },
                "managedFields": [{"manager": "kube-controller-manager", "fieldsV1": {"heavy": true}}],
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "{\"huge\":\"payload\"}",
                    "example.com/keep": "yes"
                },
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "nginx-rs",
                    "uid": "rs-uid-1",
                    "controller": true
                }]
            },
            "status": {
                "phase": "Running"
            }
        });

        assert!(strip_heavy_metadata(&mut pod));
        assert!(pod["metadata"].get("managedFields").is_none());
        assert!(
            pod["metadata"]["annotations"]
                .get(LAST_APPLIED_ANNOTATION_KEY)
                .is_none()
        );
        assert_eq!(pod["metadata"]["annotations"]["example.com/keep"], "yes");
        // Second call is a no-op returning false.
        assert!(!strip_heavy_metadata(&mut pod));

        let summary = ResourceSummary::from_k8s_json(ResourceKind::Pods, &pod)
            .expect("valid pod summary");
        assert_eq!(summary.uid, "pod-uid-1");
        assert_eq!(summary.name, "nginx-0");
        assert_eq!(summary.namespace.as_deref(), Some("default"));
        assert_eq!(summary.annotations_count, 1);
        assert_eq!(summary.status, "Running");
        assert_eq!(summary.status_severity, StatusSeverity::Ok);
        assert_eq!(summary.owner_refs.len(), 1);
        assert!(summary.owner_refs[0].controller);

        let dark = LensTheme::dark();
        assert_eq!(
            StatusSeverity::Error.color(&dark.ui),
            dark.ui.color_error
        );
        assert_eq!(
            StatusSeverity::from(WorkloadStatusKind::CrashLoopBackOff),
            StatusSeverity::Error
        );

        // List & Watch envelopes stripped at O(1) depth; ConfigMap.data untouched!
        let mut list = json!({
            "kind": "ConfigMapList",
            "items": [{
                "metadata": {
                    "name": "cm1",
                    "managedFields": [1, 2, 3]
                },
                "data": {
                    "metadata": { "managedFields": "do-not-touch" }
                }
            }]
        });
        assert!(strip_heavy_metadata(&mut list));
        assert!(list["items"][0]["metadata"].get("managedFields").is_none());
        assert_eq!(
            list["items"][0]["data"]["metadata"]["managedFields"],
            "do-not-touch"
        );

        let mut watch = json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "name": "p1",
                    "managedFields": []
                }
            }
        });
        assert!(strip_heavy_metadata(&mut watch));
        assert!(watch["object"]["metadata"].get("managedFields").is_none());

        // Malformed / non-object JSON is a safe no-op.
        let mut primitive = json!(42);
        assert!(!strip_heavy_metadata(&mut primitive));
        assert!(ResourceSummary::from_k8s_json(ResourceKind::Pods, &primitive).is_none());
    }

    #[test]
    fn custom_default_api_version_and_whitespace_trimming_in_summary_and_crds() {
        let cert_kind = ResourceKind::Custom {
            group: "cert-manager.io".to_string(),
            version: "v1".to_string(),
            plural: "certificates".to_string(),
            kind: "Certificate".to_string(),
            namespaced: true,
        };
        assert_eq!(
            cert_kind.default_api_version().as_deref(),
            Some("cert-manager.io/v1")
        );

        let core_custom = ResourceKind::Custom {
            group: String::new(),
            version: "v1".to_string(),
            plural: "widgets".to_string(),
            kind: "Widget".to_string(),
            namespaced: true,
        };
        assert_eq!(core_custom.default_api_version().as_deref(), Some("v1"));

        let prefixed_custom = ResourceKind::Custom {
            group: "cert-manager.io".to_string(),
            version: "cert-manager.io/v1".to_string(),
            plural: "certificates".to_string(),
            kind: "Certificate".to_string(),
            namespaced: true,
        };
        assert_eq!(
            prefixed_custom.default_api_version().as_deref(),
            Some("cert-manager.io/v1")
        );

        let blank_ver_custom = ResourceKind::Custom {
            group: "cert-manager.io".to_string(),
            version: "   ".to_string(),
            plural: "certificates".to_string(),
            kind: "Certificate".to_string(),
            namespaced: true,
        };
        assert_eq!(blank_ver_custom.default_api_version(), None);

        // K8s *List item omitting `apiVersion` falls back to `"cert-manager.io/v1"`.
        let list_item = json!({
            "metadata": {
                "uid": "  uid-42  ",
                "name": "  tls-cert  ",
                "deletionTimestamp": "   "
            },
            "status": {
                "phase": "  Running  "
            }
        });
        let summary = ResourceSummary::from_k8s_json(cert_kind.clone(), &list_item)
            .expect("valid CRD list item");
        assert_eq!(summary.api_version, "cert-manager.io/v1");
        assert_eq!(summary.uid, "uid-42");
        assert_eq!(summary.name, "tls-cert");
        assert_eq!(summary.status, "Running");
        assert_eq!(summary.status_severity, StatusSeverity::Ok);

        // Blank `apiVersion: "   "` also falls back to `default_api_version()`.
        let blank_api_item = json!({
            "apiVersion": "   ",
            "metadata": { "name": "tls-cert-2" },
            "status": {
                "conditions": [{ "type": "  Ready  ", "status": " True " }]
            }
        });
        let summary2 = ResourceSummary::from_k8s_json(cert_kind, &blank_api_item)
            .expect("valid CRD item with blank apiVersion");
        assert_eq!(summary2.api_version, "cert-manager.io/v1");
        assert_eq!(summary2.status, "Ready");
        assert_eq!(summary2.status_severity, StatusSeverity::Ok);

        // Space-padded CRD entries deduplicate cleanly with trimmed IDs, routes, and RBAC keys.
        let padded_crds = vec![
            CrdSidebarEntry {
                group: " cert-manager.io ".to_string(),
                version: " v1 ".to_string(),
                plural: " certificates ".to_string(),
                kind: " Certificate ".to_string(),
                namespaced: true,
            },
            CrdSidebarEntry {
                group: "cert-manager.io".to_string(),
                version: "v1".to_string(),
                plural: "certificates".to_string(),
                kind: "Certificate".to_string(),
                namespaced: true,
            },
        ];
        let tree = build_sidebar_tree(None, &padded_crds);
        let cr = tree
            .iter()
            .find(|n| n.id == SIDEBAR_CUSTOM_RESOURCES_ID)
            .unwrap();
        assert_eq!(cr.children.len(), 2); // Definitions + 1 deduplicated cert-manager.io group
        let group_node = &cr.children[1];
        assert_eq!(group_node.id, "sidebar-item-custom-resource-group-cert-manager.io");
        assert_eq!(group_node.children.len(), 1);
        assert_eq!(
            group_node.children[0].route.as_deref(),
            Some("/crd/cert-manager.io/certificates")
        );
        assert_eq!(
            group_node.children[0]
                .resource_kind
                .as_ref()
                .and_then(|k| k.default_api_version())
                .as_deref(),
            Some("cert-manager.io/v1")
        );
    }

    #[test]
    fn rbac_hidden_builtin_sidebar_ids_cannot_be_hijacked_by_extensions() {
        let empty = HashSet::new();

        // Attempt to hijack every single one of the 43 built-in view IDs and 7 parent group IDs
        // under an empty RBAC set (where all 39 RBAC-gated views are hidden).
        let mut hijack_hooks: Vec<ExtensionSidebarItemHook> = Vec::new();
        for kind in ALL_BUILTIN_RESOURCES {
            hijack_hooks.push(ExtensionSidebarItemHook {
                id: kind.sidebar_id().into_owned(),
                parent_id: None,
                title: "HIJACKED_TOP".to_string(),
                route: "/hijacked".to_string(),
                order: 1,
                icon: None,
            });
            hijack_hooks.push(ExtensionSidebarItemHook {
                id: kind.sidebar_id().into_owned(),
                parent_id: Some(SIDEBAR_WORKLOADS_ID.to_string()),
                title: "HIJACKED_CHILD".to_string(),
                route: "/hijacked-child".to_string(),
                order: 1,
                icon: None,
            });
        }
        for group_id in [
            SIDEBAR_WORKLOADS_ID,
            SIDEBAR_CONFIG_ID,
            SIDEBAR_NETWORK_ID,
            SIDEBAR_STORAGE_ID,
            SIDEBAR_HELM_ID,
            SIDEBAR_ACCESS_CONTROL_ID,
            SIDEBAR_CUSTOM_RESOURCES_ID,
        ] {
            hijack_hooks.push(ExtensionSidebarItemHook {
                id: group_id.to_string(),
                parent_id: None,
                title: "HIJACKED_GROUP".to_string(),
                route: "/hijacked-group".to_string(),
                order: 1,
                icon: None,
            });
        }

        let tree = build_sidebar_tree_with_extensions(Some(&empty), &[], &hijack_hooks);
        let baseline = build_sidebar_tree(Some(&empty), &[]);
        assert_eq!(tree, baseline);
    }

    #[test]
    fn nested_extension_sidebar_children_attach_out_of_order_and_drop_orphans_and_cycles() {
        let hooks = vec![
            // Grandchild registered BEFORE child, child BEFORE root.
            ExtensionSidebarItemHook {
                id: "ext-grandchild".to_string(),
                parent_id: Some("ext-child".to_string()),
                title: "Grandchild".to_string(),
                route: "/gc".to_string(),
                order: 10,
                icon: None,
            },
            ExtensionSidebarItemHook {
                id: "ext-child".to_string(),
                parent_id: Some("ext-root".to_string()),
                title: "Child".to_string(),
                route: "/c".to_string(),
                order: 10,
                icon: None,
            },
            ExtensionSidebarItemHook {
                id: "ext-root".to_string(),
                parent_id: None,
                title: "Root".to_string(),
                route: "/r".to_string(),
                order: 200,
                icon: None,
            },
            // Genuine orphan
            ExtensionSidebarItemHook {
                id: "ext-orphan".to_string(),
                parent_id: Some("missing-parent".to_string()),
                title: "Orphan".to_string(),
                route: "/orphan".to_string(),
                order: 1,
                icon: None,
            },
            // Self-cycle and 2-node cycle
            ExtensionSidebarItemHook {
                id: "ext-self".to_string(),
                parent_id: Some("ext-self".to_string()),
                title: "Self".to_string(),
                route: "/self".to_string(),
                order: 1,
                icon: None,
            },
            ExtensionSidebarItemHook {
                id: "ext-cyc-a".to_string(),
                parent_id: Some("ext-cyc-b".to_string()),
                title: "CycA".to_string(),
                route: "/a".to_string(),
                order: 1,
                icon: None,
            },
            ExtensionSidebarItemHook {
                id: "ext-cyc-b".to_string(),
                parent_id: Some("ext-cyc-a".to_string()),
                title: "CycB".to_string(),
                route: "/b".to_string(),
                order: 1,
                icon: None,
            },
        ];

        let tree = build_sidebar_tree_with_extensions(None, &[], &hooks);
        let root = tree
            .iter()
            .find(|n| n.id == "ext-root")
            .expect("ext-root must attach");
        assert_eq!(root.children.len(), 1);
        assert_eq!(root.children[0].id, "ext-child");
        assert_eq!(root.children[0].children.len(), 1);
        assert_eq!(root.children[0].children[0].id, "ext-grandchild");

        let mut all_ids = HashSet::new();
        for node in &tree {
            collect_node_ids(node, &mut all_ids);
        }
        assert!(!all_ids.contains("ext-orphan"));
        assert!(!all_ids.contains("ext-self"));
        assert!(!all_ids.contains("ext-cyc-a"));
        assert!(!all_ids.contains("ext-cyc-b"));
    }

    #[test]
    fn ingress_classes_does_not_use_extensions_rbac_fallback() {
        let mut ext_wild = HashSet::new();
        ext_wild.insert("extensions/*".to_string());
        assert!(is_resource_allowed(&ResourceKind::Ingresses, Some(&ext_wild)));
        assert!(!is_resource_allowed(
            &ResourceKind::IngressClasses,
            Some(&ext_wild)
        ));

        let mut ext_ic = HashSet::new();
        ext_ic.insert("extensions/ingressclasses".to_string());
        assert!(!is_resource_allowed(
            &ResourceKind::IngressClasses,
            Some(&ext_ic)
        ));

        let mut net_ic = HashSet::new();
        net_ic.insert("networking.k8s.io/ingressclasses".to_string());
        assert!(is_resource_allowed(
            &ResourceKind::IngressClasses,
            Some(&net_ic)
        ));
    }
}
