//! Built-in 21 OpenLens Create-Resource YAML templates, hardened multi-document
//! Kubernetes YAML validation (`serde-saphyr 2.2`), and secure user/extension
//! template directory loading.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use directories::BaseDirs;
use serde::{Deserialize, Serialize, de};
use serde_json::Value;
use thiserror::Error;

use crate::extensions::ExtensionYamlTemplateHook;
use crate::persistence::TEMPLATES_DIR_NAME;

/// Exact number of built-in OpenLens Create-Resource YAML templates.
pub const BUILTIN_TEMPLATE_COUNT: usize = 21;

/// Group label for built-in OpenLens templates (verbatim from upstream `lens-templates.injectable.ts`).
pub const BUILTIN_TEMPLATE_GROUP: &str = "lens";

/// Group label for root-level user templates directly inside `~/.k8slens/templates/`.
pub const UNGROUPED_TEMPLATE_GROUP: &str = "ungrouped";

/// Default group label for extension templates that omit a group name.
pub const DEFAULT_EXTENSION_TEMPLATE_GROUP: &str = "extensions";

/// Hard upper bound on a single YAML template file or manifest string (`2 MiB`).
pub const MAX_TEMPLATE_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Hard cumulative byte ceiling when loading user templates from disk (`32 MiB`).
pub const MAX_TEMPLATE_TOTAL_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum number of user template files loaded across all directories (`1,024`).
pub const MAX_TEMPLATE_FILES: usize = 1_024;

/// Maximum directory recursion depth when scanning user template directories (`16`).
pub const MAX_TEMPLATE_DIR_DEPTH: usize = 16;

/// Provenance of a [`YamlTemplate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TemplateSource {
    /// One of the 21 bundled OpenLens templates.
    Builtin,
    /// Loaded from `~/.k8slens/templates` or `<config_dir>/templates`.
    User,
    /// Contributed by an enabled native extension (`ExtensionYamlTemplateHook`).
    Extension,
}

/// Single Kubernetes Create-Resource YAML template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YamlTemplate {
    /// Stable template identifier.
    pub id: String,
    /// Display name shown in the Create Resource template picker.
    pub name: String,
    /// Source file name (e.g., `"DeamonSet.yaml"` for built-in `DaemonSet`).
    pub file_name: String,
    /// Primary Kubernetes `kind`, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Group label (`"lens"`, `"ungrouped"`, relative subdir path, or extension group).
    pub group: String,
    /// Template provenance.
    pub source: TemplateSource,
    /// Raw UTF-8 YAML/JSON template content.
    pub content: String,
}

/// Grouped list of templates rendered in the Create Resource dropdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateGroup {
    /// Group display heading.
    pub label: String,
    /// Provenance of templates in this group.
    pub source: TemplateSource,
    /// Deterministically sorted templates belonging to this group.
    pub templates: Vec<YamlTemplate>,
}

/// Validated Kubernetes manifest document extracted from a multi-document YAML string.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedK8sDocument {
    /// Non-empty `apiVersion` field.
    pub api_version: String,
    /// Non-empty `kind` field.
    pub kind: String,
    /// Optional `metadata.name`.
    pub name: Option<String>,
    /// Optional `metadata.namespace`.
    pub namespace: Option<String>,
    /// Full deserialized JSON representation of the document.
    pub value: Value,
}

/// Error returned when parsing or validating a Kubernetes YAML manifest.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TemplateError {
    /// Manifest exceeded [`MAX_TEMPLATE_FILE_BYTES`].
    #[error("YAML manifest size ({bytes} bytes) exceeds maximum limit ({max_bytes} bytes)")]
    InputTooLarge {
        /// Actual input byte length.
        bytes: usize,
        /// Configured ceiling in bytes.
        max_bytes: usize,
    },
    /// Manifest contained no non-empty YAML documents.
    #[error("YAML manifest contains no Kubernetes documents")]
    EmptyManifest,
    /// YAML syntax, duplicate key, non-finite float, or resource budget violation.
    #[error("YAML parse error: {0}")]
    YamlParse(String),
    /// A YAML document's root value was a scalar or sequence rather than a mapping/object.
    #[error("document #{doc_index} must be a YAML mapping/object")]
    NonMappingDocument {
        /// 0-based index among non-empty documents.
        doc_index: usize,
    },
    /// Required Kubernetes top-level field (`apiVersion`, `kind`, or `metadata`) was absent.
    #[error("document #{doc_index} is missing required field '{field}'")]
    MissingField {
        /// 0-based index among non-empty documents.
        doc_index: usize,
        /// Missing field name.
        field: &'static str,
    },
    /// A Kubernetes structural field had an invalid type or empty value.
    #[error("document #{doc_index} has invalid field '{field}': {detail}")]
    InvalidField {
        /// 0-based index among non-empty documents.
        doc_index: usize,
        /// Field name.
        field: &'static str,
        /// Human-readable validation reason.
        detail: String,
    },
}

struct BuiltinSpec {
    name: &'static str,
    file_name: &'static str,
    kind: &'static str,
    content: &'static str,
}

// All 21 built-in OpenLens YAML templates verbatim from upstream
// `packages/resource-templates/templates/create-resource/` @ f1a960fd785b62a118acd8b1525d879f39917e21.
const TEMPLATE_CLUSTER_ROLE: &str = "\
kind: ClusterRole
apiVersion: rbac.authorization.k8s.io/v1
metadata:
  name: read-all-clusterrole
rules:
  - nonResourceURLs:
      - /metrics
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - \"\"
    resources:
      - bindings
      - componentstatuses
      - configmaps
      - endpoints
      - events
      - limitranges
      - namespaces
      - namespaces/finalize
      - namespaces/status
      - nodes
      - nodes/proxy
      - nodes/status
      - persistentvolumeclaims
      - persistentvolumeclaims/status
      - persistentvolumes
      - persistentvolumes/status
      - pods
      - pods/attach
      - pods/binding
      - pods/eviction
      - pods/exec
      - pods/log
      - pods/proxy
      - pods/status
      - podtemplates
      - replicationcontrollers
      - replicationcontrollers/scale
      - replicationcontrollers/status
      - resourcequotas
      - resourcequotas/status
      - serviceaccounts
      - services
      - services/proxy
      - services/status
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - apps
    resources:
      - controllerrevisions
      - daemonsets
      - daemonsets/status
      - deployments
      - deployments/scale
      - deployments/status
      - replicasets
      - replicasets/scale
      - replicasets/status
      - statefulsets
      - statefulsets/scale
      - statefulsets/status
    verbs:
      - list
      - get
      - watch
  - apiGroups:
      - batch
    resources:
      - jobs
      - jobs/status
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - autoscaling
    resources:
      - horizontalpodautoscalers
      - horizontalpodautoscalers/status
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - autoscaling.k8s.io
    resources:
      - verticalpodautoscalers
      - verticalpodautoscalers/status
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - storage.k8s.io
    resources:
      - csidrivers
      - csinodes
      - storageclasses
      - volumeattachments
      - volumeattachments/status
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - networking.k8s.io
    resources:
      - networkpolicies
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - scheduling.k8s.io
    resources:
      - priorityclasses
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - node.k8s.io
    resources:
      - runtimeclasses
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - extensions
    resources:
      - ingresses
      - ingresses/status
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - events.k8s.io
    resources:
      - events
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - apiextensions.k8s.io
    resources:
      - customresourcedefinitions
      - customresourcedefinitions/status
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - apiregistration.k8s.io
    resources:
      - apiservices
      - apiservices/status
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - discovery.k8s.io
    resources:
      - endpointslices
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - metrics.k8s.io
    resources:
      - pods
      - nodes
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - policy
    resources:
      - poddisruptionbudgets
      - poddisruptionbudgets/status
      - podsecuritypolicies
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - rbac.authorization.k8s.io
    resources:
      - clusterrolebindings
      - clusterroles
      - rolebindings
      - roles
    verbs:
      - get
      - list
      - watch
  - apiGroups:
      - scheduling.k8s.io
    resources:
      - priorityclass
    verbs:
      - get
      - list
      - watch
";

const TEMPLATE_CLUSTER_ROLE_BINDING: &str = "\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: developer-read-all
subjects:
- kind: ServiceAccount
  name: developer
  namespace: default
roleRef:
  kind: ClusterRole
  name: read-all-clusterrole
  apiGroup: rbac.authorization.k8s.io
";

// Preserves exact 3 trailing spaces on line 17 (`allow.textmode=true   `) verbatim from upstream.
const TEMPLATE_CONFIG_MAP: &str = concat!(
    "apiVersion: v1\n",
    "kind: ConfigMap\n",
    "metadata:\n",
    "  name: game-demo\n",
    "data:\n",
    "  # property-like keys; each key maps to a simple value\n",
    "  player_initial_lives: \"3\"\n",
    "  ui_properties_file_name: \"user-interface.properties\"\n",
    "\n",
    "  # file-like keys\n",
    "  game.properties: |\n",
    "    enemy.types=aliens,monsters\n",
    "    player.maximum-lives=5\n",
    "  user-interface.properties: |\n",
    "    color.good=purple\n",
    "    color.bad=yellow\n",
    "    allow.textmode=true   \n",
);

const TEMPLATE_CRON_JOB: &str = "\
apiVersion: batch/v1beta1
kind: CronJob
metadata:
  name: hello
spec:
  schedule: \"*/1 * * * *\"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
          - name: hello
            image: busybox
            imagePullPolicy: IfNotPresent
            command:
            - /bin/sh
            - -c
            - date; echo Hello from the Kubernetes cluster
          restartPolicy: OnFailure
";

const TEMPLATE_DAEMON_SET: &str = "\
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: fluentd-elasticsearch
  namespace: kube-system
  labels:
    k8s-app: fluentd-logging
spec:
  selector:
    matchLabels:
      name: fluentd-elasticsearch
  template:
    metadata:
      labels:
        name: fluentd-elasticsearch
    spec:
      tolerations:
      # this toleration is to have the daemonset runnable on master nodes
      # remove it if your masters can't run pods
      - key: node-role.kubernetes.io/master
        effect: NoSchedule
      containers:
      - name: fluentd-elasticsearch
        image: quay.io/fluentd_elasticsearch/fluentd:v2.5.2
        resources:
          limits:
            memory: 200Mi
          requests:
            cpu: 100m
            memory: 200Mi
        volumeMounts:
        - name: varlog
          mountPath: /var/log
        - name: varlibdockercontainers
          mountPath: /var/lib/docker/containers
          readOnly: true
      terminationGracePeriodSeconds: 30
      volumes:
      - name: varlog
        hostPath:
          path: /var/log
      - name: varlibdockercontainers
        hostPath:
          path: /var/lib/docker/containers
";

const TEMPLATE_DEPLOYMENT: &str = "\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx-deployment
  labels:
    app: nginx
spec:
  replicas: 3
  selector:
    matchLabels:
      app: nginx
  template:
    metadata:
      labels:
        app: nginx
    spec:
      containers:
      - name: nginx
        image: nginx:1.14.2
        ports:
        - containerPort: 80
";

const TEMPLATE_INGRESS: &str = "\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: minimal-ingress
  annotations:
    nginx.ingress.kubernetes.io/rewrite-target: /
spec:
  rules:
  - http:
      paths:
      - path: /testpath
        pathType: Prefix
        backend:
          service:
            name: test
            port:
              number: 80
";

const TEMPLATE_JOB: &str = "\
apiVersion: batch/v1
kind: Job
metadata:
  name: pi
spec:
  template:
    spec:
      containers:
      - name: pi
        image: perl
        command: [\"perl\",  \"-Mbignum=bpi\", \"-wle\", \"print bpi(2000)\"]
      restartPolicy: Never
  backoffLimit: 4
";

const TEMPLATE_NETWORK_POLICY: &str = "\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: test-network-policy
  namespace: default
spec:
  podSelector:
    matchLabels:
      role: db
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - ipBlock:
        cidr: 172.17.0.0/16
        except:
        - 172.17.1.0/24
    - namespaceSelector:
        matchLabels:
          project: myproject
    - podSelector:
        matchLabels:
          role: frontend
    ports:
    - protocol: TCP
      port: 6379
  egress:
  - to:
    - ipBlock:
        cidr: 10.0.0.0/24
    ports:
    - protocol: TCP
      port: 5978
";

const TEMPLATE_PERSISTENT_VOLUME: &str = "\
apiVersion: v1
kind: PersistentVolume
metadata:
  name: pv0003
spec:
  capacity:
    storage: 5Gi
  volumeMode: Filesystem
  accessModes:
    - ReadWriteOnce
  persistentVolumeReclaimPolicy: Recycle
  storageClassName: slow
  mountOptions:
    - hard
    - nfsvers=4.1
  nfs:
    path: /tmp
    server: 172.17.0.2
";

const TEMPLATE_PERSISTENT_VOLUME_CLAIM: &str = "\
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: myclaim
spec:
  accessModes:
    - ReadWriteOnce
  volumeMode: Filesystem
  resources:
    requests:
      storage: 8Gi
  storageClassName: slow
  selector:
    matchLabels:
      release: \"stable\"
    matchExpressions:
      - {key: environment, operator: In, values: [dev]}
";

const TEMPLATE_POD: &str = "\
apiVersion: v1
kind: Pod
metadata:
  name: static-web
  labels:
    role: myrole
spec:
  containers:
    - name: web
      image: nginx
      ports:
        - name: web
          containerPort: 80
          protocol: TCP
";

const TEMPLATE_PRIORITY_CLASS: &str = "\
apiVersion: scheduling.k8s.io/v1
kind: PriorityClass
metadata:
  name: overprovisioning
description: Priority class used by overprovisioning.
preemptionPolicy: PreemptLowerPriority
globalDefault: false
value: -1
";

const TEMPLATE_REPLICA_SET: &str = "\
apiVersion: apps/v1
kind: ReplicaSet
metadata:
  name: frontend
  labels:
    app: guestbook
    tier: frontend
spec:
  # modify replicas according to your case
  replicas: 3
  selector:
    matchLabels:
      tier: frontend
  template:
    metadata:
      labels:
        tier: frontend
    spec:
      containers:
      - name: php-redis
        image: gcr.io/google_samples/gb-frontend:v3
";

const TEMPLATE_REPLICATION_CONTROLLER: &str = "\
apiVersion: v1
kind: ReplicationController
metadata:
  name: nginx
spec:
  replicas: 3
  selector:
    app: nginx
  template:
    metadata:
      name: nginx
      labels:
        app: nginx
    spec:
      containers:
      - name: nginx
        image: nginx
        ports:
        - containerPort: 80
";

const TEMPLATE_ROLE: &str = "\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: default
  name: pod-reader
rules:
- apiGroups: [\"\"] # \"\" indicates the core API group
  resources: [\"pods\"]
  verbs: [\"get\", \"watch\", \"list\"]
";

const TEMPLATE_ROLE_BINDING: &str = "\
apiVersion: rbac.authorization.k8s.io/v1
# This role binding allows \"jane\" to read pods in the \"default\" namespace.
# You need to already have a Role named \"pod-reader\" in that namespace.
kind: RoleBinding
metadata:
  name: read-pods
  namespace: default
subjects:
# You can specify more than one \"subject\"
- kind: User
  name: jane # \"name\" is case sensitive
  apiGroup: rbac.authorization.k8s.io
roleRef:
  # \"roleRef\" specifies the binding to a Role / ClusterRole
  kind: Role #this must be Role or ClusterRole
  name: pod-reader # this must match the name of the Role or ClusterRole you wish to bind to
  apiGroup: rbac.authorization.k8s.io
";

const TEMPLATE_RUNTIME_CLASS: &str = "\
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: spot
handler: runc
scheduling:
  nodeSelector:
    eks.amazonaws.com/capacityType: \"SPOT\"
  tolerations:
  - key: eks.amazonaws.com/capacityType
    value: SPOT
    effect: NoSchedule
";

const TEMPLATE_SECRET: &str = "\
apiVersion: v1
kind: Secret
metadata:
  name: secret-basic-auth
type: kubernetes.io/basic-auth
stringData:
  username: admin
  password: t0p-Secret
";

const TEMPLATE_SERVICE: &str = "\
apiVersion: v1
kind: Service
metadata:
  name: my-service
spec:
  selector:
    app: MyApp
  ports:
    - protocol: TCP
      port: 80
      targetPort: 9376
";

const TEMPLATE_STATEFUL_SET: &str = "\
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: web
spec:
  selector:
    matchLabels:
      app: nginx # has to match .spec.template.metadata.labels
  serviceName: \"nginx\"
  replicas: 3 # by default is 1
  template:
    metadata:
      labels:
        app: nginx # has to match .spec.selector.matchLabels
    spec:
      terminationGracePeriodSeconds: 10
      containers:
      - name: nginx
        image: registry.k8s.io/nginx-slim:0.8
        ports:
        - containerPort: 80
          name: web
        volumeMounts:
        - name: www
          mountPath: /usr/share/nginx/html
  volumeClaimTemplates:
  - metadata:
      name: www
    spec:
      accessModes: [ \"ReadWriteOnce\" ]
      storageClassName: \"my-storage-class\"
      resources:
        requests:
          storage: 1Gi
";

const BUILTIN_SPECS: &[BuiltinSpec] = &[
    BuiltinSpec {
        name: "ClusterRole",
        file_name: "ClusterRole.yaml",
        kind: "ClusterRole",
        content: TEMPLATE_CLUSTER_ROLE,
    },
    BuiltinSpec {
        name: "ClusterRoleBinding",
        file_name: "ClusterRoleBinding.yaml",
        kind: "ClusterRoleBinding",
        content: TEMPLATE_CLUSTER_ROLE_BINDING,
    },
    BuiltinSpec {
        name: "ConfigMap",
        file_name: "ConfigMap.yaml",
        kind: "ConfigMap",
        content: TEMPLATE_CONFIG_MAP,
    },
    BuiltinSpec {
        name: "CronJob",
        file_name: "CronJob.yaml",
        kind: "CronJob",
        content: TEMPLATE_CRON_JOB,
    },
    // Upstream file preserves typo `DeamonSet.yaml`, while display name & kind normalize to `DaemonSet`.
    BuiltinSpec {
        name: "DaemonSet",
        file_name: "DeamonSet.yaml",
        kind: "DaemonSet",
        content: TEMPLATE_DAEMON_SET,
    },
    BuiltinSpec {
        name: "Deployment",
        file_name: "Deployment.yaml",
        kind: "Deployment",
        content: TEMPLATE_DEPLOYMENT,
    },
    BuiltinSpec {
        name: "Ingress",
        file_name: "Ingress.yaml",
        kind: "Ingress",
        content: TEMPLATE_INGRESS,
    },
    BuiltinSpec {
        name: "Job",
        file_name: "Job.yaml",
        kind: "Job",
        content: TEMPLATE_JOB,
    },
    BuiltinSpec {
        name: "NetworkPolicy",
        file_name: "NetworkPolicy.yaml",
        kind: "NetworkPolicy",
        content: TEMPLATE_NETWORK_POLICY,
    },
    BuiltinSpec {
        name: "PersistentVolume",
        file_name: "PersistentVolume.yaml",
        kind: "PersistentVolume",
        content: TEMPLATE_PERSISTENT_VOLUME,
    },
    BuiltinSpec {
        name: "PersistentVolumeClaim",
        file_name: "PersistentVolumeClaim.yaml",
        kind: "PersistentVolumeClaim",
        content: TEMPLATE_PERSISTENT_VOLUME_CLAIM,
    },
    BuiltinSpec {
        name: "Pod",
        file_name: "Pod.yaml",
        kind: "Pod",
        content: TEMPLATE_POD,
    },
    BuiltinSpec {
        name: "PriorityClass",
        file_name: "PriorityClass.yaml",
        kind: "PriorityClass",
        content: TEMPLATE_PRIORITY_CLASS,
    },
    BuiltinSpec {
        name: "ReplicaSet",
        file_name: "ReplicaSet.yaml",
        kind: "ReplicaSet",
        content: TEMPLATE_REPLICA_SET,
    },
    BuiltinSpec {
        name: "ReplicationController",
        file_name: "ReplicationController.yaml",
        kind: "ReplicationController",
        content: TEMPLATE_REPLICATION_CONTROLLER,
    },
    BuiltinSpec {
        name: "Role",
        file_name: "Role.yaml",
        kind: "Role",
        content: TEMPLATE_ROLE,
    },
    BuiltinSpec {
        name: "RoleBinding",
        file_name: "RoleBinding.yaml",
        kind: "RoleBinding",
        content: TEMPLATE_ROLE_BINDING,
    },
    BuiltinSpec {
        name: "RuntimeClass",
        file_name: "RuntimeClass.yaml",
        kind: "RuntimeClass",
        content: TEMPLATE_RUNTIME_CLASS,
    },
    BuiltinSpec {
        name: "Secret",
        file_name: "Secret.yaml",
        kind: "Secret",
        content: TEMPLATE_SECRET,
    },
    BuiltinSpec {
        name: "Service",
        file_name: "Service.yaml",
        kind: "Service",
        content: TEMPLATE_SERVICE,
    },
    BuiltinSpec {
        name: "StatefulSet",
        file_name: "StatefulSet.yaml",
        kind: "StatefulSet",
        content: TEMPLATE_STATEFUL_SET,
    },
];

fn spec_to_template(spec: &BuiltinSpec) -> YamlTemplate {
    YamlTemplate {
        id: format!("{BUILTIN_TEMPLATE_GROUP}/{}", spec.name),
        name: spec.name.to_string(),
        file_name: spec.file_name.to_string(),
        kind: Some(spec.kind.to_string()),
        group: BUILTIN_TEMPLATE_GROUP.to_string(),
        source: TemplateSource::Builtin,
        content: spec.content.to_string(),
    }
}

/// Returns all 21 built-in OpenLens Create-Resource templates in deterministic alphabetical order.
pub fn builtin_templates() -> Vec<YamlTemplate> {
    BUILTIN_SPECS.iter().map(spec_to_template).collect()
}

/// Looks up a built-in template case-insensitively by `name`, `kind`, or `file_name`
/// (with or without `.yaml`/`.yml` extension), matching both `"DaemonSet"` and
/// upstream `"DeamonSet"` / `"DeamonSet.yaml"`.
pub fn find_builtin_template(query: &str) -> Option<YamlTemplate> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return None;
    }

    let lowered = trimmed.to_ascii_lowercase();
    let stem = lowered
        .strip_suffix(".yaml")
        .or_else(|| lowered.strip_suffix(".yml"))
        .unwrap_or(&lowered);

    BUILTIN_SPECS
        .iter()
        .find(|spec| {
            let file_lower = spec.file_name.to_ascii_lowercase();
            let file_stem = file_lower
                .strip_suffix(".yaml")
                .or_else(|| file_lower.strip_suffix(".yml"))
                .unwrap_or(&file_lower);
            spec.name.eq_ignore_ascii_case(trimmed)
                || spec.name.eq_ignore_ascii_case(stem)
                || spec.kind.eq_ignore_ascii_case(trimmed)
                || spec.kind.eq_ignore_ascii_case(stem)
                || file_lower == lowered
                || file_stem == stem
        })
        .map(spec_to_template)
}

/// Constructs hardened `serde-saphyr` parsing options per call (`Options` is `!Send + !Sync`).
fn k8s_yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 64,
            max_documents: 256,
            max_nodes: 50_000,
            max_events: 100_000,
            max_anchors: 1_000,
            max_aliases: 2_000,
            max_recorded_anchor_events: 50_000,
            max_recorded_anchor_bytes: 4 * 1024 * 1024,
            max_total_scalar_bytes: 4 * 1024 * 1024,
            max_merge_keys: 1_000,
            max_inclusion_depth: 0,
            enforce_alias_anchor_ratio: true,
            alias_anchor_min_aliases: 32,
            alias_anchor_ratio_multiplier: 10,
        },
        alias_limits: serde_saphyr::alias_limits! {
            max_total_replayed_events: 50_000,
            max_replay_stack_depth: 16,
            max_alias_expansions_per_anchor: 256,
        },
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        underscored_numbers_as_strings: true,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::Reject,
        with_snippet: false,
    }
}

/// YAML mapping key deserialized into its JSON string representation so duplicate
/// stringified keys (such as YAML `!!int` `11` alongside `!!str` `"11"`) are caught.
struct StringifiedYamlKey(String);

impl<'de> Deserialize<'de> for StringifiedYamlKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        struct KeyVisitor;

        impl de::Visitor<'_> for KeyVisitor {
            type Value = StringifiedYamlKey;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a scalar YAML mapping key")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StringifiedYamlKey(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StringifiedYamlKey(v))
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StringifiedYamlKey(v.to_string()))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StringifiedYamlKey(v.to_string()))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StringifiedYamlKey(v.to_string()))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if !v.is_finite() {
                    return Err(E::custom("non-finite float key"));
                }
                Ok(StringifiedYamlKey(v.to_string()))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StringifiedYamlKey("null".to_string()))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StringifiedYamlKey("null".to_string()))
            }
        }

        deserializer.deserialize_string(KeyVisitor)
    }
}

/// Wrapper around [`serde_json::Value`] that rejects duplicate stringified object keys
/// at every nesting depth instead of silently overwriting earlier entries.
struct UniqueKeyJsonValue(Value);

impl<'de> Deserialize<'de> for UniqueKeyJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        struct UniqueValueVisitor;

        impl<'de> de::Visitor<'de> for UniqueValueVisitor {
            type Value = UniqueKeyJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid YAML/JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(UniqueKeyJsonValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(UniqueKeyJsonValue(Value::Number(v.into())))
            }

            fn visit_i128<E>(self, v: i128) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if let Ok(n) = i64::try_from(v) {
                    Ok(UniqueKeyJsonValue(Value::Number(n.into())))
                } else if let Ok(n) = u64::try_from(v) {
                    Ok(UniqueKeyJsonValue(Value::Number(n.into())))
                } else {
                    Err(E::custom("integer out of JSON number range"))
                }
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(UniqueKeyJsonValue(Value::Number(v.into())))
            }

            fn visit_u128<E>(self, v: u128) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if let Ok(n) = u64::try_from(v) {
                    Ok(UniqueKeyJsonValue(Value::Number(n.into())))
                } else {
                    Err(E::custom("unsigned integer out of JSON number range"))
                }
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let num = serde_json::Number::from_f64(v)
                    .ok_or_else(|| E::custom("non-finite floating-point value"))?;
                Ok(UniqueKeyJsonValue(Value::Number(num)))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(UniqueKeyJsonValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(UniqueKeyJsonValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(UniqueKeyJsonValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(UniqueKeyJsonValue(Value::Null))
            }

            fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
            where
                D2: de::Deserializer<'de>,
            {
                Deserialize::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element::<UniqueKeyJsonValue>()? {
                    vec.push(elem.0);
                }
                Ok(UniqueKeyJsonValue(Value::Array(vec)))
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut map = serde_json::Map::new();
                while let Some(StringifiedYamlKey(key)) = access.next_key::<StringifiedYamlKey>()? {
                    if map.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate mapping key '{key}'")));
                    }
                    let val = access.next_value::<UniqueKeyJsonValue>()?;
                    map.insert(key, val.0);
                }
                Ok(UniqueKeyJsonValue(Value::Object(map)))
            }
        }

        deserializer.deserialize_any(UniqueValueVisitor)
    }
}

/// Parses and validates a single- or multi-document Kubernetes YAML manifest.
///
/// Enforces [`MAX_TEMPLATE_FILE_BYTES`] prior to parsing, configures tight YAML 1.2
/// security budgets against alias/merge/nesting bombs, rejects empty/null-only input,
/// rejects both YAML-level and JSON-stringified duplicate keys at every nesting depth,
/// and validates that every document is an object containing non-empty `apiVersion`,
/// non-empty `kind`, and an object `metadata` (with optional string `name`/`namespace`).
pub fn parse_k8s_yaml_documents(yaml: &str) -> Result<Vec<ParsedK8sDocument>, TemplateError> {
    let max_bytes = usize::try_from(MAX_TEMPLATE_FILE_BYTES).unwrap_or(usize::MAX);
    if yaml.len() > max_bytes {
        return Err(TemplateError::InputTooLarge {
            bytes: yaml.len(),
            max_bytes,
        });
    }

    let docs = serde_saphyr::from_multiple_with_options::<UniqueKeyJsonValue>(
        yaml,
        k8s_yaml_options(),
    )
    .map_err(|err| TemplateError::YamlParse(err.without_snippet().to_string()))?;

    if docs.is_empty() {
        return Err(TemplateError::EmptyManifest);
    }

    let mut parsed = Vec::with_capacity(docs.len());
    for (doc_index, UniqueKeyJsonValue(value)) in docs.into_iter().enumerate() {
        let Some(obj) = value.as_object() else {
            return Err(TemplateError::NonMappingDocument { doc_index });
        };

        let api_version = require_non_empty_string(obj, "apiVersion", doc_index)?;
        let kind = require_non_empty_string(obj, "kind", doc_index)?;

        let Some(meta_val) = obj.get("metadata") else {
            return Err(TemplateError::MissingField {
                doc_index,
                field: "metadata",
            });
        };
        let Some(meta_obj) = meta_val.as_object() else {
            return Err(TemplateError::InvalidField {
                doc_index,
                field: "metadata",
                detail: "must be a YAML mapping/object".to_string(),
            });
        };

        let name = optional_non_empty_string(meta_obj, "name", "metadata.name", doc_index)?;
        let namespace =
            optional_non_empty_string(meta_obj, "namespace", "metadata.namespace", doc_index)?;

        parsed.push(ParsedK8sDocument {
            api_version,
            kind,
            name,
            namespace,
            value,
        });
    }

    Ok(parsed)
}

fn require_non_empty_string(
    obj: &serde_json::Map<String, Value>,
    field: &'static str,
    doc_index: usize,
) -> Result<String, TemplateError> {
    let Some(val) = obj.get(field) else {
        return Err(TemplateError::MissingField { doc_index, field });
    };
    let Some(text) = val.as_str() else {
        return Err(TemplateError::InvalidField {
            doc_index,
            field,
            detail: "must be a string".to_string(),
        });
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(TemplateError::InvalidField {
            doc_index,
            field,
            detail: "must not be empty".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn optional_non_empty_string(
    meta: &serde_json::Map<String, Value>,
    key: &str,
    field: &'static str,
    doc_index: usize,
) -> Result<Option<String>, TemplateError> {
    let Some(val) = meta.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(text) = val.as_str() else {
        return Err(TemplateError::InvalidField {
            doc_index,
            field,
            detail: "must be a string".to_string(),
        });
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(TemplateError::InvalidField {
            doc_index,
            field,
            detail: "must not be empty when specified".to_string(),
        });
    }
    Ok(Some(trimmed.to_string()))
}

/// Validates a YAML template/manifest string and returns the count of valid K8s documents.
pub fn validate_yaml_template(yaml: &str) -> Result<usize, TemplateError> {
    parse_k8s_yaml_documents(yaml).map(|docs| docs.len())
}

/// Returns the default upstream OpenLens user templates directory (`~/.k8slens/templates`).
pub fn default_user_templates_dir() -> Option<PathBuf> {
    BaseDirs::new().map(|base| {
        base.home_dir()
            .join(".k8slens")
            .join(TEMPLATES_DIR_NAME)
    })
}

/// Returns the ordered list of user template directories (`~/.k8slens/templates` and
/// `<config_dir>/templates`, deduplicated).
pub fn default_template_dirs(config_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home_dir) = default_user_templates_dir() {
        dirs.push(home_dir);
    }
    if let Some(cfg) = config_dir {
        let cfg_templates = cfg.join(TEMPLATES_DIR_NAME);
        if !dirs.iter().any(|existing| existing == &cfg_templates) {
            dirs.push(cfg_templates);
        }
    }
    dirs
}

fn has_supported_template_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("yaml")
                || ext.eq_ignore_ascii_case("yml")
                || ext.eq_ignore_ascii_case("json")
        })
}

struct ScanState {
    files_loaded: usize,
    bytes_loaded: u64,
    visited_dirs: HashSet<PathBuf>,
    seen_ids: HashSet<String>,
    groups: BTreeMap<String, Vec<YamlTemplate>>,
}

/// Securely loads user YAML/JSON templates from one or more directories.
///
/// Security & reliability guarantees:
/// - Missing or non-directory roots are skipped gracefully.
/// - Every directory entry is inspected via `fs::symlink_metadata` BEFORE opening or recursing:
///   symlinks, FIFOs, sockets, and device nodes are skipped (never blocking or escaping roots).
/// - Tracks canonical visited directories and enforces [`MAX_TEMPLATE_DIR_DEPTH`].
/// - Accepts `.yaml`, `.yml`, and `.json` case-insensitively; skips dotfiles and other extensions.
/// - Enforces [`MAX_TEMPLATE_FILE_BYTES`] via `file.take(...)`, [`MAX_TEMPLATE_FILES`], and
///   [`MAX_TEMPLATE_TOTAL_BYTES`]; skips unreadable or non-UTF-8 files without aborting remaining files.
/// - Groups root-level files under [`UNGROUPED_TEMPLATE_GROUP`] (`"ungrouped"`) and subdirectory
///   files under their POSIX-normalized relative path (`"workloads"`, `"a/b"`), deterministically sorted.
pub fn load_user_templates_from_dirs<P: AsRef<Path>>(dirs: &[P]) -> Vec<TemplateGroup> {
    let mut state = ScanState {
        files_loaded: 0,
        bytes_loaded: 0,
        visited_dirs: HashSet::new(),
        seen_ids: HashSet::new(),
        groups: BTreeMap::new(),
    };

    for dir_ref in dirs {
        if state.files_loaded >= MAX_TEMPLATE_FILES || state.bytes_loaded >= MAX_TEMPLATE_TOTAL_BYTES
        {
            break;
        }
        let root = dir_ref.as_ref();
        let Ok(root_meta) = fs::symlink_metadata(root) else {
            continue;
        };
        if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
            continue;
        }
        if let Ok(canon) = fs::canonicalize(root)
            && !state.visited_dirs.insert(canon)
        {
            continue;
        }
        scan_template_dir(root, root, 0, &mut state);
    }

    state
        .groups
        .into_iter()
        .map(|(label, mut templates)| {
            templates.sort_by(|a, b| {
                a.name
                    .cmp(&b.name)
                    .then_with(|| a.file_name.cmp(&b.file_name))
                    .then_with(|| a.id.cmp(&b.id))
            });
            TemplateGroup {
                label,
                source: TemplateSource::User,
                templates,
            }
        })
        .collect()
}

fn scan_template_dir(root: &Path, current: &Path, depth: usize, state: &mut ScanState) {
    if depth > MAX_TEMPLATE_DIR_DEPTH
        || state.files_loaded >= MAX_TEMPLATE_FILES
        || state.bytes_loaded >= MAX_TEMPLATE_TOTAL_BYTES
    {
        return;
    }

    let Ok(read_dir) = fs::read_dir(current) else {
        return;
    };

    let mut entries: Vec<_> = read_dir.filter_map(Result::ok).collect();
    entries.sort_by_key(fs::DirEntry::file_name);

    for entry in entries {
        if state.files_loaded >= MAX_TEMPLATE_FILES
            || state.bytes_loaded >= MAX_TEMPLATE_TOTAL_BYTES
        {
            break;
        }

        let file_name_os = entry.file_name();
        let Some(file_name) = file_name_os.to_str() else {
            continue;
        };
        // Skip hidden dotfiles / dotdirs (.DS_Store, .git, .swp).
        if file_name.starts_with('.') {
            continue;
        }

        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }

        if ft.is_dir() {
            if depth < MAX_TEMPLATE_DIR_DEPTH {
                if let Ok(canon) = fs::canonicalize(&path)
                    && !state.visited_dirs.insert(canon)
                {
                    continue;
                }
                scan_template_dir(root, &path, depth + 1, state);
            }
            continue;
        }

        // Strict regular-file check prevents blocking on Unix FIFOs, sockets, or devices.
        if !ft.is_file() || !has_supported_template_extension(&path) {
            continue;
        }
        if meta.len() > MAX_TEMPLATE_FILE_BYTES {
            continue;
        }

        let Ok(file) = File::open(&path) else {
            continue;
        };
        // Double-check opened handle is still a regular file (TOCTOU defense).
        if !file.metadata().is_ok_and(|m| m.file_type().is_file()) {
            continue;
        }

        let mut buf = Vec::new();
        if file
            .take(MAX_TEMPLATE_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        let len_u64 = buf.len() as u64;
        if len_u64 > MAX_TEMPLATE_FILE_BYTES {
            continue;
        }
        if state.bytes_loaded.saturating_add(len_u64) > MAX_TEMPLATE_TOTAL_BYTES {
            continue;
        }

        let Ok(content) = String::from_utf8(buf) else {
            continue;
        };

        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.trim().is_empty() {
            continue;
        }

        let group = relative_group_label(root, &path);
        let rel_path = relative_posix_path(root, &path);
        let id = format!("user/{rel_path}");
        if !state.seen_ids.insert(id.clone()) {
            continue;
        }
        let kind = parse_k8s_yaml_documents(&content)
            .ok()
            .and_then(|mut docs| docs.drain(..).next())
            .map(|doc| doc.kind);

        state.files_loaded += 1;
        state.bytes_loaded += len_u64;
        state.groups.entry(group.clone()).or_default().push(YamlTemplate {
            id,
            name: stem.to_string(),
            file_name: file_name.to_string(),
            kind,
            group,
            source: TemplateSource::User,
            content,
        });
    }
}

fn relative_group_label(root: &Path, file_path: &Path) -> String {
    let Ok(rel) = file_path.strip_prefix(root) else {
        return UNGROUPED_TEMPLATE_GROUP.to_string();
    };
    let Some(parent) = rel.parent() else {
        return UNGROUPED_TEMPLATE_GROUP.to_string();
    };
    let parts: Vec<String> = parent
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str().map(ToOwned::to_owned),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        UNGROUPED_TEMPLATE_GROUP.to_string()
    } else {
        parts.join("/")
    }
}

fn relative_posix_path(root: &Path, file_path: &Path) -> String {
    let Ok(rel) = file_path.strip_prefix(root) else {
        return file_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
    };
    let parts: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    parts.join("/")
}

/// Collects and merges user template groups, extension template hooks, and the built-in
/// `"lens"` group (placing user & extension groups before built-in `"lens"`, matching
/// upstream `create-resource-templates.injectable.ts`).
pub fn collect_all_templates<P: AsRef<Path>>(
    user_dirs: &[P],
    extension_hooks: &[ExtensionYamlTemplateHook],
) -> Vec<TemplateGroup> {
    let mut all_groups = load_user_templates_from_dirs(user_dirs);

    // Build extension template groups (skipping invalid/oversized hooks).
    let mut ext_map: BTreeMap<String, Vec<YamlTemplate>> = BTreeMap::new();
    let max_bytes = usize::try_from(MAX_TEMPLATE_FILE_BYTES).unwrap_or(usize::MAX);
    for (idx, hook) in extension_hooks.iter().enumerate() {
        let name = hook.name.trim();
        if name.is_empty() || hook.content.trim().is_empty() || hook.content.len() > max_bytes {
            continue;
        }
        let group = hook
            .group
            .as_deref()
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .unwrap_or(DEFAULT_EXTENSION_TEMPLATE_GROUP)
            .to_string();
        let kind = parse_k8s_yaml_documents(&hook.content)
            .ok()
            .and_then(|mut docs| docs.drain(..).next())
            .map(|doc| doc.kind);

        let lower_name = name.to_ascii_lowercase();
        let file_name = if lower_name.ends_with(".yaml")
            || lower_name.ends_with(".yml")
            || lower_name.ends_with(".json")
        {
            name.to_string()
        } else {
            format!("{name}.yaml")
        };

        ext_map.entry(group.clone()).or_default().push(YamlTemplate {
            id: format!("ext/{group}/{name}#{idx}"),
            name: name.to_string(),
            file_name,
            kind,
            group,
            source: TemplateSource::Extension,
            content: hook.content.clone(),
        });
    }

    for (label, mut templates) in ext_map {
        templates.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        all_groups.push(TemplateGroup {
            label,
            source: TemplateSource::Extension,
            templates,
        });
    }

    // Built-in "lens" group ALWAYS placed last (matching upstream).
    all_groups.push(TemplateGroup {
        label: BUILTIN_TEMPLATE_GROUP.to_string(),
        source: TemplateSource::Builtin,
        templates: builtin_templates(),
    });

    all_groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(1);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "kh-core-tpl-{prefix}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create test temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn all_21_builtin_templates_match_upstream_verbatim_and_parse_cleanly() {
        const {
            assert!(BUILTIN_SPECS.len() == BUILTIN_TEMPLATE_COUNT);
            assert!(BUILTIN_TEMPLATE_COUNT == 21);
        }

        // Exact upstream byte sizes & line counts from Spec Miner §1.2 table.
        let expected_sizes: &[(&str, &str, usize, usize, &str)] = &[
            ("ClusterRole", "ClusterRole.yaml", 3914, 215, "rbac.authorization.k8s.io/v1"),
            ("ClusterRoleBinding", "ClusterRoleBinding.yaml", 271, 12, "rbac.authorization.k8s.io/v1"),
            ("ConfigMap", "ConfigMap.yaml", 405, 17, "v1"),
            ("CronJob", "CronJob.yaml", 420, 19, "batch/v1beta1"),
            ("DaemonSet", "DeamonSet.yaml", 1157, 44, "apps/v1"),
            ("Deployment", "Deployment.yaml", 341, 21, "apps/v1"),
            ("Ingress", "Ingress.yaml", 335, 17, "networking.k8s.io/v1"),
            ("Job", "Job.yaml", 250, 13, "batch/v1"),
            ("NetworkPolicy", "NetworkPolicy.yaml", 602, 34, "networking.k8s.io/v1"),
            ("PersistentVolume", "PersistentVolume.yaml", 314, 18, "v1"),
            ("PersistentVolumeClaim", "PersistentVolumeClaim.yaml", 337, 17, "v1"),
            ("Pod", "Pod.yaml", 221, 14, "v1"),
            ("PriorityClass", "PriorityClass.yaml", 212, 8, "scheduling.k8s.io/v1"),
            ("ReplicaSet", "ReplicaSet.yaml", 392, 21, "apps/v1"),
            ("ReplicationController", "ReplicationController.yaml", 303, 19, "v1"),
            ("Role", "Role.yaml", 217, 9, "rbac.authorization.k8s.io/v1"),
            ("RoleBinding", "RoleBinding.yaml", 645, 17, "rbac.authorization.k8s.io/v1"),
            ("RuntimeClass", "RuntimeClass.yaml", 248, 12, "node.k8s.io/v1"),
            ("Secret", "Secret.yaml", 148, 8, "v1"),
            ("Service", "Service.yaml", 158, 11, "v1"),
            ("StatefulSet", "StatefulSet.yaml", 800, 34, "apps/v1"),
        ];

        let templates = builtin_templates();
        assert_eq!(templates.len(), expected_sizes.len());

        for (tpl, &(exp_name, exp_file, exp_bytes, exp_lines, exp_api)) in
            templates.iter().zip(expected_sizes.iter())
        {
            assert_eq!(tpl.name, exp_name);
            assert_eq!(tpl.file_name, exp_file);
            assert_eq!(tpl.group, BUILTIN_TEMPLATE_GROUP);
            assert_eq!(tpl.source, TemplateSource::Builtin);
            assert_eq!(
                tpl.content.len(),
                exp_bytes,
                "byte mismatch for {exp_file}"
            );
            assert_eq!(
                tpl.content.lines().count(),
                exp_lines,
                "line mismatch for {exp_file}"
            );
            assert!(tpl.content.ends_with('\n'));

            let docs = parse_k8s_yaml_documents(&tpl.content)
                .unwrap_or_else(|e| panic!("failed parsing {exp_file}: {e}"));
            assert_eq!(docs.len(), 1);
            assert_eq!(docs[0].api_version, exp_api);
            assert_eq!(docs[0].kind, exp_name);
            assert!(docs[0].name.is_some());
            assert_eq!(validate_yaml_template(&tpl.content), Ok(1));
        }

        // ConfigMap L17 preserves the 3 trailing spaces verbatim.
        let cm = find_builtin_template("configmap").unwrap();
        assert!(cm.content.ends_with("allow.textmode=true   \n"));

        // DaemonSet lookup resolves BOTH normalized "DaemonSet" and upstream typo "DeamonSet.yaml".
        for q in [
            "DaemonSet",
            "daemonset",
            "DaemonSet.yaml",
            "DeamonSet",
            "deamonset.yaml",
        ] {
            let ds = find_builtin_template(q).unwrap_or_else(|| panic!("missing {q}"));
            assert_eq!(ds.name, "DaemonSet");
            assert_eq!(ds.file_name, "DeamonSet.yaml");
            assert_eq!(ds.kind.as_deref(), Some("DaemonSet"));
        }
        assert!(find_builtin_template("").is_none());
        assert!(find_builtin_template("NotAKind").is_none());
    }

    #[test]
    fn yaml_validation_multidoc_empty_errors_yaml12_and_bomb_defenses() {
        // Multi-doc with leading ---, comment-only middle doc, and trailing ...
        let multi = "\
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: first
data:
  flag: on
  mode: 0755
  count: 1_000
---
# comment only doc
---
apiVersion: v1
kind: Service
metadata:
  name: second
  namespace: prod
...
";
        let docs = parse_k8s_yaml_documents(multi).expect("valid multi-doc");
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0].kind, "ConfigMap");
        assert_eq!(docs[1].kind, "Service");
        assert_eq!(docs[1].namespace.as_deref(), Some("prod"));

        // YAML 1.2 K8s safety: 'on', '0755', '1_000' remain exact strings!
        assert_eq!(docs[0].value["data"]["flag"], serde_json::json!("on"));
        assert_eq!(docs[0].value["data"]["mode"], serde_json::json!("0755"));
        assert_eq!(docs[0].value["data"]["count"], serde_json::json!("1_000"));

        // Empty, whitespace, comment-only, null-only -> EmptyManifest.
        for empty in ["", "   \n\t", "# only comments\n", "null\n", "---\n~\n---"] {
            assert_eq!(
                parse_k8s_yaml_documents(empty),
                Err(TemplateError::EmptyManifest),
                "expected EmptyManifest for {empty:?}"
            );
        }

        // Non-mapping root -> NonMappingDocument.
        assert_eq!(
            parse_k8s_yaml_documents("- item1\n- item2\n"),
            Err(TemplateError::NonMappingDocument { doc_index: 0 })
        );

        // Missing or invalid required K8s fields.
        assert_eq!(
            parse_k8s_yaml_documents("kind: Pod\nmetadata:\n  name: x\n"),
            Err(TemplateError::MissingField {
                doc_index: 0,
                field: "apiVersion",
            })
        );
        assert_eq!(
            parse_k8s_yaml_documents("apiVersion: v1\nkind: Pod\nmetadata: not-a-map\n"),
            Err(TemplateError::InvalidField {
                doc_index: 0,
                field: "metadata",
                detail: "must be a YAML mapping/object".to_string(),
            })
        );
        assert!(matches!(
            parse_k8s_yaml_documents("apiVersion: v1\nkind: Pod\nmetadata:\n  name: 123\n"),
            Err(TemplateError::InvalidField {
                doc_index: 0,
                field: "metadata.name",
                ..
            })
        ));

        // Duplicate mapping keys rejected.
        assert!(matches!(
            parse_k8s_yaml_documents(
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n  name: b\n"
            ),
            Err(TemplateError::YamlParse(_))
        ));

        // Non-finite floats rejected.
        assert!(matches!(
            parse_k8s_yaml_documents(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\ndata:\n  v: .nan\n"
            ),
            Err(TemplateError::YamlParse(_))
        ));

        // Billion-laughs alias bomb rejected quickly by budget/alias_limits.
        let bomb = "\
apiVersion: v1
kind: ConfigMap
metadata:
  name: bomb
a: &a [x, x, x, x, x, x, x, x, x, x]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]
";
        assert!(matches!(
            parse_k8s_yaml_documents(bomb),
            Err(TemplateError::YamlParse(_))
        ));

        // Deep nesting (> max_depth 64) rejected cleanly.
        let deep = format!("{}{}", "[".repeat(80), "]".repeat(80));
        assert!(matches!(
            parse_k8s_yaml_documents(&deep),
            Err(TemplateError::YamlParse(_))
        ));

        // Explicit byte cap before parsing.
        let oversized = "a".repeat((MAX_TEMPLATE_FILE_BYTES as usize) + 1);
        assert!(matches!(
            parse_k8s_yaml_documents(&oversized),
            Err(TemplateError::InputTooLarge { .. })
        ));
    }

    #[test]
    fn user_templates_recursive_grouping_case_insensitive_ext_and_extension_merge() {
        let dir = TestTempDir::new("user-load");
        let root = dir.path();

        // Root-level file -> "ungrouped"
        fs::write(
            root.join("my-pod.YAML"),
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n",
        )
        .unwrap();
        // Subdirectory files -> "workloads" and nested "a/b"
        fs::create_dir_all(root.join("workloads")).unwrap();
        fs::write(
            root.join("workloads/app.Yml"),
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::write(
            root.join("a/b/svc.JSON"),
            r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"}}"#,
        )
        .unwrap();

        // Ignored files: dotfile, unsupported extension, non-UTF-8 binary, oversized file.
        fs::write(root.join(".hidden.yaml"), "ignored").unwrap();
        fs::write(root.join("notes.txt"), "ignored").unwrap();
        fs::write(root.join("bad-utf8.yaml"), [0xff, 0xfe, 0x00]).unwrap();
        fs::write(
            root.join("too-big.yaml"),
            vec![b'x'; (MAX_TEMPLATE_FILE_BYTES as usize) + 1],
        )
        .unwrap();

        // Missing directory alongside real directory is skipped gracefully.
        let missing = root.join("does-not-exist");
        let user_groups = load_user_templates_from_dirs(&[missing.as_path(), root]);
        let labels: Vec<&str> = user_groups.iter().map(|g| g.label.as_str()).collect();
        assert_eq!(labels, vec!["a/b", "ungrouped", "workloads"]);
        assert_eq!(user_groups[0].templates[0].name, "svc");
        assert_eq!(user_groups[0].templates[0].kind.as_deref(), Some("Service"));
        assert_eq!(user_groups[1].templates[0].name, "my-pod");
        assert_eq!(user_groups[2].templates[0].name, "app");

        // collect_all_templates merges user -> extension -> built-in "lens" last.
        let ext_hooks = vec![
            ExtensionYamlTemplateHook {
                name: "   ".to_string(),
                group: None,
                content: "ignored".to_string(),
            },
            ExtensionYamlTemplateHook {
                name: "EmptyBody".to_string(),
                group: None,
                content: "   ".to_string(),
            },
            ExtensionYamlTemplateHook {
                name: "CustomIngress".to_string(),
                group: None,
                content: "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: ext\n"
                    .to_string(),
            },
            ExtensionYamlTemplateHook {
                name: "TeamPolicy".to_string(),
                group: Some("security".to_string()),
                content: "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np\n"
                    .to_string(),
            },
        ];

        let all = collect_all_templates(&[root], &ext_hooks);
        let all_labels: Vec<&str> = all.iter().map(|g| g.label.as_str()).collect();
        assert_eq!(
            all_labels,
            vec!["a/b", "ungrouped", "workloads", "extensions", "security", "lens"]
        );
        assert_eq!(all.last().unwrap().templates.len(), BUILTIN_TEMPLATE_COUNT);

        // default_template_dirs combines ~/.k8slens/templates and <config_dir>/templates.
        let cfg_dirs = default_template_dirs(Some(root));
        assert!(cfg_dirs.iter().any(|p| p == &root.join(TEMPLATES_DIR_NAME)));

        // MAX_TEMPLATE_DIR_DEPTH boundary prevents excessive nesting from loading.
        let deep_dir = TestTempDir::new("depth");
        let mut cur = deep_dir.path().to_path_buf();
        for level in 0..=(MAX_TEMPLATE_DIR_DEPTH + 2) {
            cur = cur.join(format!("d{level}"));
        }
        fs::create_dir_all(&cur).unwrap();
        fs::write(
            cur.join("too-deep.yaml"),
            "apiVersion: v1\nkind: Pod\nmetadata:\n  generateName: deep-\n",
        )
        .unwrap();
        assert!(load_user_templates_from_dirs(&[deep_dir.path()]).is_empty());

        // Manifest with generateName (no metadata.name) validates cleanly.
        let gen_docs = parse_k8s_yaml_documents(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  generateName: job-\n",
        )
        .expect("generateName manifest valid");
        assert_eq!(gen_docs.len(), 1);
        assert_eq!(gen_docs[0].name, None);
    }

    #[cfg(unix)]
    #[test]
    fn user_templates_skips_symlink_cycles_and_unix_fifos_without_blocking() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let dir = TestTempDir::new("unix-sec");
        let root = dir.path();

        fs::write(
            root.join("good.yaml"),
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: ok\n",
        )
        .unwrap();

        // Symlink loop pointing back to parent root.
        fs::create_dir_all(root.join("sub")).unwrap();
        symlink(root, root.join("sub/loop")).expect("create symlink cycle");
        // Symlink to external file.
        symlink("/etc/hosts", root.join("hosts.yaml")).expect("create external symlink");

        // Named pipe (FIFO) with .yaml extension: MUST NOT open or block!
        let fifo = root.join("poison.yaml");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed");

        let groups = load_user_templates_from_dirs(&[root]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].label, UNGROUPED_TEMPLATE_GROUP);
        assert_eq!(groups[0].templates.len(), 1);
        assert_eq!(groups[0].templates[0].name, "good");
    }

    #[test]
    fn rejects_yaml_stringified_duplicate_keys_at_all_depths() {
        for dup_yaml in [
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dup\ndata:\n  11: int\n  \"11\": str\n",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dup\ndata:\n  1: a\n  \"1\": b\n",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dup\ndata:\n  nested:\n    - 42: num\n      \"42\": text\n",
        ] {
            let err = parse_k8s_yaml_documents(dup_yaml)
                .expect_err(&format!("expected duplicate-key rejection for {dup_yaml:?}"));
            assert!(
                matches!(err, TemplateError::YamlParse(_)),
                "expected YamlParse error, got {err:?}"
            );
        }
    }

    #[test]
    fn root_and_ungrouped_subdir_templates_do_not_collide_and_ext_filename_not_doubled() {
        let dir = TestTempDir::new("rel-id");
        let root = dir.path();

        fs::write(
            root.join("dup.yaml"),
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: root-pod\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("ungrouped")).unwrap();
        fs::write(
            root.join("ungrouped/dup.yaml"),
            "apiVersion: v1\nkind: Service\nmetadata:\n  name: sub-svc\n",
        )
        .unwrap();

        let user_groups = load_user_templates_from_dirs(&[root]);
        assert_eq!(user_groups.len(), 1);
        assert_eq!(user_groups[0].label, UNGROUPED_TEMPLATE_GROUP);
        assert_eq!(user_groups[0].templates.len(), 2);
        let ids: HashSet<&str> = user_groups[0]
            .templates
            .iter()
            .map(|t| t.id.as_str())
            .collect();
        assert!(ids.contains("user/dup.yaml"));
        assert!(ids.contains("user/ungrouped/dup.yaml"));

        // Extension hook file_name preserves existing .yaml/.yml/.json suffix without doubling.
        let hooks = vec![
            ExtensionYamlTemplateHook {
                name: "AlreadyExt.yaml".to_string(),
                group: None,
                content: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n".to_string(),
            },
            ExtensionYamlTemplateHook {
                name: "Alt.YML".to_string(),
                group: None,
                content: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: b\n".to_string(),
            },
            ExtensionYamlTemplateHook {
                name: "JsonTpl.json".to_string(),
                group: None,
                content: r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"c"}}"#.to_string(),
            },
            ExtensionYamlTemplateHook {
                name: "PlainName".to_string(),
                group: None,
                content: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: d\n".to_string(),
            },
        ];
        let all = collect_all_templates::<&Path>(&[], &hooks);
        let ext_group = all
            .iter()
            .find(|g| g.source == TemplateSource::Extension)
            .expect("extension group");
        let file_names: Vec<&str> = ext_group
            .templates
            .iter()
            .map(|t| t.file_name.as_str())
            .collect();
        assert_eq!(
            file_names,
            vec!["AlreadyExt.yaml", "Alt.YML", "JsonTpl.json", "PlainName.yaml"]
        );
    }
}
