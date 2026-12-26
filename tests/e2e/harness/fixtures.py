"""Isolated test environments, pure-stdlib YAML fixtures, MockHelmRepoServer, and extension archives.

Strictly zero external YAML dependency (PyYAML is not installed): all kubeconfigs,
Helm ``index.yaml``, ``Chart.yaml``, ``values.yaml``, and K8s manifests are emitted
via a deterministic pure-Python block YAML serializer (`dump_yaml`).
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import io
import json
import math
import os
import re
import shlex
import shutil
import ssl
import tarfile
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from tests.e2e.harness.mock_k8s import RecordedRequest, generate_tls_ca_and_leaf


# Exact 21 built-in Create-Resource YAML templates (upstream OpenLens v6.5.0 names)
BUILTIN_TEMPLATE_NAMES: tuple[str, ...] = (
    "ClusterRole.yaml",
    "ClusterRoleBinding.yaml",
    "ConfigMap.yaml",
    "CronJob.yaml",
    "DeamonSet.yaml",
    "Deployment.yaml",
    "Ingress.yaml",
    "Job.yaml",
    "NetworkPolicy.yaml",
    "PersistentVolume.yaml",
    "PersistentVolumeClaim.yaml",
    "Pod.yaml",
    "PriorityClass.yaml",
    "ReplicaSet.yaml",
    "ReplicationController.yaml",
    "Role.yaml",
    "RoleBinding.yaml",
    "RuntimeClass.yaml",
    "Secret.yaml",
    "Service.yaml",
    "StatefulSet.yaml",
)

# 6 pre-seeded built-in Catalog WebLinks
DEFAULT_WEBLINKS: tuple[dict[str, str], ...] = (
    {"id": "lens-website-link", "name": "Lens Website", "url": "https://k8slens.dev/"},
    {"id": "lens-documentation-link", "name": "Lens Documentation", "url": "https://docs.k8slens.dev/"},
    {"id": "lens-forums-link", "name": "Lens Forums", "url": "https://forums.k8slens.dev/"},
    {"id": "lens-twitter-link", "name": "Lens on Twitter", "url": "https://twitter.com/k8slens"},
    {"id": "lens-blog-link", "name": "Lens Official Blog", "url": "https://medium.com/k8slens"},
    {"id": "kubernetes-documentation-link", "name": "Kubernetes Documentation", "url": "https://kubernetes.io/docs/home/"},
)


# ---------------------------------------------------------------------------
# Pure-Stdlib Deterministic Block YAML Serializer (No PyYAML)
# ---------------------------------------------------------------------------

_YAML_AMBIGUOUS_WORDS = frozenset(
    {
        "true",
        "false",
        "null",
        "yes",
        "no",
        "on",
        "off",
        "y",
        "n",
        "~",
        ".inf",
        "+.inf",
        "-.inf",
        ".nan",
        "---",
        "...",
    }
)
_YAML_NUMBER_RE = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$|^0x[0-9a-fA-F]+$|^0o[0-7]+$")
_YAML_SPECIAL_CHARS = set(":#{}[],&*!|>'\"%@`?\t\r\n\\")


def _format_yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        if math.isnan(value):
            return ".nan"
        if math.isinf(value):
            return ".inf" if value > 0 else "-.inf"
        return str(value)
    if isinstance(value, int):
        return str(value)
    s = str(value)
    if s == "":
        return '""'
    needs_quote = (
        s.lower() in _YAML_AMBIGUOUS_WORDS
        or bool(_YAML_NUMBER_RE.match(s))
        or s[0] in (" ", "-", "?", ":", "!", "&", "*", "%", "@", "`", "'", '"', "[", "{", "|", ">")
        or s[-1] in (" ", "\t")
        or any(ch in _YAML_SPECIAL_CHARS or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s)
        or re.fullmatch(r"\d+\.\d+(\.\d+)?.*", s) is not None
    )
    if needs_quote:
        escaped = (
            s.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t")
        )
        return f'"{escaped}"'
    return s


def _format_multiline_block(s: str, child_indent: int) -> tuple[str, list[str]] | None:
    """Format a multiline string as a YAML literal block scalar, or return None to double-quote."""
    if "\r" in s or s.strip("\n \t") == "":
        return None
    if any((ord(ch) < 0x20 and ch not in ("\n", "\t")) or ord(ch) == 0x7F for ch in s):
        return None

    trailing_nl = len(s) - len(s.rstrip("\n"))
    if trailing_nl == 0:
        chomp = "-"
        raw_lines = s.split("\n")
    elif trailing_nl == 1:
        chomp = ""
        raw_lines = s[:-1].split("\n")
    else:
        chomp = "+"
        raw_lines = s[:-1].split("\n")

    first_non_empty = next((ln for ln in raw_lines if ln), "")
    indent_ind = "2" if first_non_empty.startswith((" ", "\t")) else ""
    header = f"|{indent_ind}{chomp}"

    child_prefix = " " * child_indent
    emitted = ["" if ln == "" else f"{child_prefix}{ln}" for ln in raw_lines]
    return header, emitted


def _dump_yaml_lines(value: Any, indent: int = 0) -> list[str]:
    prefix = " " * indent
    if isinstance(value, dict):
        if not value:
            return [f"{prefix}{{}}"]
        lines: list[str] = []
        for k, v in value.items():
            key_str = _format_yaml_scalar(str(k))
            if isinstance(v, dict):
                if not v:
                    lines.append(f"{prefix}{key_str}: {{}}")
                else:
                    lines.append(f"{prefix}{key_str}:")
                    lines.extend(_dump_yaml_lines(v, indent + 2))
            elif isinstance(v, (list, tuple)):
                if not v:
                    lines.append(f"{prefix}{key_str}: []")
                else:
                    lines.append(f"{prefix}{key_str}:")
                    lines.extend(_dump_yaml_lines(v, indent + 2))
            elif isinstance(v, str) and "\n" in v:
                block = _format_multiline_block(v, indent + 2)
                if block is None:
                    lines.append(f"{prefix}{key_str}: {_format_yaml_scalar(v)}")
                else:
                    header, block_lines = block
                    lines.append(f"{prefix}{key_str}: {header}")
                    lines.extend(block_lines)
            else:
                lines.append(f"{prefix}{key_str}: {_format_yaml_scalar(v)}")
        return lines

    if isinstance(value, (list, tuple)):
        if not value:
            return [f"{prefix}[]"]
        lines = []
        for item in value:
            if isinstance(item, dict):
                if not item:
                    lines.append(f"{prefix}- {{}}")
                else:
                    items_iter = list(item.items())
                    first_k, first_v = items_iter[0]
                    fk_str = _format_yaml_scalar(str(first_k))
                    if isinstance(first_v, dict) and first_v:
                        lines.append(f"{prefix}- {fk_str}:")
                        lines.extend(_dump_yaml_lines(first_v, indent + 4))
                    elif isinstance(first_v, (list, tuple)) and first_v:
                        lines.append(f"{prefix}- {fk_str}:")
                        lines.extend(_dump_yaml_lines(first_v, indent + 4))
                    elif isinstance(first_v, str) and "\n" in first_v:
                        block = _format_multiline_block(first_v, indent + 4)
                        if block is None:
                            lines.append(f"{prefix}- {fk_str}: {_format_yaml_scalar(first_v)}")
                        else:
                            header, block_lines = block
                            lines.append(f"{prefix}- {fk_str}: {header}")
                            lines.extend(block_lines)
                    else:
                        if isinstance(first_v, dict):
                            val_str = "{}"
                        elif isinstance(first_v, (list, tuple)):
                            val_str = "[]"
                        else:
                            val_str = _format_yaml_scalar(first_v)
                        lines.append(f"{prefix}- {fk_str}: {val_str}")
                    for rk, rv in items_iter[1:]:
                        lines.extend(_dump_yaml_lines({rk: rv}, indent + 2))
            elif isinstance(item, (list, tuple)):
                if not item:
                    lines.append(f"{prefix}- []")
                else:
                    lines.append(f"{prefix}-")
                    lines.extend(_dump_yaml_lines(item, indent + 2))
            elif isinstance(item, str) and "\n" in item:
                block = _format_multiline_block(item, indent + 2)
                if block is None:
                    lines.append(f"{prefix}- {_format_yaml_scalar(item)}")
                else:
                    header, block_lines = block
                    lines.append(f"{prefix}- {header}")
                    lines.extend(block_lines)
            else:
                lines.append(f"{prefix}- {_format_yaml_scalar(item)}")
        return lines

    return [f"{prefix}{_format_yaml_scalar(value)}"]


def dump_yaml(data: Any) -> str:
    """Serialize a Python dict/list/scalar structure to clean block YAML (pure stdlib)."""
    return "\n".join(_dump_yaml_lines(data, indent=0)) + "\n"


def cluster_id_for(kubeconfig_path: str | Path, context_name: str) -> str:
    """Compute OpenLens/Kube Horizon deterministic ClusterId: ``md5(realpath:context)``."""
    canonical = os.path.realpath(str(kubeconfig_path))
    return hashlib.md5(f"{canonical}:{context_name}".encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# IsolatedTestEnv
# ---------------------------------------------------------------------------


class IsolatedTestEnv:
    """Context manager provisioning a completely isolated Kube Horizon test sandbox."""

    def __init__(self, tmp_root: str | Path | None = None) -> None:
        self._owns_root = tmp_root is None
        if tmp_root is None:
            self._tmpdir: tempfile.TemporaryDirectory[str] | None = tempfile.TemporaryDirectory(
                prefix="kh_e2e_env_"
            )
            self.root = Path(self._tmpdir.name)
        else:
            self._tmpdir = None
            self.root = Path(tmp_root)
            self.root.mkdir(parents=True, exist_ok=True)

        self.config_dir = self.root / "config"
        self.internal_kubeconfigs_dir = self.config_dir / "kubeconfigs"
        self.installed_extensions_dir = self.config_dir / "extensions"
        self.local_storage_dir = self.config_dir / "lens-local-storage"
        self.kubeconfigs_dir = self.root / "kubeconfigs"
        self.helm_dir = self.root / "helm"
        self.home_dir = self.root / "home"
        self.templates_dir = self.home_dir / ".k8slens" / "templates"
        self.extensions_dir = self.root / "extensions_staging"

        for d in (
            self.config_dir,
            self.internal_kubeconfigs_dir,
            self.installed_extensions_dir,
            self.local_storage_dir,
            self.kubeconfigs_dir,
            self.helm_dir / "cache" / "repository",
            self.helm_dir / "config",
            self.helm_dir / "data",
            self.helm_dir / "plugins",
            self.home_dir / ".kube",
            self.templates_dir,
            self.extensions_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    def __enter__(self) -> IsolatedTestEnv:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except Exception:
                pass
            self._tmpdir = None
        elif self._owns_root and self.root.exists():
            shutil.rmtree(self.root, ignore_errors=True)

    def _target_kubeconfig_path(self, name: str, subdir: str | None = None) -> Path:
        base = self.kubeconfigs_dir / subdir if subdir else self.kubeconfigs_dir
        base.mkdir(parents=True, exist_ok=True)
        dest = base / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        return dest

    # ---- Kubeconfig Builders ----

    def write_kubeconfig(
        self,
        name: str,
        contexts: list[dict[str, Any]] | None = None,
        current_context: str | None = None,
        subdir: str | None = None,
    ) -> Path:
        """Write a valid YAML kubeconfig supporting single/multi-context & all auth/TLS modes."""
        ctxs = list(contexts or [])
        clusters_yaml: list[dict[str, Any]] = []
        contexts_yaml: list[dict[str, Any]] = []
        users_yaml: list[dict[str, Any]] = []
        seen_clusters: set[str] = set()
        seen_users: set[str] = set()

        for c in ctxs:
            ctx_name = c["name"]
            cluster_name = c.get("cluster_name", ctx_name)
            user_name = c.get("user_name", f"{ctx_name}-user")

            if cluster_name not in seen_clusters:
                seen_clusters.add(cluster_name)
                cluster_entry: dict[str, Any] = {"server": c["server"]}
                if c.get("ca_cert_b64"):
                    cluster_entry["certificate-authority-data"] = c["ca_cert_b64"]
                elif c.get("ca_cert_path"):
                    cluster_entry["certificate-authority"] = str(c["ca_cert_path"])
                if c.get("insecure_skip_tls_verify"):
                    cluster_entry["insecure-skip-tls-verify"] = True
                if c.get("proxy_url"):
                    cluster_entry["proxy-url"] = str(c["proxy_url"])
                clusters_yaml.append({"name": cluster_name, "cluster": cluster_entry})

            context_body: dict[str, Any] = {"cluster": cluster_name, "user": user_name}
            if c.get("namespace"):
                context_body["namespace"] = c["namespace"]
            contexts_yaml.append({"name": ctx_name, "context": context_body})

            if user_name not in seen_users:
                seen_users.add(user_name)
                user_entry: dict[str, Any] = {}
                if c.get("token"):
                    user_entry["token"] = c["token"]
                if c.get("username") is not None:
                    user_entry["username"] = c["username"]
                if c.get("password") is not None:
                    user_entry["password"] = c["password"]
                if c.get("client_cert_b64"):
                    user_entry["client-certificate-data"] = c["client_cert_b64"]
                elif c.get("client_cert_path"):
                    user_entry["client-certificate"] = str(c["client_cert_path"])
                if c.get("client_key_b64"):
                    user_entry["client-key-data"] = c["client_key_b64"]
                elif c.get("client_key_path"):
                    user_entry["client-key"] = str(c["client_key_path"])
                if c.get("exec"):
                    user_entry["exec"] = c["exec"]
                if c.get("auth_provider"):
                    user_entry["auth-provider"] = c["auth_provider"]
                users_yaml.append({"name": user_name, "user": user_entry})

        resolved_current = current_context
        if resolved_current is None and ctxs:
            resolved_current = ctxs[0]["name"]

        doc: dict[str, Any] = {
            "apiVersion": "v1",
            "kind": "Config",
            "preferences": {},
            "clusters": clusters_yaml,
            "contexts": contexts_yaml,
            "users": users_yaml,
        }
        if resolved_current is not None:
            doc["current-context"] = resolved_current

        dest = self._target_kubeconfig_path(name, subdir=subdir)
        dest.write_text(dump_yaml(doc), encoding="utf-8")
        os.chmod(dest, 0o600)
        return dest

    def write_exec_plugin_kubeconfig(
        self,
        name: str,
        server_url: str,
        ca_b64: str | None = None,
        token: str = "exec-plugin-token",
        relative_command: bool = False,
        exit_code: int = 0,
        subdir: str | None = None,
        context_name: str = "exec-ctx",
        ca_cert_path: str | Path | None = None,
    ) -> Path:
        """Write a kubeconfig paired with an executable exec credential helper script."""
        dest = self._target_kubeconfig_path(name, subdir=subdir)
        helper_name = f"{dest.stem}_exec_helper.sh"
        helper_path = dest.parent / helper_name

        if exit_code == 0:
            cred_json = json.dumps(
                {
                    "apiVersion": "client.authentication.k8s.io/v1",
                    "kind": "ExecCredential",
                    "status": {
                        "token": token,
                        "expirationTimestamp": "2030-01-01T00:00:00Z",
                    },
                },
                separators=(",", ":"),
            )
            script = f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(cred_json)}\n"
        else:
            script = (
                "#!/bin/sh\n"
                f"echo 'exec credential plugin failed with code {exit_code}' >&2\n"
                f"exit {int(exit_code)}\n"
            )
        helper_path.write_text(script, encoding="utf-8")
        os.chmod(helper_path, 0o755)

        command_val = f"./{helper_name}" if relative_command else str(helper_path)
        ctx: dict[str, Any] = {
            "name": context_name,
            "server": server_url,
            "exec": {
                "apiVersion": "client.authentication.k8s.io/v1",
                "command": command_val,
                "args": [],
                "env": None,
                "interactiveMode": "Never",
            },
        }
        if ca_b64:
            ctx["ca_cert_b64"] = ca_b64
        elif ca_cert_path:
            ctx["ca_cert_path"] = str(ca_cert_path)
        else:
            ctx["insecure_skip_tls_verify"] = True

        return self.write_kubeconfig(name, contexts=[ctx], current_context=context_name, subdir=subdir)

    def write_invalid_yaml(
        self,
        name: str,
        content: str | None = None,
        subdir: str | None = None,
    ) -> Path:
        dest = self._target_kubeconfig_path(name, subdir=subdir)
        body = content if content is not None else "apiVersion: v1\nkind: Config\nclusters: [unclosed\n  - bad: : yaml\n"
        dest.write_text(body, encoding="utf-8")
        return dest

    def write_binary_file(self, name: str, subdir: str | None = None) -> Path:
        dest = self._target_kubeconfig_path(name, subdir=subdir)
        dest.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\xfd\x80\x81\x82")
        return dest

    def write_oversized_file(
        self,
        name: str,
        size_bytes: int,
        subdir: str | None = None,
    ) -> Path:
        """Create a valid UTF-8 YAML file padded to exact ``size_bytes``."""
        dest = self._target_kubeconfig_path(name, subdir=subdir)
        header = b"# oversized kubeconfig test fixture\n"
        if size_bytes <= len(header):
            dest.write_bytes(header[:size_bytes])
            return dest
        line = b"# " + (b"a" * 77) + b"\n"  # 80 bytes per line
        remaining = size_bytes - len(header)
        full_lines, rem = divmod(remaining, len(line))
        with dest.open("wb") as fh:
            fh.write(header)
            chunk = line * 1024  # 80 KiB write chunks
            q, r = divmod(full_lines, 1024)
            for _ in range(q):
                fh.write(chunk)
            if r:
                fh.write(line * r)
            if rem > 0:
                if rem == 1:
                    fh.write(b"\n")
                else:
                    fh.write(b"#" + b"b" * (rem - 2) + b"\n")
        return dest

    def write_ignored_file(self, name: str, subdir: str | None = None) -> Path:
        """Write a valid kubeconfig under an ignored filename (e.g., *.lock, *.swp, .DS_Store)."""
        return self.write_kubeconfig(
            name,
            contexts=[
                {
                    "name": "ignored-ctx",
                    "server": "https://127.0.0.1:6443",
                    "insecure_skip_tls_verify": True,
                    "token": "ignored-token",
                }
            ],
            subdir=subdir,
        )

    # ---- Tier 1 & Tier 2 JSON Store Seeders & Readers ----

    def seed_tier1_store(self, filename: str, data: Any) -> Path:
        path = self.config_dir / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    def read_tier1_store(self, filename: str) -> Any | None:
        path = self.config_dir / filename
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def seed_corrupt_store(self, filename: str, content: str | bytes = "{corrupt json") -> Path:
        path = self.config_dir / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def seed_tier2_store(self, scope_id: str, data: dict[str, Any]) -> Path:
        path = self.local_storage_dir / f"{scope_id}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    def read_tier2_store(self, scope_id: str) -> dict[str, Any] | None:
        path = self.local_storage_dir / f"{scope_id}.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    # ---- User YAML Templates ----

    def write_user_template(self, rel_path: str, content: str) -> Path:
        dest = self.templates_dir / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        return dest

    # ---- Environment Helpers ----

    def helm_env(self) -> dict[str, str]:
        return {
            "HELM_CACHE_HOME": str(self.helm_dir / "cache"),
            "HELM_CONFIG_HOME": str(self.helm_dir / "config"),
            "HELM_DATA_HOME": str(self.helm_dir / "data"),
            "HELM_PLUGINS": str(self.helm_dir / "plugins"),
            "HELM_REGISTRY_CONFIG": str(self.helm_dir / "config" / "registry" / "config.json"),
            "HELM_REPOSITORY_CACHE": str(self.helm_dir / "cache" / "repository"),
            "HELM_REPOSITORY_CONFIG": str(self.helm_dir / "config" / "repositories.yaml"),
        }

    def app_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env: dict[str, str] = {
            "HOME": str(self.home_dir),
            "XDG_CONFIG_HOME": str(self.root / "xdg_config"),
            "KUBE_HORIZON_CONFIG_DIR": str(self.config_dir),
            "KUBE_HORIZON_DISABLE_DEFAULT_KUBE_SYNC": "1",
            **self.helm_env(),
        }
        if extra:
            env.update(extra)
        return env


# ---------------------------------------------------------------------------
# MockHelmRepoServer (HTTP / HTTPS+TLS + Optional Basic Auth + Real .tgz)
# ---------------------------------------------------------------------------


def _build_helm_chart_tgz(spec: dict[str, Any]) -> bytes:
    """Build a real, Helm v3-compatible ``.tgz`` chart archive in memory."""
    name = spec["name"]
    version = spec["version"]
    app_version = spec.get("appVersion", "1.0.0")
    deprecated = bool(spec.get("deprecated", False))
    description = spec.get("description", f"Sample Helm chart {name} v{version}")
    home = spec.get("home", "https://example.kube-horizon.io/charts")
    keywords = list(spec.get("keywords") or ["kube-horizon", "sample", "web"])
    maintainers = list(spec.get("maintainers") or [{"name": "Kube Horizon QA", "email": "qa@kube-horizon.io"}])

    chart_meta: dict[str, Any] = {
        "apiVersion": "v2",
        "name": name,
        "version": version,
        "appVersion": app_version,
        "type": "application",
        "description": description,
        "home": home,
        "keywords": keywords,
        "maintainers": maintainers,
    }
    if deprecated:
        chart_meta["deprecated"] = True

    values_yaml = spec.get(
        "values_yaml",
        dump_yaml(
            {
                "replicaCount": 1,
                "image": {"repository": "nginx", "tag": "1.27-alpine", "pullPolicy": "IfNotPresent"},
                "service": {"type": "ClusterIP", "port": 80},
                "config": {"greeting": f"hello-from-{name}-{version}"},
            }
        ),
    )

    readme_md = spec.get(
        "readme_md",
        (
            f"# {name} ({version})\n\n"
            f"{description}\n\n"
            "## Configuration\n\n"
            "| Parameter | Description | Default |\n"
            "| --- | --- | --- |\n"
            "| `replicaCount` | Number of pod replicas | `1` |\n"
            "| `service.port` | HTTP Service port | `80` |\n"
        ),
    )

    notes_txt = spec.get(
        "notes_txt",
        (
            "Thank you for installing {{ .Chart.Name }} {{ .Chart.Version }}.\n"
            "Your release is named {{ .Release.Name }} in namespace {{ .Release.Namespace }}.\n"
        ),
    )

    configmap_tpl = (
        "apiVersion: v1\n"
        "kind: ConfigMap\n"
        "metadata:\n"
        "  name: {{ .Release.Name }}-config\n"
        "  labels:\n"
        "    app.kubernetes.io/name: {{ .Chart.Name }}\n"
        "    app.kubernetes.io/instance: {{ .Release.Name }}\n"
        "data:\n"
        "  greeting: {{ .Values.config.greeting | quote }}\n"
    )

    deployment_tpl = (
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: {{ .Release.Name }}-{{ .Chart.Name }}\n"
        "  labels:\n"
        "    app.kubernetes.io/name: {{ .Chart.Name }}\n"
        "    app.kubernetes.io/instance: {{ .Release.Name }}\n"
        "spec:\n"
        "  replicas: {{ .Values.replicaCount }}\n"
        "  selector:\n"
        "    matchLabels:\n"
        "      app.kubernetes.io/instance: {{ .Release.Name }}\n"
        "  template:\n"
        "    metadata:\n"
        "      labels:\n"
        "        app.kubernetes.io/name: {{ .Chart.Name }}\n"
        "        app.kubernetes.io/instance: {{ .Release.Name }}\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: app\n"
        "          image: \"{{ .Values.image.repository }}:{{ .Values.image.tag }}\"\n"
        "          ports:\n"
        "            - containerPort: 80\n"
    )

    service_tpl = (
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        "  name: {{ .Release.Name }}-{{ .Chart.Name }}\n"
        "spec:\n"
        "  type: {{ .Values.service.type }}\n"
        "  ports:\n"
        "    - port: {{ .Values.service.port }}\n"
        "      targetPort: 80\n"
        "  selector:\n"
        "    app.kubernetes.io/instance: {{ .Release.Name }}\n"
    )

    files = {
        f"{name}/Chart.yaml": dump_yaml(chart_meta).encode("utf-8"),
        f"{name}/values.yaml": values_yaml.encode("utf-8"),
        f"{name}/README.md": readme_md.encode("utf-8"),
        f"{name}/templates/NOTES.txt": notes_txt.encode("utf-8"),
        f"{name}/templates/configmap.yaml": configmap_tpl.encode("utf-8"),
        f"{name}/templates/deployment.yaml": deployment_tpl.encode("utf-8"),
        f"{name}/templates/service.yaml": service_tpl.encode("utf-8"),
    }

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for arcname, content in files.items():
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(content)
            ti.mode = 0o644
            ti.mtime = 1766656800
            tf.addfile(ti, io.BytesIO(content))
    return buf.getvalue()


DEFAULT_HELM_CHARTS: list[dict[str, Any]] = [
    {
        "name": "sample-app",
        "version": "1.1.0",
        "appVersion": "2.1.0",
        "deprecated": False,
        "description": "Sample application chart v1.1.0 for Kube Horizon E2E tests",
        "created": "2026-01-15T10:00:00Z",
    },
    {
        "name": "sample-app",
        "version": "1.0.0",
        "appVersion": "2.0.0",
        "deprecated": False,
        "description": "Sample application chart v1.0.0 for Kube Horizon E2E tests",
        "created": "2026-01-10T10:00:00Z",
    },
    {
        "name": "sample-app",
        "version": "0.9.0-deprecated",
        "appVersion": "1.9.0",
        "deprecated": True,
        "description": "Deprecated sample application chart version",
        "created": "2025-12-01T10:00:00Z",
    },
]


class _HelmTlsThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        helm_server: MockHelmRepoServer,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.helm_server = helm_server
        self.ssl_context = ssl_context
        super().__init__(server_address, handler_cls)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        conn = request
        try:
            if self.ssl_context is not None:
                try:
                    conn = self.ssl_context.wrap_socket(request, server_side=True)
                except (ssl.SSLError, OSError):
                    try:
                        request.close()
                    except OSError:
                        pass
                    return
            self.finish_request(conn, client_address)
        except Exception:
            self.handle_error(conn, client_address)
        finally:
            self.shutdown_request(conn)


class _MockHelmRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    @property
    def helm(self) -> MockHelmRepoServer:
        return self.server.helm_server  # type: ignore[attr-defined]

    def _send(self, code: int, content_type: str, body: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = True
        parsed = urllib.parse.urlsplit(self.path)
        self.helm._record_request(self.command, parsed.path, parsed.query, dict(self.headers.items()), b"", code)

    def _check_auth(self) -> bool:
        if self.helm.username is None and self.helm.password is None:
            return True
        expected = "Basic " + base64.b64encode(
            f"{self.helm.username or ''}:{self.helm.password or ''}".encode("utf-8")
        ).decode("ascii")
        if self.headers.get("Authorization") == expected:
            return True
        self._send(
            401,
            "text/plain; charset=utf-8",
            b"Unauthorized\n",
            extra_headers={"WWW-Authenticate": 'Basic realm="mock-helm"'},
        )
        return False

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        if not self._check_auth():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path or "/"
        if path == "/index.yaml":
            body = self.helm.render_index_yaml().encode("utf-8")
            self._send(200, "application/x-yaml", body)
            return
        if path.startswith("/charts/") and path.endswith(".tgz"):
            filename = path[len("/charts/") :]
            data = self.helm._archives_by_filename.get(filename)
            if data is not None:
                self._send(200, "application/gzip", data)
                return
        self._send(404, "text/plain; charset=utf-8", b"Not Found\n")


class MockHelmRepoServer:
    """Threaded HTTP/HTTPS+TLS Helm chart repository server with optional Basic Auth."""

    def __init__(
        self,
        use_tls: bool = False,
        username: str | None = None,
        password: str | None = None,
        charts: list[dict[str, Any]] | None = None,
    ) -> None:
        self.use_tls = use_tls
        self.username = username
        self.password = password
        self._chart_specs: list[dict[str, Any]] = [dict(c) for c in (charts if charts is not None else DEFAULT_HELM_CHARTS)]
        self._lock = threading.RLock()
        self.recorded_requests: list[RecordedRequest] = []

        self._archives: dict[tuple[str, str], bytes] = {}
        self._archives_by_filename: dict[str, bytes] = {}
        self._digests: dict[tuple[str, str], str] = {}
        for spec in self._chart_specs:
            tgz = _build_helm_chart_tgz(spec)
            key = (spec["name"], spec["version"])
            self._archives[key] = tgz
            self._archives_by_filename[f"{spec['name']}-{spec['version']}.tgz"] = tgz
            self._digests[key] = hashlib.sha256(tgz).hexdigest()

        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._httpd: _HelmTlsThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0
        self.url: str = ""
        self.ca_cert_path: Path | None = None
        self.ca_cert_b64: str = ""

    def start(self) -> MockHelmRepoServer:
        if self._httpd is not None:
            return self
        ssl_ctx: ssl.SSLContext | None = None
        if self.use_tls:
            self._tmpdir = tempfile.TemporaryDirectory(prefix="kh_mock_helm_tls_")
            ca_crt, srv_crt, srv_key, ca_b64 = generate_tls_ca_and_leaf(
                Path(self._tmpdir.name),
                ca_cn="kube-horizon-helm-ca",
            )
            self.ca_cert_path = ca_crt
            self.ca_cert_b64 = ca_b64
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))

        self._httpd = _HelmTlsThreadingHTTPServer(
            ("127.0.0.1", 0),
            _MockHelmRequestHandler,
            helm_server=self,
            ssl_context=ssl_ctx,
        )
        self.port = int(self._httpd.server_address[1])
        scheme = "https" if self.use_tls else "http"
        self.url = f"{scheme}://127.0.0.1:{self.port}"

        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name=f"mock-helm-{self.port}",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
            except Exception:
                pass
            try:
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except Exception:
                pass
            self._tmpdir = None

    def __enter__(self) -> MockHelmRepoServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _record_request(
        self,
        method: str,
        path: str,
        query: str,
        headers: dict[str, str],
        body: bytes,
        status_code: int,
    ) -> None:
        with self._lock:
            self.recorded_requests.append(
                RecordedRequest(
                    method=method.upper(),
                    path=path,
                    query=query,
                    headers=dict(headers),
                    body=body,
                    status_code=status_code,
                    timestamp=time.time(),
                )
            )

    def clear_requests(self) -> None:
        with self._lock:
            self.recorded_requests.clear()

    def chart_archive_bytes(self, name: str, version: str) -> bytes:
        return self._archives[(name, version)]

    def render_index_yaml(self) -> str:
        entries: dict[str, list[dict[str, Any]]] = {}
        for spec in self._chart_specs:
            name = spec["name"]
            version = spec["version"]
            entry: dict[str, Any] = {
                "apiVersion": "v2",
                "name": name,
                "version": version,
                "appVersion": spec.get("appVersion", "1.0.0"),
                "created": spec.get("created", "2026-01-15T00:00:00Z"),
                "description": spec.get("description", f"Sample Helm chart {name} v{version}"),
                "digest": self._digests[(name, version)],
                "home": spec.get("home", "https://example.kube-horizon.io/charts"),
                "keywords": list(spec.get("keywords") or ["kube-horizon", "sample", "web"]),
                "maintainers": list(
                    spec.get("maintainers") or [{"name": "Kube Horizon QA", "email": "qa@kube-horizon.io"}]
                ),
                "deprecated": bool(spec.get("deprecated", False)),
                "urls": [f"{self.url}/charts/{name}-{version}.tgz"],
            }
            entries.setdefault(name, []).append(entry)

        index_doc = {
            "apiVersion": "v1",
            "entries": entries,
            "generated": "2026-01-15T00:00:00Z",
        }
        return dump_yaml(index_doc)


# ---------------------------------------------------------------------------
# Extension Archive Builder (.tgz)
# ---------------------------------------------------------------------------


def build_extension_tgz(
    dest_path: str | Path,
    name: str,
    version: str,
    compatible: bool = True,
    hooks: dict[str, Any] | None = None,
    corrupt: bool = False,
) -> Path:
    """Create a compatible, incompatible, or corrupt Kube Horizon / OpenLens extension ``.tgz``."""
    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if corrupt:
        dest.write_bytes(b"CORRUPT_TGZ_ARCHIVE_BYTES\x00\xff\xfe\xfd\x80\x81")
        return dest

    lens_engine = "^6.5.0" if compatible else "^99.0.0"
    resolved_hooks: dict[str, Any] = dict(hooks) if hooks is not None else {
        "weblinks": [{"id": f"{name}-docs", "name": f"{name} Docs", "url": "https://example.kube-horizon.io/ext"}],
        "commands": [{"id": f"{name}.ping", "title": f"{name}: Ping Command"}],
        "statusBarItems": [{"id": f"{name}-status", "text": f"{name} Active"}],
        "sidebarLinks": [{"id": f"{name}-sidebar", "title": f"{name} Panel", "target": "/catalog"}],
        "templates": [
            {
                "name": f"{name}-cm.yaml",
                "content": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ext-cm\ndata:\n  ext: enabled\n",
            }
        ],
    }

    pkg_json = {
        "name": name,
        "version": version,
        "description": f"Test extension {name} v{version}",
        "engines": {"lens": lens_engine},
        "kubeHorizon": {"hooks": resolved_hooks},
    }
    kh_manifest = {
        "name": name,
        "version": version,
        "description": pkg_json["description"],
        "engines": pkg_json["engines"],
        "hooks": resolved_hooks,
    }

    files = {
        "package/package.json": json.dumps(pkg_json, indent=2).encode("utf-8"),
        "package/kube-horizon-extension.json": json.dumps(kh_manifest, indent=2).encode("utf-8"),
    }

    with tarfile.open(dest, mode="w:gz") as tf:
        for arcname, content in files.items():
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(content)
            ti.mode = 0o644
            ti.mtime = 1766656800
            tf.addfile(ti, io.BytesIO(content))
    return dest
