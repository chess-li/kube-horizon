//! All 20 modal dialogs wired to real `kh-kube`, `kh-helm`, and `kh-core` operations.

use std::sync::Arc;

use gpui_kit::component::button::Button;
use gpui_kit::component::input::Input;
use gpui_kit::{
    Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, Window, div, px,
};
use kh_core::{CatalogEntity, NotificationStatus, ResourceKind, WebLinkModel};
use kh_helm::HelmRepoSpec;
use kh_kube::{DrainNodeOptions, PortForwardSpec, delete_cluster_context};
use serde_json::json;

use crate::app_state::{ActiveModal, AsyncEvent, ConfirmAction, KubeHorizonApp};

pub fn render_modal(
    app: &mut KubeHorizonApp,
    _window: &mut Window,
    cx: &mut Context<KubeHorizonApp>,
) -> impl IntoElement {
    let Some(modal) = app.modal.clone() else {
        return div();
    };

    let scrim = app.theme.overlay_scrim();
    let bg = app.theme.dialog_bg();
    let header_bg = app.theme.dialog_header_bg();
    let footer_bg = app.theme.dialog_footer_bg();
    let border = app.theme.border();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let primary = app.theme.primary();
    let err = app.theme.err();

    let (title, body, footer) = match modal {
        ActiveModal::Confirm {
            title,
            body,
            action,
        } => (
            title,
            div().text_size(px(13.0)).text_color(fg).child(body),
            div()
                .flex()
                .gap(px(8.0))
                .child(cancel_btn(fg_dim, border, cx))
                .child(
                    Button::new("dlg-confirm-ok")
                        .label("Confirm")
                        .accessibility_label("Confirm")
                        .px(px(14.0))
                        .py(px(5.0))
                        .rounded(px(4.0))
                        .bg(err)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.modal = None;
                            let is_reset = matches!(action, ConfirmAction::ResetPreferences);
                            execute_confirm_action(this, action.clone());
                            if is_reset {
                                this.theme.sync_gpui_theme(cx);
                            }
                            cx.notify();
                        })),
                ),
        ),
        ActiveModal::DeleteCluster {
            cluster_id,
            name,
            kubeconfig_path,
            context_name,
            remaining_contexts,
            selected_replacement,
        } => (
            format!("Delete Cluster: {name}"),
            div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(fg)
                        .child(format!("Remove context '{context_name}' from '{kubeconfig_path}'?")),
                )
                .child(if remaining_contexts.is_empty() {
                    div()
                        .text_size(px(12.0))
                        .text_color(fg_dim)
                        .child("No other contexts remain in this file.")
                } else {
                    div().text_size(px(12.0)).text_color(fg_dim).child(format!(
                        "Replacement current-context: {}",
                        selected_replacement.as_deref().unwrap_or(&remaining_contexts[0])
                    ))
                }),
            div()
                .flex()
                .gap(px(8.0))
                .child(cancel_btn(fg_dim, border, cx))
                .child(
                    Button::new("dlg-del-cluster-ok")
                        .label("Delete Cluster")
                        .accessibility_label("Delete Cluster")
                        .px(px(14.0))
                        .py(px(5.0))
                        .rounded(px(4.0))
                        .bg(err)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.modal = None;
                            let path = std::path::PathBuf::from(&kubeconfig_path);
                            match delete_cluster_context(
                                &path,
                                &context_name,
                                selected_replacement.as_deref(),
                            ) {
                                Ok(_) => {
                                    this.catalog.remove_entity(&cluster_id.0);
                                    this.clusters.remove(&cluster_id);
                                    this.cluster_states.remove(&cluster_id);
                                    this.hotbars.remove_entity_from_all(&cluster_id.0);
                                    this.persist_hotbars();
                                    let _ = this.cluster_manager.remove_cluster(&cluster_id);
                                    this.notify(
                                        NotificationStatus::Ok,
                                        format!("Deleted cluster '{name}'"),
                                    );
                                }
                                Err(e) => {
                                    this.notify(NotificationStatus::Error, e.to_string());
                                }
                            }
                            cx.notify();
                        })),
                ),
        ),
        ActiveModal::WeblinkAdd => (
            "Add Web Link".to_string(),
            div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(div().text_size(px(12.0)).text_color(fg_dim).child("Name"))
                .child(Input::new(&app.modal_input_a))
                .child(div().text_size(px(12.0)).text_color(fg_dim).child("URL"))
                .child(Input::new(&app.modal_input_b)),
            div()
                .flex()
                .gap(px(8.0))
                .child(cancel_btn(fg_dim, border, cx))
                .child(
                    Button::new("dlg-wl-add")
                        .label("Add Web Link")
                        .accessibility_label("Add Web Link")
                        .px(px(14.0))
                        .py(px(5.0))
                        .rounded(px(4.0))
                        .bg(primary)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(|this, _, _, cx| {
                            let name = this.modal_input_a.read(cx).value().to_string();
                            let url = this.modal_input_b.read(cx).value().to_string();
                            if !name.trim().is_empty() && !url.trim().is_empty() {
                                let wl = WebLinkModel::new(name.trim(), url.trim());
                                this.catalog
                                    .upsert_entity(CatalogEntity::from_weblink(&wl, "local"));
                                this.persist_weblinks();
                                this.notify(NotificationStatus::Ok, "Added Web Link");
                            }
                            this.modal = None;
                            cx.notify();
                        })),
                ),
        ),
        ActiveModal::KubeConfigDialog {
            title,
            kubeconfig_yaml,
        } => {
            let yaml_copy = kubeconfig_yaml.clone();
            (
                title,
                div().child(
                    div()
                        .id("dlg-kc-scroll")
                        .max_h(px(360.0))
                        .overflow_y_scroll()
                        .p(px(8.0))
                        .bg(app.theme.logs_bg())
                        .text_size(px(11.0))
                        .text_color(app.theme.logs_fg())
                        .child(kubeconfig_yaml),
                ),
                div()
                    .flex()
                    .gap(px(8.0))
                    .child(
                        Button::new("dlg-kc-copy")
                            .label("Copy YAML")
                            .accessibility_label("Copy YAML")
                            .px(px(12.0))
                            .py(px(5.0))
                            .bg(primary)
                            .text_color(gpui_kit::white())
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.write_to_clipboard(gpui_kit::ClipboardItem::new_string(
                                    yaml_copy.clone(),
                                ));
                                this.notify(NotificationStatus::Ok, "Copied kubeconfig YAML");
                                cx.notify();
                            })),
                    )
                    .child(cancel_btn(fg_dim, border, cx)),
            )
        }
        ActiveModal::LogsDialog { title, lines } => (
            title,
            div().child(
                div()
                    .id("dlg-logs-scroll")
                    .max_h(px(360.0))
                    .overflow_y_scroll()
                    .p(px(8.0))
                    .bg(app.theme.logs_bg())
                    .text_size(px(11.0))
                    .text_color(app.theme.logs_fg())
                    .children(lines.into_iter().map(|l| div().child(l))),
            ),
            div().child(cancel_btn(fg_dim, border, cx)),
        ),
        ActiveModal::ScaleWorkload {
            kind,
            namespace,
            name,
            ..
        } => (
            format!("Scale {name}"),
            div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(div().text_size(px(12.0)).text_color(fg_dim).child("Desired replicas:"))
                .child(Input::new(&app.modal_input_a)),
            div()
                .flex()
                .gap(px(8.0))
                .child(cancel_btn(fg_dim, border, cx))
                .child(
                    Button::new("dlg-scale-ok")
                        .label("Scale")
                        .accessibility_label("Scale")
                        .px(px(14.0))
                        .py(px(5.0))
                        .bg(primary)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let replicas = this
                                .modal_input_a
                                .read(cx)
                                .value()
                                .trim()
                                .parse::<u32>()
                                .unwrap_or(1);
                            if let Some(client) = this.active_client.clone() {
                                let tx = this.event_tx.clone();
                                let k = kind.clone();
                                let ns = namespace.clone();
                                let nm = name.clone();
                                this.tokio.spawn(async move {
                                    let (status, message) =
                                        match client.scale_workload(&k, &ns, &nm, replicas).await {
                                            Ok(_) => (
                                                NotificationStatus::Ok,
                                                format!("Scaled {nm} to {replicas}"),
                                            ),
                                            Err(e) => (NotificationStatus::Error, e.to_string()),
                                        };
                                    let _ = tx.send(AsyncEvent::ActionToast { status, message });
                                });
                            }
                            this.modal = None;
                            cx.notify();
                        })),
                ),
        ),
        ActiveModal::CronJobTrigger {
            namespace, name, ..
        } => (
            format!("Trigger CronJob: {name}"),
            div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(div().text_size(px(12.0)).text_color(fg_dim).child("Job name:"))
                .child(Input::new(&app.modal_input_a)),
            div()
                .flex()
                .gap(px(8.0))
                .child(cancel_btn(fg_dim, border, cx))
                .child(
                    Button::new("dlg-cj-ok")
                        .label("Trigger")
                        .accessibility_label("Trigger")
                        .px(px(14.0))
                        .py(px(5.0))
                        .bg(primary)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let job_name = this.modal_input_a.read(cx).value().trim().to_string();
                            if let Some(client) = this.active_client.clone()
                                && !job_name.is_empty()
                            {
                                let tx = this.event_tx.clone();
                                let ns = namespace.clone();
                                let nm = name.clone();
                                this.tokio.spawn(async move {
                                    let (status, message) = match client
                                        .trigger_cronjob(&ns, &nm, &job_name)
                                        .await
                                    {
                                        Ok(_) => (
                                            NotificationStatus::Ok,
                                            format!("Triggered job {job_name}"),
                                        ),
                                        Err(e) => (NotificationStatus::Error, e.to_string()),
                                    };
                                    let _ = tx.send(AsyncEvent::ActionToast { status, message });
                                });
                            }
                            this.modal = None;
                            cx.notify();
                        })),
                ),
        ),
        ActiveModal::PortForward {
            kind,
            namespace,
            name,
            protocol,
            ..
        } => (
            format!("Port Forward: {namespace}/{name}"),
            div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(div().text_size(px(12.0)).text_color(fg_dim).child("Remote port:"))
                .child(Input::new(&app.modal_input_a))
                .child(div().text_size(px(12.0)).text_color(fg_dim).child("Local port (0 = random):"))
                .child(Input::new(&app.modal_input_b)),
            div()
                .flex()
                .gap(px(8.0))
                .child(cancel_btn(fg_dim, border, cx))
                .child(
                    Button::new("dlg-pf-ok")
                        .label("Start Forward")
                        .accessibility_label("Start Port Forward")
                        .px(px(14.0))
                        .py(px(5.0))
                        .bg(primary)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let remote = this
                                .modal_input_a
                                .read(cx)
                                .value()
                                .trim()
                                .parse::<u16>()
                                .unwrap_or(80);
                            let local = this
                                .modal_input_b
                                .read(cx)
                                .value()
                                .trim()
                                .parse::<u16>()
                                .unwrap_or(0);
                            if let Some(client) = this.active_client.clone() {
                                let spec = PortForwardSpec {
                                    kind: kind.clone(),
                                    namespace: namespace.clone(),
                                    name: name.clone(),
                                    remote_port: remote,
                                    local_port: local,
                                    protocol: protocol.clone(),
                                };
                                let tx = this.event_tx.clone();
                                this.tokio.spawn(async move {
                                    match client.port_forwards().start(spec).await {
                                        Ok(pf) => {
                                            let _ = tx.send(AsyncEvent::PortForwardsUpdated(
                                                client.port_forwards().list(),
                                            ));
                                            let _ = tx.send(AsyncEvent::ActionToast {
                                                status: NotificationStatus::Ok,
                                                message: format!(
                                                    "Forwarding 127.0.0.1:{} → :{}",
                                                    pf.bound_local_port, pf.spec.remote_port
                                                ),
                                            });
                                        }
                                        Err(e) => {
                                            let _ = tx.send(AsyncEvent::ActionToast {
                                                status: NotificationStatus::Error,
                                                message: e.to_string(),
                                            });
                                        }
                                    }
                                });
                            }
                            this.modal = None;
                            cx.notify();
                        })),
                ),
        ),
        ActiveModal::AddNamespace => simple_create_modal(
            "Add Namespace",
            "Namespace name:",
            app,
            fg_dim,
            border,
            primary,
            cx,
            |this, name, _, _| {
                let yaml = format!("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: {name}\n");
                apply_yaml_async(this, yaml, "Created namespace");
            },
        ),
        ActiveModal::AddResourceQuota { namespace } => simple_create_modal(
            "Add ResourceQuota",
            "Quota name:",
            app,
            fg_dim,
            border,
            primary,
            cx,
            move |this, name, _, _| {
                let yaml = format!(
                    "apiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: {name}\n  namespace: {namespace}\nspec:\n  hard:\n    pods: \"20\"\n"
                );
                apply_yaml_async(this, yaml, "Created ResourceQuota");
            },
        ),
        ActiveModal::AddSecret { namespace } => simple_create_modal(
            "Add Secret",
            "Secret name:",
            app,
            fg_dim,
            border,
            primary,
            cx,
            move |this, name, _, _| {
                let yaml = format!(
                    "apiVersion: v1\nkind: Secret\nmetadata:\n  name: {name}\n  namespace: {namespace}\ntype: Opaque\ndata: {{}}\n"
                );
                apply_yaml_async(this, yaml, "Created Secret");
            },
        ),
        ActiveModal::CreateServiceAccount { namespace } => simple_create_modal(
            "Add ServiceAccount",
            "ServiceAccount name:",
            app,
            fg_dim,
            border,
            primary,
            cx,
            move |this, name, _, _| {
                let yaml = format!(
                    "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: {name}\n  namespace: {namespace}\n"
                );
                apply_yaml_async(this, yaml, "Created ServiceAccount");
            },
        ),
        ActiveModal::AddRole { namespace } => simple_create_modal(
            "Add Role",
            "Role name:",
            app,
            fg_dim,
            border,
            primary,
            cx,
            move |this, name, _, _| {
                let yaml = format!(
                    "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: {name}\n  namespace: {namespace}\nrules: []\n"
                );
                apply_yaml_async(this, yaml, "Created Role");
            },
        ),
        ActiveModal::AddClusterRole => simple_create_modal(
            "Add ClusterRole",
            "ClusterRole name:",
            app,
            fg_dim,
            border,
            primary,
            cx,
            |this, name, _, _| {
                let yaml = format!(
                    "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: {name}\nrules: []\n"
                );
                apply_yaml_async(this, yaml, "Created ClusterRole");
            },
        ),
        ActiveModal::RoleBinding { namespace } => simple_create_modal(
            "Add RoleBinding",
            "RoleBinding name:",
            app,
            fg_dim,
            border,
            primary,
            cx,
            move |this, name, _, _| {
                let yaml = format!(
                    "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: {name}\n  namespace: {namespace}\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: edit\nsubjects: []\n"
                );
                apply_yaml_async(this, yaml, "Created RoleBinding");
            },
        ),
        ActiveModal::ClusterRoleBinding => simple_create_modal(
            "Add ClusterRoleBinding",
            "ClusterRoleBinding name:",
            app,
            fg_dim,
            border,
            primary,
            cx,
            |this, name, _, _| {
                let yaml = format!(
                    "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: {name}\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: view\nsubjects: []\n"
                );
                apply_yaml_async(this, yaml, "Created ClusterRoleBinding");
            },
        ),
        ActiveModal::HelmReleaseRollback {
            namespace,
            name,
            revisions,
            selected_revision,
        } => (
            format!("Rollback {namespace}/{name}"),
            div()
                .flex()
                .flex_col()
                .gap(px(6.0))
                .children(revisions.into_iter().map(|rev| {
                    let is_sel = rev.revision == selected_revision;
                    let rnum = rev.revision;
                    let ns_c = namespace.clone();
                    let nm_c = name.clone();
                    Button::new(SharedString::from(format!("rb-rev-{rnum}")))
                        .label(format!("Revision {rnum} — {:?}", rev.status))
                        .accessibility_label(format!("Revision {rnum}"))
                        .w_full()
                        .justify_start()
                        .px(px(10.0))
                        .py(px(5.0))
                        .bg(if is_sel { app.theme.active_row_bg() } else { gpui_kit::transparent_black() })
                        .text_color(fg)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(ActiveModal::HelmReleaseRollback {
                                selected_revision, ..
                            }) = &mut this.modal
                            {
                                *selected_revision = rnum;
                            }
                            let _ = (&ns_c, &nm_c);
                            cx.notify();
                        }))
                })),
            div()
                .flex()
                .gap(px(8.0))
                .child(cancel_btn(fg_dim, border, cx))
                .child(
                    Button::new("dlg-rb-ok")
                        .label("Rollback")
                        .accessibility_label("Rollback")
                        .px(px(14.0))
                        .py(px(5.0))
                        .bg(err)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(client) = this.active_client.clone() {
                                let helm = Arc::clone(&this.helm);
                                let kc = client.context().temp_kubeconfig().to_path_buf();
                                let tx = this.event_tx.clone();
                                let ns = namespace.clone();
                                let nm = name.clone();
                                this.tokio.spawn(async move {
                                    let (status, message) = match helm
                                        .rollback_release(&kc, &ns, &nm, selected_revision)
                                        .await
                                    {
                                        Ok(_) => (
                                            NotificationStatus::Ok,
                                            format!("Rolled back {nm} to rev {selected_revision}"),
                                        ),
                                        Err(e) => (NotificationStatus::Error, e.to_string()),
                                    };
                                    let _ = tx.send(AsyncEvent::ActionToast { status, message });
                                    let _ = tx.send(AsyncEvent::RefreshCurrentList);
                                });
                            }
                            this.modal = None;
                            cx.notify();
                        })),
                ),
        ),
        ActiveModal::AddCustomHelmRepo => (
            "Add Custom Helm Repository".to_string(),
            div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(div().text_size(px(12.0)).text_color(fg_dim).child("Repository name:"))
                .child(Input::new(&app.modal_input_a))
                .child(div().text_size(px(12.0)).text_color(fg_dim).child("URL:"))
                .child(Input::new(&app.modal_input_b)),
            div()
                .flex()
                .gap(px(8.0))
                .child(cancel_btn(fg_dim, border, cx))
                .child(
                    Button::new("dlg-helm-add-ok")
                        .label("Add Repo")
                        .accessibility_label("Add Repo")
                        .px(px(14.0))
                        .py(px(5.0))
                        .bg(primary)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(|this, _, _, cx| {
                            let name = this.modal_input_a.read(cx).value().trim().to_string();
                            let url = this.modal_input_b.read(cx).value().trim().to_string();
                            if !name.is_empty() && !url.is_empty() {
                                let helm = Arc::clone(&this.helm);
                                let tx = this.event_tx.clone();
                                this.tokio.spawn(async move {
                                    let spec = HelmRepoSpec::new(name.clone(), url);
                                    let (status, message) = match helm.add_repo(&spec).await {
                                        Ok(_) => (NotificationStatus::Ok, format!("Added repo '{name}'")),
                                        Err(e) => (NotificationStatus::Error, e.to_string()),
                                    };
                                    let _ = tx.send(AsyncEvent::ActionToast { status, message });
                                    if let Ok(repos) = helm.list_repos().await {
                                        let _ = tx.send(AsyncEvent::HelmRepos(Ok(repos)));
                                    }
                                });
                            }
                            this.modal = None;
                            cx.notify();
                        })),
                ),
        ),
        ActiveModal::DrainNodeConfirm {
            node_name,
            ignore_daemon_sets,
            delete_emptydir_data,
        } => (
            format!("Drain Node: {node_name}"),
            div().text_size(px(13.0)).text_color(fg).child(format!(
                "Cordon and evict pods from node '{node_name}'? (ignoreDaemonSets={ignore_daemon_sets}, deleteEmptyDir={delete_emptydir_data})"
            )),
            div()
                .flex()
                .gap(px(8.0))
                .child(cancel_btn(fg_dim, border, cx))
                .child(
                    Button::new("dlg-drain-ok")
                        .label("Drain Node")
                        .accessibility_label("Drain Node")
                        .px(px(14.0))
                        .py(px(5.0))
                        .bg(err)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(client) = this.active_client.clone() {
                                let tx = this.event_tx.clone();
                                let node = node_name.clone();
                                this.tokio.spawn(async move {
                                    let opts = DrainNodeOptions {
                                        ignore_daemon_sets,
                                        delete_emptydir_data,
                                        ..DrainNodeOptions::default()
                                    };
                                    let (status, message) = match client.drain_node(&node, opts).await {
                                        Ok((n, errs)) => (
                                            NotificationStatus::Ok,
                                            format!("Drained {node}: {n} evicted ({} skipped/err)", errs.len()),
                                        ),
                                        Err(e) => (NotificationStatus::Error, e.to_string()),
                                    };
                                    let _ = tx.send(AsyncEvent::ActionToast { status, message });
                                });
                            }
                            this.modal = None;
                            cx.notify();
                        })),
                ),
        ),
        ActiveModal::UpdateNotice { message } => (
            "Update Available".to_string(),
            div().text_size(px(13.0)).text_color(fg).child(message),
            div().child(cancel_btn(fg_dim, border, cx)),
        ),
    };

    div()
        .absolute()
        .top_0()
        .left_0()
        .w_full()
        .h_full()
        .bg(scrim)
        .flex()
        .items_center()
        .justify_center()
        .child(
            div()
                .w(px(500.0))
                .bg(bg)
                .border_1()
                .border_color(border)
                .rounded(px(8.0))
                .overflow_hidden()
                .flex()
                .flex_col()
                .child(
                    div()
                        .px(px(16.0))
                        .py(px(12.0))
                        .bg(header_bg)
                        .border_b_1()
                        .border_color(border)
                        .text_size(px(15.0))
                        .text_color(fg)
                        .child(title),
                )
                .child(div().p(px(16.0)).child(body))
                .child(
                    div()
                        .px(px(16.0))
                        .py(px(10.0))
                        .bg(footer_bg)
                        .border_t_1()
                        .border_color(border)
                        .flex()
                        .justify_end()
                        .child(footer),
                ),
        )
}

fn cancel_btn(
    fg: gpui_kit::Hsla,
    border: gpui_kit::Hsla,
    cx: &mut Context<KubeHorizonApp>,
) -> Button {
    Button::new("dlg-cancel")
        .label("Cancel")
        .accessibility_label("Cancel")
        .px(px(12.0))
        .py(px(5.0))
        .rounded(px(4.0))
        .border_1()
        .border_color(border)
        .text_color(fg)
        .on_click(cx.listener(|this, _, _, cx| {
            this.modal = None;
            cx.notify();
        }))
}

#[allow(clippy::too_many_arguments)]
fn simple_create_modal(
    title: &str,
    label: &str,
    app: &KubeHorizonApp,
    fg_dim: gpui_kit::Hsla,
    border: gpui_kit::Hsla,
    primary: gpui_kit::Hsla,
    cx: &mut Context<KubeHorizonApp>,
    on_submit: impl Fn(&mut KubeHorizonApp, String, &mut Window, &mut Context<KubeHorizonApp>) + 'static,
) -> (String, gpui_kit::Div, gpui_kit::Div) {
    (
        title.to_string(),
        div()
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(div().text_size(px(12.0)).text_color(fg_dim).child(label.to_string()))
            .child(Input::new(&app.modal_input_a)),
        div()
            .flex()
            .gap(px(8.0))
            .child(cancel_btn(fg_dim, border, cx))
            .child(
                Button::new("dlg-create-ok")
                    .label("Create")
                    .accessibility_label("Create")
                    .px(px(14.0))
                    .py(px(5.0))
                    .rounded(px(4.0))
                    .bg(primary)
                    .text_color(gpui_kit::white())
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let val = this.modal_input_a.read(cx).value().trim().to_string();
                        if !val.is_empty() {
                            on_submit(this, val, window, cx);
                        }
                        this.modal = None;
                        cx.notify();
                    })),
            ),
    )
}

fn apply_yaml_async(app: &mut KubeHorizonApp, yaml: String, ok_label: &str) {
    let Some(client) = app.active_client.clone() else {
        app.notify(NotificationStatus::Error, "No active cluster connected");
        return;
    };
    let tx = app.event_tx.clone();
    let label = ok_label.to_string();
    app.tokio.spawn(async move {
        let (status, message) = match client.apply_yaml_documents(&yaml).await {
            Ok(_) => (NotificationStatus::Ok, label),
            Err(e) => (NotificationStatus::Error, e.to_string()),
        };
        let _ = tx.send(AsyncEvent::ActionToast { status, message });
    });
}

fn execute_confirm_action(app: &mut KubeHorizonApp, action: ConfirmAction) {
    match action {
        ConfirmAction::DeleteResource {
            kind,
            namespace,
            name,
        } => {
            if let Some(client) = app.active_client.clone() {
                let tx = app.event_tx.clone();
                app.tokio.spawn(async move {
                    let res = if kind == ResourceKind::Namespaces {
                        client.delete_namespace_hnc_aware(&name).await
                    } else {
                        client.delete_resource(&kind, namespace.as_deref(), &name).await
                    };
                    let (status, message) = match res {
                        Ok(()) => (NotificationStatus::Ok, format!("Deleted '{name}'")),
                        Err(e) => (NotificationStatus::Error, e.to_string()),
                    };
                    let _ = tx.send(AsyncEvent::ActionToast { status, message });
                });
            }
        }
        ConfirmAction::BulkDelete { kind, items } => {
            if let Some(client) = app.active_client.clone() {
                let tx = app.event_tx.clone();
                app.selected_uids.clear();
                app.tokio.spawn(async move {
                    let (ok, errs) = client.bulk_delete_resources(&kind, &items).await;
                    let msg = if errs.is_empty() {
                        format!("Deleted {ok} item(s)")
                    } else {
                        format!("Deleted {ok}, failed {}", errs.len())
                    };
                    let _ = tx.send(AsyncEvent::ActionToast {
                        status: if errs.is_empty() {
                            NotificationStatus::Ok
                        } else {
                            NotificationStatus::Error
                        },
                        message: msg,
                    });
                });
            }
        }
        ConfirmAction::EvictPod { namespace, name } => {
            if let Some(client) = app.active_client.clone() {
                let tx = app.event_tx.clone();
                app.tokio.spawn(async move {
                    let (status, message) = match client.evict_pod(&namespace, &name).await {
                        Ok(()) => (NotificationStatus::Ok, format!("Evicted {namespace}/{name}")),
                        Err(e) => (NotificationStatus::Error, e.to_string()),
                    };
                    let _ = tx.send(AsyncEvent::ActionToast { status, message });
                });
            }
        }
        ConfirmAction::UninstallHelmRelease { namespace, name } => {
            if let Some(client) = app.active_client.clone() {
                let helm = Arc::clone(&app.helm);
                let kc = client.context().temp_kubeconfig().to_path_buf();
                let tx = app.event_tx.clone();
                app.tokio.spawn(async move {
                    let (status, message) = match helm.uninstall_release(&kc, &namespace, &name).await {
                        Ok(_) => (NotificationStatus::Ok, format!("Uninstalled {name}")),
                        Err(e) => (NotificationStatus::Error, e.to_string()),
                    };
                    let _ = tx.send(AsyncEvent::ActionToast { status, message });
                    let _ = tx.send(AsyncEvent::RefreshCurrentList);
                });
            }
        }
        ConfirmAction::RemoveHelmRepo { name } => {
            let helm = Arc::clone(&app.helm);
            let tx = app.event_tx.clone();
            app.tokio.spawn(async move {
                let (status, message) = match helm.remove_repo(&name).await {
                    Ok(_) => (NotificationStatus::Ok, format!("Removed repo '{name}'")),
                    Err(e) => (NotificationStatus::Error, e.to_string()),
                };
                let _ = tx.send(AsyncEvent::ActionToast { status, message });
                if let Ok(repos) = helm.list_repos().await {
                    let _ = tx.send(AsyncEvent::HelmRepos(Ok(repos)));
                }
            });
        }
        ConfirmAction::UninstallExtension { id } => match app.extensions.uninstall(&id) {
            Ok(_) => app.notify(NotificationStatus::Ok, format!("Uninstalled '{id}'")),
            Err(e) => app.notify(NotificationStatus::Error, e.to_string()),
        },
        ConfirmAction::ResetPreferences => {
            app.user_prefs = kh_core::UserPreferences::default();
            app.theme = crate::theme_bridge::ThemeColors::from_preference(
                app.user_prefs.color_theme,
                true,
            );
            app.persist_user_prefs();
            app.notify(NotificationStatus::Ok, "Preferences reset to defaults");
        }
    }
    let _ = json!(null);
}
