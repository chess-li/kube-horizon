//! Cluster views: ClusterOverview, WorkloadsOverview, virtualized KubeObjectListLayout
//! (all 43 built-in views + dynamic CRDs), Helm Charts/Releases, Port Forwarding,
//! and Slide-Over Details Drawer.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::{
    Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px, uniform_list,
};
use kh_core::{NotificationStatus, ResourceKind, StatusSeverity};

use crate::app_state::{
    ActiveModal, AppRoute, ConfirmAction, DrawerTarget, KubeHorizonApp, SortColumn,
    TerminalTabKind,
};

pub fn render_cluster_overview(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let card_bg = app.theme.content_bg();
    let border = app.theme.border_faint();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let primary = app.theme.primary();
    let ok = app.theme.ok();
    let warn = app.theme.warn();

    let m = &app.overview_metrics;
    let mem_mib = m.memory_usage_bytes / (1024.0 * 1024.0);
    let cid = app.active_cluster_id.clone();
    let cluster_name = cid
        .as_ref()
        .and_then(|id| app.clusters.get(id))
        .map(|c| c.display_name().to_string())
        .unwrap_or_else(|| "Cluster".to_string());
    let k8s_ver = cid
        .as_ref()
        .and_then(|id| app.clusters.get(id))
        .and_then(|c| c.metadata.version.clone())
        .unwrap_or_else(|| "unknown".to_string());
    let distro = cid
        .as_ref()
        .and_then(|id| app.clusters.get(id))
        .map(|c| format!("{:?}", c.metadata.distribution))
        .unwrap_or_else(|| "Unknown".to_string());

    div()
        .id("cluster-overview-scroll")
        .flex_1()
        .h_full()
        .bg(bg)
        .p(px(20.0))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(px(16.0))
        .child(
            div()
                .flex()
                .justify_between()
                .items_center()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(div().text_size(px(20.0)).text_color(fg).child(cluster_name))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(fg_dim)
                                .child(format!("Version: {k8s_ver}  ·  Distribution: {distro}  ·  Metrics: {}", m.source_label)),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .gap(px(8.0))
                        .child(
                            Button::new("ov-refresh")
                                .label("Refresh Metrics")
                                .accessibility_label("Refresh Metrics")
                                .px(px(10.0))
                                .py(px(5.0))
                                .border_1()
                                .border_color(border)
                                .text_color(fg)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.refresh_overview_metrics();
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("ov-terminal")
                                .label("Open Terminal")
                                .accessibility_label("Open Terminal")
                                .px(px(10.0))
                                .py(px(5.0))
                                .rounded(px(4.0))
                                .bg(primary)
                                .text_color(gpui_kit::white())
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.open_terminal_tab(
                                        "Terminal".to_string(),
                                        TerminalTabKind::Local,
                                        cx,
                                    );
                                })),
                        ),
                ),
        )
        .child(
            div()
                .flex()
                .gap(px(14.0))
                .child(metric_card("CPU Usage", &format!("{:.2} cores", m.cpu_usage_cores), ok, card_bg, border, fg, fg_dim))
                .child(metric_card("Memory Usage", &format!("{mem_mib:.1} MiB"), primary, card_bg, border, fg, fg_dim))
                .child(metric_card("Active Namespaces", &format!("{}", app.active_namespaces.len()), ok, card_bg, border, fg, fg_dim))
                .child(metric_card("Discovered CRDs", &format!("{}", app.active_crds.len()), warn, card_bg, border, fg, fg_dim)),
        )
        .child(
            div()
                .p(px(14.0))
                .rounded(px(6.0))
                .bg(card_bg)
                .border_1()
                .border_color(border)
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(div().text_size(px(14.0)).text_color(fg).child("Quick Navigation"))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(8.0))
                        .children([
                            ResourceKind::Nodes,
                            ResourceKind::Pods,
                            ResourceKind::Deployments,
                            ResourceKind::Services,
                            ResourceKind::Ingresses,
                            ResourceKind::ConfigMaps,
                            ResourceKind::Secrets,
                            ResourceKind::Events,
                            ResourceKind::HelmReleases,
                        ].into_iter().map(|kind| {
                            let label = kind.display_name().into_owned();
                            let cid_c = cid.clone();
                            Button::new(SharedString::from(format!("ov-go-{label}")))
                                .label(label.clone())
                                .accessibility_label(label)
                                .px(px(10.0))
                                .py(px(5.0))
                                .border_1()
                                .border_color(border)
                                .rounded(px(4.0))
                                .text_size(px(12.0))
                                .text_color(fg)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(id) = cid_c.clone() {
                                        this.navigate(
                                            AppRoute::ClusterView {
                                                cluster_id: id,
                                                kind: kind.clone(),
                                            },
                                            cx,
                                        );
                                    }
                                }))
                        })),
                ),
        )
        .child(
            div()
                .p(px(14.0))
                .rounded(px(6.0))
                .bg(card_bg)
                .border_1()
                .border_color(border)
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(div().text_size(px(14.0)).text_color(fg).child("CPU Trend (last window)"))
                .child(render_spark_bars(&m.cpu_series, ok)),
        )
        .child(
            div()
                .p(px(14.0))
                .rounded(px(6.0))
                .bg(card_bg)
                .border_1()
                .border_color(border)
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(div().text_size(px(14.0)).text_color(fg).child("Memory Trend (last window)"))
                .child(render_spark_bars(&m.memory_series, primary)),
        )
}

fn render_spark_bars(ring: &kh_core::MetricSeriesRing, color: gpui_kit::Hsla) -> gpui_kit::Div {
    let pts: Vec<f32> = ring.iter().map(|(_, v)| *v).collect();
    if pts.is_empty() {
        return div().h(px(44.0)).flex().items_center().text_size(px(11.0)).child("No time-series data yet (Prometheus / metrics-server)");
    }
    let max_v = pts.iter().copied().fold(0.001_f32, f32::max);
    div()
        .h(px(52.0))
        .w_full()
        .flex()
        .items_end()
        .gap(px(2.0))
        .children(pts.into_iter().take(60).map(|v| {
            let pct = (v / max_v).clamp(0.05, 1.0);
            div().flex_1().h(px(48.0 * pct)).bg(color).rounded(px(1.0))
        }))
}

fn metric_card(
    title: &str,
    value: &str,
    accent: gpui_kit::Hsla,
    bg: gpui_kit::Hsla,
    border: gpui_kit::Hsla,
    fg: gpui_kit::Hsla,
    fg_dim: gpui_kit::Hsla,
) -> gpui_kit::Div {
    div()
        .flex_1()
        .p(px(14.0))
        .rounded(px(6.0))
        .bg(bg)
        .border_1()
        .border_color(border)
        .border_t_2()
        .border_color(accent)
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(div().text_size(px(11.0)).text_color(fg_dim).child(title.to_string()))
        .child(div().text_size(px(20.0)).text_color(fg).child(value.to_string()))
}

pub fn render_workloads_overview(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let card_bg = app.theme.content_bg();
    let border = app.theme.border_faint();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let primary = app.theme.primary();
    let cid = app.active_cluster_id.clone();

    let kinds = [
        ResourceKind::Pods,
        ResourceKind::Deployments,
        ResourceKind::DaemonSets,
        ResourceKind::StatefulSets,
        ResourceKind::ReplicaSets,
        ResourceKind::Jobs,
        ResourceKind::CronJobs,
    ];

    div()
        .flex_1()
        .h_full()
        .bg(bg)
        .p(px(20.0))
        .flex()
        .flex_col()
        .gap(px(16.0))
        .child(div().text_size(px(20.0)).text_color(fg).child("Workloads Overview"))
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(px(12.0))
                .children(kinds.into_iter().map(|kind| {
                    let label = kind.display_name().into_owned();
                    let cid_c = cid.clone();
                    Button::new(SharedString::from(format!("wlo-{label}")))
                        .label(label.clone())
                        .accessibility_label(label)
                        .w(px(180.0))
                        .h(px(86.0))
                        .bg(card_bg)
                        .border_1()
                        .border_color(border)
                        .border_t_2()
                        .border_color(primary)
                        .rounded(px(6.0))
                        .text_color(fg)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(id) = cid_c.clone() {
                                this.navigate(
                                    AppRoute::ClusterView {
                                        cluster_id: id,
                                        kind: kind.clone(),
                                    },
                                    cx,
                                );
                            }
                        }))
                })),
        )
        .child(
            div()
                .text_size(px(12.0))
                .text_color(fg_dim)
                .child("Select any workload category above to open its live virtualized table and controls."),
        )
}

pub fn render_kube_object_list(
    app: &mut KubeHorizonApp,
    kind: &ResourceKind,
    cx: &mut Context<KubeHorizonApp>,
) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let header_bg = app.theme.header_bg();
    let border = app.theme.border_faint();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let primary = app.theme.primary();
    let hover = app.theme.hover_bg();
    let stripe = app.theme.table_stripe();
    let err_col = app.theme.err();
    let warn_col = app.theme.warn();
    let ok_col = app.theme.ok();

    let title = kind.display_name().into_owned();
    let rows = app.filtered_sorted_rows();
    let count = rows.len();
    let kind_owned = kind.clone();
    let sel_count = app.selected_uids.len();
    let ns_label = if app.selected_namespaces.is_empty() {
        "All namespaces".to_string()
    } else if app.selected_namespaces.len() == 1 {
        app.selected_namespaces.iter().next().cloned().unwrap_or_default()
    } else {
        format!("{} namespaces", app.selected_namespaces.len())
    };
    let watch_err = app.watch_error.clone();
    let is_namespaced = kind.is_namespaced();

    let create_modal_btn = match kind {
        ResourceKind::Namespaces => Some(("Add Namespace", ActiveModal::AddNamespace)),
        ResourceKind::ResourceQuotas => Some((
            "Add Quota",
            ActiveModal::AddResourceQuota {
                namespace: first_ns(app),
            },
        )),
        ResourceKind::Secrets => Some((
            "Add Secret",
            ActiveModal::AddSecret {
                namespace: first_ns(app),
            },
        )),
        ResourceKind::ServiceAccounts => Some((
            "Add ServiceAccount",
            ActiveModal::CreateServiceAccount {
                namespace: first_ns(app),
            },
        )),
        ResourceKind::Roles => Some((
            "Add Role",
            ActiveModal::AddRole {
                namespace: first_ns(app),
            },
        )),
        ResourceKind::ClusterRoles => Some(("Add ClusterRole", ActiveModal::AddClusterRole)),
        ResourceKind::RoleBindings => Some((
            "Add RoleBinding",
            ActiveModal::RoleBinding {
                namespace: first_ns(app),
            },
        )),
        ResourceKind::ClusterRoleBindings => {
            Some(("Add ClusterRoleBinding", ActiveModal::ClusterRoleBinding))
        }
        _ => None,
    };

    let list_rows = rows.clone();
    let list_el = uniform_list(
        "kube-resource-table",
        count,
        cx.processor(move |this: &mut KubeHorizonApp, range: std::ops::Range<usize>, _window, cx| {
            range
                .filter_map(|idx| list_rows.get(idx).cloned())
                .enumerate()
                .map(|(idx, item)| {
                    let uid = if item.uid.is_empty() {
                        format!("{}/{}", item.namespace.as_deref().unwrap_or(""), item.name)
                    } else {
                        item.uid.clone()
                    };
                    let is_sel = this.selected_uids.contains(&uid);
                    let sev_col = match item.status_severity {
                        StatusSeverity::Ok => ok_col,
                        StatusSeverity::Warning => warn_col,
                        StatusSeverity::Error => err_col,
                        StatusSeverity::Info => primary,
                        StatusSeverity::Terminated | StatusSeverity::Unknown => fg_dim,
                    };
                    let ns_text = item.namespace.clone().unwrap_or_else(|| "-".to_string());
                    let age = format_age(item.created_at.as_deref());
                    let name_open = item.name.clone();
                    let ns_open = item.namespace.clone();
                    let k_open = kind_owned.clone();
                    let k_act = kind_owned.clone();
                    let name_act = item.name.clone();
                    let ns_act = item.namespace.clone();
                    let uid_chk = uid.clone();

                    div()
                        .h(px(34.0))
                        .w_full()
                        .flex()
                        .items_center()
                        .px(px(10.0))
                        .border_b_1()
                        .border_color(border)
                        .bg(if is_sel {
                            this.theme.table_selected()
                        } else if idx % 2 == 1 {
                            stripe
                        } else {
                            gpui_kit::transparent_black()
                        })
                        .hover(move |s| s.bg(hover))
                        .text_size(px(12.0))
                        .child(
                            Button::new(SharedString::from(format!("chk-{uid_chk}")))
                                .ghost()
                                .label(if is_sel { "✓" } else { "" })
                                .accessibility_label("Select row")
                                .w(px(18.0))
                                .h(px(18.0))
                                .mr(px(10.0))
                                .px(px(0.0))
                                .py(px(0.0))
                                .rounded(px(3.0))
                                .border_1()
                                .border_color(if is_sel { primary } else { border })
                                .text_size(px(11.0))
                                .text_color(if is_sel { primary } else { fg_dim })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if this.selected_uids.contains(&uid_chk) {
                                        this.selected_uids.remove(&uid_chk);
                                    } else {
                                        this.selected_uids.insert(uid_chk.clone());
                                    }
                                    cx.notify();
                                })),
                        )
                        .child(
                            div().w(px(240.0)).overflow_hidden().child(
                                Button::new(SharedString::from(format!("row-open-{uid}")))
                                    .ghost()
                                    .label(item.name.clone())
                                    .accessibility_label(item.name.clone())
                                    .justify_start()
                                    .h(px(26.0))
                                    .px(px(4.0))
                                    .text_color(fg)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.open_kube_drawer(
                                            k_open.clone(),
                                            ns_open.clone(),
                                            name_open.clone(),
                                            cx,
                                        );
                                    })),
                            ),
                        )
                        .child(
                            div()
                                .w(px(130.0))
                                .text_color(fg_dim)
                                .child(if is_namespaced { ns_text } else { String::new() }),
                        )
                        .child(
                            div()
                                .w(px(145.0))
                                .text_color(sev_col)
                                .child(if item.status.is_empty() {
                                    "-".to_string()
                                } else {
                                    item.status.clone()
                                }),
                        )
                        .child(div().w(px(72.0)).text_color(fg_dim).child(age))
                        .child(
                            div()
                                .flex_1()
                                .flex()
                                .items_center()
                                .justify_end()
                                .gap(px(4.0))
                                .children(render_row_actions(
                                    k_act,
                                    ns_act,
                                    name_act,
                                    &uid,
                                    primary,
                                    fg_dim,
                                    err_col,
                                    cx,
                                )),
                        )
                })
                .collect()
        }),
    )
    .flex_1();

    div()
        .flex_1()
        .h_full()
        .bg(bg)
        .flex()
        .flex_col()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .px(px(14.0))
                .py(px(10.0))
                .border_b_1()
                .border_color(border)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .child(div().text_size(px(16.0)).text_color(fg).child(title.clone()))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(fg_dim)
                                .child(format!("{count} items")),
                        )
                        .child(if let Some(err) = watch_err {
                            div().text_size(px(11.0)).text_color(err_col).child(format!("⚠ {err}"))
                        } else {
                            div()
                        }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(if is_namespaced {
                            Button::new("ns-filter-btn")
                                .label(format!("{ns_label} ▾"))
                                .accessibility_label("Namespace Filter")
                                .px(px(10.0))
                                .py(px(4.0))
                                .border_1()
                                .border_color(border)
                                .rounded(px(4.0))
                                .text_size(px(12.0))
                                .text_color(fg)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.ns_dropdown_open = !this.ns_dropdown_open;
                                    cx.notify();
                                }))
                        } else {
                            Button::new("ns-filter-hidden").label("").w(px(0.0))
                        })
                        .child(div().w(px(200.0)).child(Input::new(&app.search_input)))
                        .child(if let Some((lbl, modal)) = create_modal_btn {
                            Button::new("tbl-create-modal")
                                .label(format!("+ {lbl}"))
                                .accessibility_label(lbl)
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(4.0))
                                .bg(primary)
                                .text_color(gpui_kit::white())
                                .text_size(px(12.0))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.modal_input_a.update(cx, |i, cx| i.set_value("", window, cx));
                                    this.modal_input_b.update(cx, |i, cx| i.set_value("", window, cx));
                                    this.modal_input_c.update(cx, |i, cx| i.set_value("", window, cx));
                                    this.modal = Some(modal.clone());
                                    cx.notify();
                                }))
                        } else {
                            Button::new("tbl-create-yaml")
                                .label("+ YAML")
                                .accessibility_label("Create Resource")
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(4.0))
                                .bg(primary)
                                .text_color(gpui_kit::white())
                                .text_size(px(12.0))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_create_resource_tab(window, cx);
                                }))
                        }),
                ),
        )
        .child(if app.ns_dropdown_open && is_namespaced {
            div()
                .px(px(14.0))
                .py(px(6.0))
                .bg(app.theme.dialog_bg())
                .border_b_1()
                .border_color(border)
                .flex()
                .flex_wrap()
                .gap(px(6.0))
                .child(
                    Button::new("ns-all")
                        .label("All namespaces")
                        .accessibility_label("All namespaces")
                        .px(px(8.0))
                        .py(px(3.0))
                        .text_size(px(11.0))
                        .text_color(primary)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.selected_namespaces.clear();
                            this.ns_dropdown_open = false;
                            if let AppRoute::ClusterView { kind, .. } = this.route.clone() {
                                this.start_watch_for_kind(kind);
                            }
                            cx.notify();
                        })),
                )
                .children(app.active_namespaces.iter().cloned().map(|ns| {
                    let active = app.selected_namespaces.contains(&ns);
                    let ns_c = ns.clone();
                    Button::new(SharedString::from(format!("ns-opt-{ns}")))
                        .label(if active { format!("✓ {ns}") } else { ns.clone() })
                        .accessibility_label(ns)
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px(4.0))
                        .text_size(px(11.0))
                        .text_color(if active { gpui_kit::white() } else { fg })
                        .bg(if active { primary } else { gpui_kit::transparent_black() })
                        .border_1()
                        .border_color(border)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if this.selected_namespaces.contains(&ns_c) {
                                this.selected_namespaces.remove(&ns_c);
                            } else {
                                this.selected_namespaces.insert(ns_c.clone());
                            }
                            if let AppRoute::ClusterView { kind, .. } = this.route.clone() {
                                this.start_watch_for_kind(kind);
                            }
                            cx.notify();
                        }))
                }))
        } else {
            div()
        })
        .child(
            div()
                .h(px(30.0))
                .px(px(10.0))
                .flex()
                .items_center()
                .bg(header_bg)
                .border_b_1()
                .border_color(border)
                .text_size(px(11.0))
                .text_color(fg_dim)
                .child(div().w(px(28.0)))
                .child(sort_btn("Name", SortColumn::Name, app, fg_dim, px(240.0), cx))
                .child(sort_btn("Namespace", SortColumn::Namespace, app, fg_dim, px(130.0), cx))
                .child(sort_btn("Status", SortColumn::Status, app, fg_dim, px(145.0), cx))
                .child(sort_btn("Age", SortColumn::Age, app, fg_dim, px(72.0), cx))
                .child(div().flex_1().flex().justify_end().child("Actions")),
        )
        .child(if count == 0 {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(fg_dim)
                .child(format!("No {title} found."))
        } else {
            div().flex_1().flex().flex_col().child(list_el)
        })
        .child(if sel_count > 0 {
            let k_bulk = kind.clone();
            div()
                .px(px(14.0))
                .py(px(8.0))
                .bg(app.theme.dialog_bg())
                .border_t_1()
                .border_color(border)
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(fg)
                        .child(format!("{sel_count} selected")),
                )
                .child(
                    Button::new("bulk-delete-btn")
                        .label("Delete Selected")
                        .accessibility_label("Bulk Delete")
                        .px(px(12.0))
                        .py(px(4.0))
                        .rounded(px(4.0))
                        .bg(err_col)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let items: Vec<(Option<String>, String)> = this
                                .current_rows
                                .iter()
                                .filter(|r| {
                                    let uid = if r.uid.is_empty() {
                                        format!("{}/{}", r.namespace.as_deref().unwrap_or(""), r.name)
                                    } else {
                                        r.uid.clone()
                                    };
                                    this.selected_uids.contains(&uid)
                                })
                                .map(|r| (r.namespace.clone(), r.name.clone()))
                                .collect();
                            this.modal = Some(ActiveModal::Confirm {
                                title: "Bulk Delete".to_string(),
                                body: format!("Delete {} selected item(s)?", items.len()),
                                action: ConfirmAction::BulkDelete {
                                    kind: k_bulk.clone(),
                                    items,
                                },
                            });
                            cx.notify();
                        })),
                )
        } else {
            div()
        })
}

fn sort_btn(
    label: &'static str,
    col: SortColumn,
    app: &KubeHorizonApp,
    fg: gpui_kit::Hsla,
    width: gpui_kit::Pixels,
    cx: &mut Context<KubeHorizonApp>,
) -> gpui_kit::Div {
    let suffix = if app.sort_col == col {
        if app.sort_asc { " ↑" } else { " ↓" }
    } else {
        ""
    };
    div().w(width).child(
        Button::new(SharedString::from(format!("sort-{label}")))
            .ghost()
            .label(format!("{label}{suffix}"))
            .accessibility_label(label)
            .h(px(24.0))
            .px(px(4.0))
            .text_size(px(11.0))
            .text_color(fg)
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.sort_col == col {
                    this.sort_asc = !this.sort_asc;
                } else {
                    this.sort_col = col;
                    this.sort_asc = true;
                }
                cx.notify();
            })),
    )
}

#[allow(clippy::too_many_arguments)]
fn render_row_actions(
    kind: ResourceKind,
    ns: Option<String>,
    name: String,
    uid: &str,
    primary: gpui_kit::Hsla,
    fg_dim: gpui_kit::Hsla,
    err: gpui_kit::Hsla,
    cx: &mut Context<KubeHorizonApp>,
) -> Vec<Button> {
    let mut btns = Vec::new();
    match &kind {
        ResourceKind::Pods => {
            let n1 = ns.clone().unwrap_or_else(|| "default".to_string());
            let nm1 = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("pod-logs-{uid}")))
                    .ghost()
                    .label("Logs")
                    .accessibility_label("Pod Logs")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(primary)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_pod_logs_tab(n1.clone(), nm1.clone(), None, cx);
                    })),
            );
            let n2 = ns.clone().unwrap_or_else(|| "default".to_string());
            let nm2 = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("pod-sh-{uid}")))
                    .ghost()
                    .label("Shell")
                    .accessibility_label("Pod Shell")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(primary)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_terminal_tab(
                            format!("Shell: {nm2}"),
                            TerminalTabKind::PodExec {
                                namespace: n2.clone(),
                                pod: nm2.clone(),
                                container: None,
                            },
                            cx,
                        );
                    })),
            );
            let n3 = ns.clone().unwrap_or_else(|| "default".to_string());
            let nm3 = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("pod-pf-{uid}")))
                    .ghost()
                    .label("PF")
                    .accessibility_label("Port Forward")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(fg_dim)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.modal_input_a.update(cx, |i, cx| i.set_value("80", window, cx));
                        this.modal_input_b.update(cx, |i, cx| i.set_value("0", window, cx));
                        this.modal = Some(ActiveModal::PortForward {
                            kind: "pod".to_string(),
                            namespace: n3.clone(),
                            name: nm3.clone(),
                            remote_port: 80,
                            local_port: 0,
                            protocol: "http".to_string(),
                        });
                        cx.notify();
                    })),
            );
            let n4 = ns.clone().unwrap_or_else(|| "default".to_string());
            let nm4 = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("pod-evict-{uid}")))
                    .ghost()
                    .label("Evict")
                    .accessibility_label("Evict Pod")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(err)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.modal = Some(ActiveModal::Confirm {
                            title: "Evict Pod".to_string(),
                            body: format!("Evict pod '{n4}/{nm4}'?"),
                            action: ConfirmAction::EvictPod {
                                namespace: n4.clone(),
                                name: nm4.clone(),
                            },
                        });
                        cx.notify();
                    })),
            );
        }
        ResourceKind::Nodes => {
            let nm1 = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("node-sh-{uid}")))
                    .ghost()
                    .label("Shell")
                    .accessibility_label("Node Shell")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(primary)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_terminal_tab(
                            format!("Node: {nm1}"),
                            TerminalTabKind::NodeShell { node: nm1.clone() },
                            cx,
                        );
                    })),
            );
            let nm2 = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("node-cordon-{uid}")))
                    .ghost()
                    .label("Cordon")
                    .accessibility_label("Cordon Node")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(fg_dim)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(client) = this.active_client.clone() {
                            let tx = this.event_tx.clone();
                            let node = nm2.clone();
                            this.tokio.spawn(async move {
                                let msg = match client.cordon_node(&node, true).await {
                                    Ok(_) => (NotificationStatus::Ok, format!("Cordoned {node}")),
                                    Err(e) => (NotificationStatus::Error, e.to_string()),
                                };
                                let _ = tx.send(crate::app_state::AsyncEvent::ActionToast {
                                    status: msg.0,
                                    message: msg.1,
                                });
                            });
                        }
                        cx.notify();
                    })),
            );
            let nm3 = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("node-drain-{uid}")))
                    .ghost()
                    .label("Drain")
                    .accessibility_label("Drain Node")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(err)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.modal = Some(ActiveModal::DrainNodeConfirm {
                            node_name: nm3.clone(),
                            ignore_daemon_sets: true,
                            delete_emptydir_data: false,
                        });
                        cx.notify();
                    })),
            );
        }
        ResourceKind::Deployments | ResourceKind::StatefulSets | ResourceKind::ReplicaSets => {
            let k_s = kind.clone();
            let n_s = ns.clone().unwrap_or_else(|| "default".to_string());
            let nm_s = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("wl-scale-{uid}")))
                    .ghost()
                    .label("Scale")
                    .accessibility_label("Scale")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(primary)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.modal_input_a.update(cx, |i, cx| i.set_value("1", window, cx));
                        this.modal = Some(ActiveModal::ScaleWorkload {
                            kind: k_s.clone(),
                            namespace: n_s.clone(),
                            name: nm_s.clone(),
                            current: 1,
                            target: 1,
                        });
                        cx.notify();
                    })),
            );
            if matches!(kind, ResourceKind::Deployments | ResourceKind::StatefulSets) {
                let k_r = kind.clone();
                let n_r = ns.clone().unwrap_or_else(|| "default".to_string());
                let nm_r = name.clone();
                btns.push(
                    Button::new(SharedString::from(format!("wl-restart-{uid}")))
                        .ghost()
                        .label("Restart")
                        .accessibility_label("Restart")
                        .h(px(24.0))
                        .px(px(5.0))
                        .text_size(px(11.0))
                        .text_color(fg_dim)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(client) = this.active_client.clone() {
                                let tx = this.event_tx.clone();
                                let kk = k_r.clone();
                                let nn = n_r.clone();
                                let mm = nm_r.clone();
                                this.tokio.spawn(async move {
                                    let res = client.restart_workload(&kk, &nn, &mm).await;
                                    let (status, message) = match res {
                                        Ok(_) => (NotificationStatus::Ok, format!("Restarted {mm}")),
                                        Err(e) => (NotificationStatus::Error, e.to_string()),
                                    };
                                    let _ = tx.send(crate::app_state::AsyncEvent::ActionToast {
                                        status,
                                        message,
                                    });
                                });
                            }
                            cx.notify();
                        })),
                );
            }
        }
        ResourceKind::CronJobs => {
            let n_t = ns.clone().unwrap_or_else(|| "default".to_string());
            let nm_t = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("cj-trig-{uid}")))
                    .ghost()
                    .label("Trigger")
                    .accessibility_label("Trigger CronJob")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(primary)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let job_name = format!("{nm_t}-manual");
                        this.modal_input_a.update(cx, |i, cx| i.set_value(job_name.clone(), window, cx));
                        this.modal = Some(ActiveModal::CronJobTrigger {
                            namespace: n_t.clone(),
                            name: nm_t.clone(),
                            job_name,
                        });
                        cx.notify();
                    })),
            );
        }
        ResourceKind::Services => {
            let n_pf = ns.clone().unwrap_or_else(|| "default".to_string());
            let nm_pf = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("svc-pf-{uid}")))
                    .ghost()
                    .label("PF")
                    .accessibility_label("Port Forward")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(primary)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.modal_input_a.update(cx, |i, cx| i.set_value("80", window, cx));
                        this.modal_input_b.update(cx, |i, cx| i.set_value("0", window, cx));
                        this.modal = Some(ActiveModal::PortForward {
                            kind: "service".to_string(),
                            namespace: n_pf.clone(),
                            name: nm_pf.clone(),
                            remote_port: 80,
                            local_port: 0,
                            protocol: "http".to_string(),
                        });
                        cx.notify();
                    })),
            );
        }
        ResourceKind::ServiceAccounts => {
            let n_sa = ns.clone().unwrap_or_else(|| "default".to_string());
            let nm_sa = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("sa-kc-{uid}")))
                    .ghost()
                    .label("Kubeconfig")
                    .accessibility_label("Generate Kubeconfig")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(primary)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(client) = this.active_client.clone() {
                            let tx = this.event_tx.clone();
                            let nn = n_sa.clone();
                            let mm = nm_sa.clone();
                            this.tokio.spawn(async move {
                                match client.generate_service_account_kubeconfig(&nn, &mm).await {
                                    Ok(yaml) => {
                                        let _ = tx.send(
                                            crate::app_state::AsyncEvent::KubeConfigReady {
                                                title: format!("Kubeconfig: {nn}/{mm}"),
                                                yaml,
                                            },
                                        );
                                    }
                                    Err(e) => {
                                        let _ = tx.send(crate::app_state::AsyncEvent::ActionToast {
                                            status: NotificationStatus::Error,
                                            message: e.to_string(),
                                        });
                                    }
                                }
                            });
                        }
                        cx.notify();
                    })),
            );
        }
        ResourceKind::IngressClasses => {
            let nm_ic = name.clone();
            btns.push(
                Button::new(SharedString::from(format!("ic-def-{uid}")))
                    .ghost()
                    .label("Set Default")
                    .accessibility_label("Set as default")
                    .h(px(24.0))
                    .px(px(5.0))
                    .text_size(px(11.0))
                    .text_color(primary)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(client) = this.active_client.clone() {
                            let tx = this.event_tx.clone();
                            let ic = nm_ic.clone();
                            this.tokio.spawn(async move {
                                let (status, message) =
                                    match client.set_default_ingress_class(&ic).await {
                                        Ok(()) => (
                                            NotificationStatus::Ok,
                                            format!("{ic} set as default IngressClass"),
                                        ),
                                        Err(e) => (NotificationStatus::Error, e.to_string()),
                                    };
                                let _ = tx.send(crate::app_state::AsyncEvent::ActionToast {
                                    status,
                                    message,
                                });
                            });
                        }
                        cx.notify();
                    })),
            );
        }
        _ => {}
    }

    let k_ed = kind.clone();
    let ns_ed = ns.clone();
    let nm_ed = name.clone();
    btns.push(
        Button::new(SharedString::from(format!("row-edit-{uid}")))
            .ghost()
            .label("Edit")
            .accessibility_label("Edit")
            .h(px(24.0))
            .px(px(5.0))
            .text_size(px(11.0))
            .text_color(fg_dim)
            .on_click(cx.listener(move |this, _, window, cx| {
                this.open_edit_resource_tab(k_ed.clone(), ns_ed.clone(), nm_ed.clone(), window, cx);
            })),
    );
    let k_del = kind;
    let ns_del = ns;
    let nm_del = name;
    btns.push(
        Button::new(SharedString::from(format!("row-del-{uid}")))
            .ghost()
            .label("Del")
            .accessibility_label("Delete")
            .h(px(24.0))
            .px(px(5.0))
            .text_size(px(11.0))
            .text_color(err)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.modal = Some(ActiveModal::Confirm {
                    title: "Delete Resource".to_string(),
                    body: format!("Delete '{nm_del}'?"),
                    action: ConfirmAction::DeleteResource {
                        kind: k_del.clone(),
                        namespace: ns_del.clone(),
                        name: nm_del.clone(),
                    },
                });
                cx.notify();
            })),
    );
    btns
}

pub fn render_helm_charts(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let border = app.theme.border_faint();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let primary = app.theme.primary();
    let charts = app.helm_charts.clone();

    div()
        .flex_1()
        .h_full()
        .bg(bg)
        .flex()
        .flex_col()
        .child(
            div()
                .flex()
                .justify_between()
                .items_center()
                .px(px(14.0))
                .py(px(10.0))
                .border_b_1()
                .border_color(border)
                .child(div().text_size(px(16.0)).text_color(fg).child("Helm Charts"))
                .child(
                    Button::new("hc-refresh")
                        .label("Refresh")
                        .accessibility_label("Refresh Helm Charts")
                        .px(px(10.0))
                        .py(px(4.0))
                        .border_1()
                        .border_color(border)
                        .text_color(fg)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.refresh_helm_charts();
                            cx.notify();
                        })),
                ),
        )
        .child(
            div()
                .id("hc-list-scroll")
                .flex_1()
                .overflow_y_scroll()
                .p(px(12.0))
                .flex()
                .flex_col()
                .gap(px(6.0))
                .children(if charts.is_empty() {
                    vec![
                        div()
                            .text_size(px(13.0))
                            .text_color(fg_dim)
                            .child("No Helm charts indexed. Configure Helm repos under Preferences → Kubernetes."),
                    ]
                } else {
                    charts
                        .into_iter()
                        .take(300)
                        .map(|c| {
                            let repo = c.repo.clone();
                            let name = c.name.clone();
                            let ver = c.version.clone();
                            let repo_i = repo.clone();
                            let name_i = name.clone();
                            let ver_i = ver.clone();
                            div()
                                .px(px(12.0))
                                .py(px(8.0))
                                .border_1()
                                .border_color(border)
                                .rounded(px(4.0))
                                .flex()
                                .justify_between()
                                .items_center()
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .child(
                                            Button::new(SharedString::from(format!("hc-{repo}-{name}")))
                                                .label(format!("{repo}/{name}"))
                                                .accessibility_label(format!("{repo}/{name}"))
                                                .justify_start()
                                                .text_color(fg)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.open_helm_chart_drawer(
                                                        repo.clone(),
                                                        name.clone(),
                                                        cx,
                                                    );
                                                })),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.0))
                                                .text_color(fg_dim)
                                                .child(format!("v{ver} — {}", c.description)),
                                        ),
                                )
                                .child(
                                    Button::new(SharedString::from(format!("hc-ins-{repo_i}-{name_i}")))
                                        .label("Install")
                                        .accessibility_label("Install Chart")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(px(4.0))
                                        .bg(primary)
                                        .text_color(gpui_kit::white())
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.open_install_chart_tab(
                                                repo_i.clone(),
                                                name_i.clone(),
                                                ver_i.clone(),
                                                vec![ver_i.clone()],
                                                "# Override values\n".to_string(),
                                                window,
                                                cx,
                                            );
                                        })),
                                )
                        })
                        .collect()
                }),
        )
}

pub fn render_helm_releases(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let border = app.theme.border_faint();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let primary = app.theme.primary();
    let err = app.theme.err();
    let rels = app.helm_releases.clone();

    div()
        .flex_1()
        .h_full()
        .bg(bg)
        .flex()
        .flex_col()
        .child(
            div()
                .flex()
                .justify_between()
                .items_center()
                .px(px(14.0))
                .py(px(10.0))
                .border_b_1()
                .border_color(border)
                .child(div().text_size(px(16.0)).text_color(fg).child("Helm Releases"))
                .child(
                    Button::new("hr-refresh")
                        .label("Refresh")
                        .accessibility_label("Refresh Releases")
                        .px(px(10.0))
                        .py(px(4.0))
                        .border_1()
                        .border_color(border)
                        .text_color(fg)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.refresh_helm_releases();
                            cx.notify();
                        })),
                ),
        )
        .child(
            div()
                .id("hr-list-scroll")
                .flex_1()
                .overflow_y_scroll()
                .p(px(12.0))
                .flex()
                .flex_col()
                .gap(px(6.0))
                .children(if rels.is_empty() {
                    vec![
                        div()
                            .text_size(px(13.0))
                            .text_color(fg_dim)
                            .child("No Helm releases found."),
                    ]
                } else {
                    rels.into_iter()
                        .map(|r| {
                            let ns = r.namespace.clone();
                            let name = r.name.clone();
                            let ns_d = ns.clone();
                            let nm_d = name.clone();
                            let ns_u = ns.clone();
                            let nm_u = name.clone();
                            let chart_u = r.chart_name.clone();
                            let ver_u = r.chart_version.clone();
                            let ns_rm = ns.clone();
                            let nm_rm = name.clone();
                            div()
                                .px(px(12.0))
                                .py(px(8.0))
                                .border_1()
                                .border_color(border)
                                .rounded(px(4.0))
                                .flex()
                                .justify_between()
                                .items_center()
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .child(
                                            Button::new(SharedString::from(format!("hr-{ns}-{name}")))
                                                .label(format!("{ns}/{name}"))
                                                .accessibility_label(name.clone())
                                                .justify_start()
                                                .text_color(fg)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.open_helm_release_drawer(
                                                        ns_d.clone(),
                                                        nm_d.clone(),
                                                        cx,
                                                    );
                                                })),
                                        )
                                        .child(
                                            div().text_size(px(11.0)).text_color(fg_dim).child(
                                                format!(
                                                    "{} v{} · rev {} · {:?}",
                                                    r.chart_name, r.chart_version, r.revision, r.status
                                                ),
                                            ),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .gap(px(6.0))
                                        .child(
                                            Button::new(SharedString::from(format!("hr-upg-{ns_u}-{nm_u}")))
                                                .label("Upgrade")
                                                .accessibility_label("Upgrade Release")
                                                .px(px(8.0))
                                                .py(px(3.0))
                                                .text_color(primary)
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    this.open_upgrade_chart_tab(
                                                        ns_u.clone(),
                                                        nm_u.clone(),
                                                        chart_u.clone(),
                                                        ver_u.clone(),
                                                        String::new(),
                                                        window,
                                                        cx,
                                                    );
                                                })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!("hr-del-{ns_rm}-{nm_rm}")))
                                                .label("Uninstall")
                                                .accessibility_label("Uninstall Release")
                                                .px(px(8.0))
                                                .py(px(3.0))
                                                .text_color(err)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.modal = Some(ActiveModal::Confirm {
                                                        title: "Uninstall Release".to_string(),
                                                        body: format!("Uninstall Helm release '{ns_rm}/{nm_rm}'?"),
                                                        action: ConfirmAction::UninstallHelmRelease {
                                                            namespace: ns_rm.clone(),
                                                            name: nm_rm.clone(),
                                                        },
                                                    });
                                                    cx.notify();
                                                })),
                                        ),
                                )
                        })
                        .collect()
                }),
        )
}

pub fn render_port_forwarding(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let border = app.theme.border_faint();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let ok = app.theme.ok();
    let err = app.theme.err();
    let items = app.port_forwards.clone();

    div()
        .flex_1()
        .h_full()
        .bg(bg)
        .p(px(16.0))
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(div().text_size(px(18.0)).text_color(fg).child("Port Forwarding"))
        .children(if items.is_empty() {
            vec![
                div()
                    .text_size(px(13.0))
                    .text_color(fg_dim)
                    .child("No active port forwards. Click 'PF' on any Pod or Service row to forward a port."),
            ]
        } else {
            items
                .into_iter()
                .map(|pf| {
                    let id_rm = pf.id.clone();
                    div()
                        .p(px(10.0))
                        .border_1()
                        .border_color(border)
                        .rounded(px(4.0))
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(
                            div().text_size(px(12.0)).text_color(fg).child(format!(
                                "{}/{} ({})  :{} → 127.0.0.1:{}",
                                pf.spec.namespace,
                                pf.spec.name,
                                pf.spec.kind,
                                pf.spec.remote_port,
                                pf.bound_local_port
                            )),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(if matches!(
                                            pf.status,
                                            kh_core::PortForwardStatus::Active
                                        ) {
                                            ok
                                        } else {
                                            fg_dim
                                        })
                                        .child(format!("{:?}", pf.status)),
                                )
                                .child(
                                    Button::new(SharedString::from(format!("pf-rm-{id_rm}")))
                                        .label("Remove")
                                        .accessibility_label("Remove Port Forward")
                                        .text_size(px(11.0))
                                        .text_color(err)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(client) = &this.active_client {
                                                client.port_forwards().remove(&id_rm);
                                                this.port_forwards = client.port_forwards().list();
                                            }
                                            cx.notify();
                                        })),
                                ),
                        )
                })
                .collect()
        })
}

pub fn render_drawer(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.content_bg();
    let sub_bg = app.theme.drawer_subtitle_bg();
    let border = app.theme.border();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let primary = app.theme.primary();
    let err = app.theme.err();
    let target = app.drawer.target.clone();

    let (header_title, content) = match target {
        Some(DrawerTarget::KubeObject {
            kind,
            namespace,
            name,
            ..
        }) => {
            let ns_str = namespace.clone().unwrap_or_default();
            let title = format!("{}: {name}", kind.display_name());
            let mut body = div().flex().flex_col().gap(px(10.0)).p(px(14.0));
            if app.drawer.loading {
                body = body.child(div().text_color(fg_dim).child("Loading resource details..."));
            } else if let Some(e) = &app.drawer.error {
                body = body.child(div().text_color(err).child(e.clone()));
            } else if let Some(obj) = &app.drawer.raw_object {
                let api_ver = obj.get("apiVersion").and_then(|v| v.as_str()).unwrap_or("-");
                let uid = obj.pointer("/metadata/uid").and_then(|v| v.as_str()).unwrap_or("-");
                let rv = obj.pointer("/metadata/resourceVersion").and_then(|v| v.as_str()).unwrap_or("-");
                body = body
                    .child(
                        div()
                            .p(px(8.0))
                            .rounded(px(4.0))
                            .bg(sub_bg)
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .text_size(px(12.0))
                            .text_color(fg)
                            .child(format!("Name: {name}"))
                            .child(format!("Namespace: {}", if ns_str.is_empty() { "(cluster)" } else { &ns_str }))
                            .child(format!("API Version: {api_ver}"))
                            .child(format!("UID: {uid}"))
                            .child(format!("ResourceVersion: {rv}")),
                    );

                // Secret base64 reveal/hide rows
                if matches!(kind, ResourceKind::Secrets)
                    && let Some(data_map) = obj.get("data").and_then(|v| v.as_object())
                {
                    body = body.child(div().text_size(px(13.0)).text_color(fg).child("Data"));
                    for (k, v) in data_map {
                        let raw_b64 = v.as_str().unwrap_or("");
                        let revealed = app.drawer.secret_revealed.contains(k);
                        let shown = if revealed {
                            use base64::Engine;
                            base64::engine::general_purpose::STANDARD
                                .decode(raw_b64)
                                .ok()
                                .and_then(|b| String::from_utf8(b).ok())
                                .unwrap_or_else(|| raw_b64.to_string())
                        } else {
                            "••••••••••••".to_string()
                        };
                        let k_tog = k.clone();
                        body = body.child(
                            div()
                                .p(px(6.0))
                                .border_1()
                                .border_color(border)
                                .rounded(px(4.0))
                                .flex()
                                .justify_between()
                                .items_center()
                                .text_size(px(11.0))
                                .child(div().text_color(fg).child(format!("{k}: {shown}")))
                                .child(
                                    Button::new(SharedString::from(format!("sec-rev-{k_tog}")))
                                        .label(if revealed { "Hide" } else { "Reveal" })
                                        .accessibility_label("Toggle secret visibility")
                                        .text_color(primary)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if this.drawer.secret_revealed.contains(&k_tog) {
                                                this.drawer.secret_revealed.remove(&k_tog);
                                            } else {
                                                this.drawer.secret_revealed.insert(k_tog.clone());
                                            }
                                            cx.notify();
                                        })),
                                ),
                        );
                    }
                }

                // Events
                if !app.drawer.events.is_empty() {
                    body = body.child(div().text_size(px(13.0)).text_color(fg).child("Events"));
                    for ev in app.drawer.events.iter().take(15) {
                        let reason = ev.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                        let msg = ev.get("message").and_then(|v| v.as_str()).unwrap_or("");
                        body = body.child(
                            div()
                                .p(px(6.0))
                                .bg(sub_bg)
                                .rounded(px(4.0))
                                .text_size(px(11.0))
                                .text_color(fg_dim)
                                .child(format!("{reason}: {msg}")),
                        );
                    }
                }

                // Raw JSON preview
                let preview = serde_json::to_string_pretty(obj).unwrap_or_default();
                let preview_trunc: String = preview.chars().take(4000).collect();
                body = body.child(
                    div()
                        .p(px(8.0))
                        .bg(app.theme.logs_bg())
                        .rounded(px(4.0))
                        .text_size(px(11.0))
                        .text_color(app.theme.logs_fg())
                        .child(preview_trunc),
                );
            }

            let k_ed = kind.clone();
            let ns_ed = namespace.clone();
            let nm_ed = name.clone();
            let actions = div()
                .flex()
                .gap(px(8.0))
                .px(px(14.0))
                .py(px(8.0))
                .border_b_1()
                .border_color(border)
                .child(
                    Button::new("drw-edit-yaml")
                        .label("Edit YAML")
                        .accessibility_label("Edit YAML")
                        .px(px(10.0))
                        .py(px(4.0))
                        .bg(primary)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.open_edit_resource_tab(
                                k_ed.clone(),
                                ns_ed.clone(),
                                nm_ed.clone(),
                                window,
                                cx,
                            );
                        })),
                )
                .child(
                    Button::new("drw-copy-title")
                        .label("Copy Title")
                        .accessibility_label("Copy Title")
                        .px(px(10.0))
                        .py(px(4.0))
                        .border_1()
                        .border_color(border)
                        .text_color(fg)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(gpui_kit::ClipboardItem::new_string(
                                name.clone(),
                            ));
                            this.notify(NotificationStatus::Ok, "Copied title to clipboard");
                            cx.notify();
                        })),
                );
            (title, div().flex().flex_col().child(actions).child(body))
        }
        Some(DrawerTarget::HelmChart { repo, name }) => {
            let title = format!("Chart: {repo}/{name}");
            let readme = app
                .drawer
                .helm_chart_readme
                .clone()
                .unwrap_or_else(|| "No README available.".to_string());
            let ver = app
                .drawer
                .helm_chart_selected_version
                .clone()
                .unwrap_or_default();
            let vers = app.drawer.helm_chart_versions.clone();
            (
                title,
                div()
                    .p(px(14.0))
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        Button::new("drw-hc-install")
                            .label("Install Chart")
                            .accessibility_label("Install Chart")
                            .px(px(12.0))
                            .py(px(5.0))
                            .bg(primary)
                            .text_color(gpui_kit::white())
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.open_install_chart_tab(
                                    repo.clone(),
                                    name.clone(),
                                    ver.clone(),
                                    vers.clone(),
                                    "# override values\n".to_string(),
                                    window,
                                    cx,
                                );
                            })),
                    )
                    .child(
                        div()
                            .p(px(8.0))
                            .bg(app.theme.logs_bg())
                            .text_size(px(11.0))
                            .text_color(app.theme.logs_fg())
                            .child(readme.chars().take(6000).collect::<String>()),
                    ),
            )
        }
        Some(DrawerTarget::HelmRelease { namespace, name }) => {
            let title = format!("Release: {namespace}/{name}");
            let notes = app
                .drawer
                .helm_release_details
                .as_ref()
                .map(|d| d.notes.clone())
                .unwrap_or_default();
            let revs = app.drawer.helm_release_revisions.clone();
            (
                title,
                div()
                    .p(px(14.0))
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        Button::new("drw-hr-rollback")
                            .label("Rollback...")
                            .accessibility_label("Rollback Release")
                            .px(px(12.0))
                            .py(px(5.0))
                            .border_1()
                            .border_color(border)
                            .text_color(fg)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let sel = revs.first().map(|r| r.revision).unwrap_or(1);
                                this.modal = Some(ActiveModal::HelmReleaseRollback {
                                    namespace: namespace.clone(),
                                    name: name.clone(),
                                    revisions: revs.clone(),
                                    selected_revision: sel,
                                });
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .p(px(8.0))
                            .bg(app.theme.logs_bg())
                            .text_size(px(11.0))
                            .text_color(app.theme.logs_fg())
                            .child(notes),
                    ),
            )
        }
        Some(DrawerTarget::CatalogEntity { uid }) => {
            let ent = app.catalog.entities().iter().find(|e| e.metadata.uid == uid);
            let title = ent.map(|e| e.metadata.name.clone()).unwrap_or(uid);
            let desc = ent
                .and_then(|e| e.metadata.description.clone())
                .unwrap_or_default();
            (
                title,
                div().p(px(14.0)).text_size(px(12.0)).text_color(fg_dim).child(desc),
            )
        }
        None => ("Details".to_string(), div()),
    };

    div()
        .w(px(app.drawer.width))
        .h_full()
        .bg(bg)
        .border_l_1()
        .border_color(border)
        .flex()
        .flex_col()
        .child(
            div()
                .h(px(40.0))
                .px(px(14.0))
                .flex()
                .items_center()
                .justify_between()
                .bg(sub_bg)
                .border_b_1()
                .border_color(border)
                .child(div().text_size(px(13.0)).text_color(fg).child(header_title))
                .child(
                    Button::new("drw-close")
                        .label("×")
                        .accessibility_label("Close Drawer")
                        .text_color(fg)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.drawer.open = false;
                            cx.notify();
                        })),
                ),
        )
        .child(
            div()
                .id("drawer-body-scroll")
                .flex_1()
                .overflow_y_scroll()
                .child(content),
        )
}

fn first_ns(app: &KubeHorizonApp) -> String {
    app.selected_namespaces
        .iter()
        .next()
        .cloned()
        .or_else(|| app.active_namespaces.first().cloned())
        .unwrap_or_else(|| "default".to_string())
}

fn format_age(created_at: Option<&str>) -> String {
    let Some(raw) = created_at else {
        return "-".to_string();
    };
    let Ok(ts) = raw.parse::<jiff::Timestamp>() else {
        return "-".to_string();
    };
    let secs = (jiff::Timestamp::now().as_second() - ts.as_second()).max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86400)
    }
}
