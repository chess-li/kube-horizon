//! OpenLens application chrome: TopBar (40px), Hotbar (75px, 12 slots), StatusBar (21px),
//! Resizable Cluster Sidebar (Appendix A 11 categories / 43 views + dynamic CRDs),
//! ClusterStatus connecting screen, Command Palette overlay, and Toast Notification stack.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::{
    Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, Window, div, px,
};
use kh_core::{
    BROWSE_ALL_CATEGORY_ID, CATEGORY_KUBERNETES_CLUSTERS, ClusterStatusPhase,
    NotificationStatus, ResourceKind, SidebarNode,
};

use crate::app_state::{AppRoute, EntitySettingsTab, KubeHorizonApp, PreferencesTab, TerminalTabKind};

pub fn icon_btn(
    id: impl Into<SharedString>,
    text: impl Into<SharedString>,
    aria_label: impl Into<SharedString>,
    fg: gpui_kit::Hsla,
    _hover: gpui_kit::Hsla,
) -> Button {
    let id_str = id.into();
    let label_str = aria_label.into();
    Button::new(id_str)
        .ghost()
        .label(text.into())
        .accessibility_label(label_str)
        .text_color(fg)
        .px(px(8.0))
        .py(px(3.0))
        .rounded(px(4.0))
}

pub fn render_topbar(app: &mut KubeHorizonApp, _window: &mut Window, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.topbar_bg();
    let border = app.theme.border_faint();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let hover = app.theme.hover_bg();
    let can_back = !app.history_back.is_empty();
    let can_fwd = !app.history_forward.is_empty();

    let title = match &app.route {
        AppRoute::Welcome => "Kube Horizon — Welcome".to_string(),
        AppRoute::Catalog { .. } => "Kube Horizon — Catalog".to_string(),
        AppRoute::AddCluster => "Kube Horizon — Add Clusters".to_string(),
        AppRoute::Preferences { tab } => format!("Preferences — {}", tab.label()),
        AppRoute::Extensions => "Extensions".to_string(),
        AppRoute::EntitySettings { tab, .. } => format!("Cluster Settings — {}", tab.label()),
        AppRoute::ClusterView { cluster_id, kind } => {
            let cname = app
                .clusters
                .get(cluster_id)
                .map(|c| c.display_name())
                .unwrap_or("Cluster");
            format!("{cname}  /  {}", kind.display_name())
        }
    };

    div()
        .h(px(40.0))
        .w_full()
        .flex()
        .items_center()
        .justify_between()
        .px(px(8.0))
        .bg(bg)
        .border_b_1()
        .border_color(border)
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(4.0))
                .child(
                    icon_btn("topbar-menu", "☰", "Application Menu", fg, hover).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.app_menu_open = !this.app_menu_open;
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    icon_btn("topbar-home", "⌂", "Home", fg, hover).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.navigate(
                                AppRoute::Catalog {
                                    category: BROWSE_ALL_CATEGORY_ID.to_string(),
                                },
                                cx,
                            );
                        },
                    )),
                )
                .child(
                    icon_btn(
                        "topbar-back",
                        "←",
                        "Back",
                        if can_back { fg } else { fg_dim },
                        hover,
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.navigate_back(cx))),
                )
                .child(
                    icon_btn(
                        "topbar-forward",
                        "→",
                        "Forward",
                        if can_fwd { fg } else { fg_dim },
                        hover,
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.navigate_forward(cx))),
                ),
        )
        .child(
            div()
                .text_size(px(13.0))
                .text_color(fg)
                .child(title),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    icon_btn("topbar-palette", "⌘P", "Command Palette", fg, hover).on_click(
                        cx.listener(|this, _, window, cx| {
                            this.command_palette_open = !this.command_palette_open;
                            if this.command_palette_open {
                                this.command_query.clear();
                                this.palette_input.update(cx, |i, cx| i.set_value("", window, cx));
                            }
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    icon_btn(
                        "topbar-theme",
                        if app.theme.is_dark() { "☀" } else { "☾" },
                        "Toggle Theme",
                        fg,
                        hover,
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_theme(cx))),
                )
                .child(
                    icon_btn("topbar-prefs", "⚙", "Preferences", fg, hover).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.navigate(
                                AppRoute::Preferences {
                                    tab: PreferencesTab::App,
                                },
                                cx,
                            );
                        }),
                    ),
                )
                .child(
                    icon_btn("topbar-ext", "⊞", "Extensions", fg, hover).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.navigate(AppRoute::Extensions, cx);
                        }),
                    ),
                ),
        )
}

pub fn render_app_menu_popover(
    app: &mut KubeHorizonApp,
    cx: &mut Context<KubeHorizonApp>,
) -> impl IntoElement {
    let bg = app.theme.dialog_bg();
    let border = app.theme.border();
    let fg = app.theme.text_primary();
    let hover = app.theme.hover_bg();

    div()
        .absolute()
        .top(px(40.0))
        .left(px(8.0))
        .w(px(220.0))
        .bg(bg)
        .border_1()
        .border_color(border)
        .rounded(px(6.0))
        .py(px(4.0))
        .flex()
        .flex_col()
        .child(
            menu_item("app-menu-catalog", "Catalog", fg, hover).on_click(cx.listener(
                |this, _, _, cx| {
                    this.navigate(
                        AppRoute::Catalog {
                            category: BROWSE_ALL_CATEGORY_ID.to_string(),
                        },
                        cx,
                    );
                },
            )),
        )
        .child(
            menu_item("app-menu-add-cluster", "Add Cluster from YAML", fg, hover).on_click(
                cx.listener(|this, _, _, cx| this.navigate(AppRoute::AddCluster, cx)),
            ),
        )
        .child(
            menu_item("app-menu-prefs", "Preferences", fg, hover).on_click(cx.listener(
                |this, _, _, cx| {
                    this.navigate(
                        AppRoute::Preferences {
                            tab: PreferencesTab::App,
                        },
                        cx,
                    );
                },
            )),
        )
        .child(
            menu_item("app-menu-exts", "Extensions", fg, hover)
                .on_click(cx.listener(|this, _, _, cx| this.navigate(AppRoute::Extensions, cx))),
        )
        .child(
            menu_item("app-menu-welcome", "Welcome Page", fg, hover)
                .on_click(cx.listener(|this, _, _, cx| this.navigate(AppRoute::Welcome, cx))),
        )
        .child(
            menu_item("app-menu-terminal", "New Terminal", fg, hover).on_click(cx.listener(
                |this, _, _, cx| {
                    this.app_menu_open = false;
                    this.open_terminal_tab("Terminal".to_string(), TerminalTabKind::Local, cx);
                },
            )),
        )
        .child(
            menu_item("app-menu-create", "Create Resource", fg, hover).on_click(cx.listener(
                |this, _, window, cx| {
                    this.app_menu_open = false;
                    this.open_create_resource_tab(window, cx);
                },
            )),
        )
        .child(
            menu_item("app-menu-quit", "Quit Kube Horizon", app.theme.err(), hover).on_click(
                cx.listener(|_, _, _, cx| {
                    cx.quit();
                }),
            ),
        )
}

pub fn menu_item(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    fg: gpui_kit::Hsla,
    _hover: gpui_kit::Hsla,
) -> Button {
    let label_str = label.into();
    Button::new(id.into())
        .ghost()
        .label(label_str.clone())
        .accessibility_label(label_str)
        .w_full()
        .justify_start()
        .px(px(12.0))
        .py(px(6.0))
        .text_size(px(12.0))
        .text_color(fg)
}

pub fn render_hotbar(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.hotbar_bg();
    let border = app.theme.border_faint();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_dim();
    let cell_bg = app.theme.hotbar_cell_bg();
    let cell_outline = app.theme.hotbar_cell_outline();
    let primary = app.theme.primary();
    let ok = app.theme.ok();
    let warn = app.theme.warn();
    let hover = app.theme.hover_bg();

    let slots = app.hotbar_slot_entities();
    let active_hb_name = app.hotbars.active_hotbar().name.clone();
    let active_hb_idx = app
        .hotbars
        .hotbars
        .iter()
        .position(|h| h.id == app.hotbars.active_hotbar().id)
        .unwrap_or(0)
        + 1;
    let hb_count = app.hotbars.hotbars.len();

    let mut slot_list = div()
        .id("hotbar-slots-scroll")
        .flex()
        .flex_col()
        .items_center()
        .gap(px(8.0))
        .flex_1()
        .overflow_y_scroll();

    for (idx, maybe_item) in slots.into_iter().enumerate() {
        let slot_num = idx + 1;
        let aria = format!("Hotbar Slot {slot_num}");
        if let Some((uid, name, maybe_state)) = maybe_item {
            let short: String = name
                .chars()
                .filter(|c| c.is_alphanumeric())
                .take(2)
                .collect::<String>()
                .to_uppercase();
            let short = if short.is_empty() {
                slot_num.to_string()
            } else {
                short
            };
            let is_active = app.active_cluster_id.as_ref().is_some_and(|c| c.0 == uid)
                || (uid == kh_core::CATALOG_ENTITY_UID
                    && matches!(app.route, AppRoute::Catalog { .. }))
                || (uid == kh_core::WELCOME_PAGE_ENTITY_UID
                    && matches!(app.route, AppRoute::Welcome));
            let led_color = maybe_state.map(|st| {
                if st.ready || st.online {
                    ok
                } else if matches!(st.phase, ClusterStatusPhase::Connecting) {
                    warn
                } else {
                    fg_dim
                }
            });

            slot_list = slot_list.child(
                div()
                    .relative()
                    .child(
                        Button::new(SharedString::from(format!("hotbar-slot-{slot_num}")))
                            .ghost()
                            .label(short)
                            .accessibility_label(aria)
                            .w(px(44.0))
                            .h(px(44.0))
                            .px(px(0.0))
                            .py(px(0.0))
                            .rounded(px(8.0))
                            .bg(cell_bg)
                            .border_2()
                            .border_color(if is_active { primary } else { cell_outline })
                            .text_color(fg)
                            .text_size(px(13.0))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_catalog_entity(&uid, cx);
                            })),
                    )
                    .when_some(led_color, |el, col| {
                        el.child(
                            div()
                                .absolute()
                                .top(px(2.0))
                                .right(px(2.0))
                                .w(px(9.0))
                                .h(px(9.0))
                                .rounded_full()
                                .bg(col)
                                .border_1()
                                .border_color(bg),
                        )
                    }),
            );
        } else {
            slot_list = slot_list.child(
                Button::new(SharedString::from(format!("hotbar-slot-{slot_num}")))
                    .ghost()
                    .label("")
                    .accessibility_label(aria)
                    .w(px(44.0))
                    .h(px(44.0))
                    .px(px(0.0))
                    .py(px(0.0))
                    .rounded(px(8.0))
                    .border_1()
                    .border_color(border)
                    ,
            );
        }
    }

    div()
        .w(px(75.0))
        .h_full()
        .flex()
        .flex_col()
        .items_center()
        .py(px(10.0))
        .gap(px(8.0))
        .bg(bg)
        .border_r_1()
        .border_color(border)
        .child(slot_list)
        .child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(2.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(2.0))
                        .child(
                            icon_btn("hb-prev", "‹", "Previous Hotbar", fg, hover).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.hotbars.switch_prev();
                                    this.persist_hotbars();
                                    cx.notify();
                                }),
                            ),
                        )
                        .child(
                            Button::new("hb-selector")
                                .ghost()
                                .label(format!("{active_hb_idx}"))
                                .accessibility_label("Hotbar Switcher")
                                .px(px(6.0))
                                .py(px(2.0))
                                .rounded(px(4.0))
                                .text_size(px(11.0))
                                .text_color(fg)
                                
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.hotbar_selector_open = !this.hotbar_selector_open;
                                    cx.notify();
                                })),
                        )
                        .child(
                            icon_btn("hb-next", "›", "Next Hotbar", fg, hover).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.hotbars.switch_next();
                                    this.persist_hotbars();
                                    cx.notify();
                                }),
                            ),
                        ),
                )
                .child(
                    div()
                        .text_size(px(10.0))
                        .text_color(fg_dim)
                        .child(format!("{active_hb_name} ({hb_count})")),
                ),
        )
}

pub fn render_statusbar(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let border = app.theme.border_faint();
    let fg = app.theme.text_secondary();
    let primary = app.theme.primary();
    let bg = app.theme.secondary_bg();

    let mem_text = match &app.last_memory {
        Some(m) => {
            let mib = m.vm_rss_kib as f64 / 1024.0;
            format!("RSS: {mib:.1} MiB / 500 MiB")
        }
        None => "RSS: --".to_string(),
    };
    let mem_ok = app
        .last_memory
        .as_ref()
        .is_none_or(|m| m.is_within_budget());

    let cluster_status = match &app.active_cluster_id {
        Some(cid) => {
            let cname = app
                .clusters
                .get(cid)
                .map(|c| c.display_name())
                .unwrap_or("Cluster");
            let phase = app
                .cluster_states
                .get(cid)
                .map(|s| format!("{:?}", s.phase))
                .unwrap_or_else(|| "Idle".to_string());
            format!("{cname}: {phase}")
        }
        None => "No active cluster".to_string(),
    };

    let ext_hooks = app.extensions.active_hooks();
    let dock_label = if app.dock.open { "Close Dock" } else { "Open Dock" };

    div()
        .h(px(22.0))
        .w_full()
        .flex()
        .items_center()
        .justify_between()
        .px(px(10.0))
        .bg(bg)
        .border_t_1()
        .border_color(border)
        .text_size(px(11.0))
        .text_color(fg)
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(div().text_color(primary).child(cluster_status))
                .child(div().child(format!("{} rows", app.current_rows.len())))
                .children(
                    ext_hooks
                        .status_bar_items
                        .into_iter()
                        .take(3)
                        .map(|item| div().child(item.label)),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(
                    Button::new("sb-dock-toggle")
                        .ghost()
                        .label(dock_label)
                        .accessibility_label(dock_label)
                        .h(px(18.0))
                        .text_size(px(11.0))
                        .text_color(fg)
                        .px(px(6.0))
                        .py(px(0.0))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.dock.open = !this.dock.open;
                            cx.notify();
                        })),
                )
                .child(
                    div()
                        .text_color(if mem_ok { app.theme.ok() } else { app.theme.err() })
                        .child(mem_text),
                ),
        )
}

pub fn render_sidebar(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.sidebar_bg();
    let border = app.theme.border_faint();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let active_fg = app.theme.sidebar_active();
    let hover = app.theme.sidebar_hover();
    let active_bg = app.theme.active_row_bg();

    let cluster_id = app.active_cluster_id.clone();
    let cluster_name = cluster_id
        .as_ref()
        .and_then(|id| app.clusters.get(id))
        .map(|c| c.display_name().to_string())
        .unwrap_or_else(|| "Cluster".to_string());

    let active_route_kind = match &app.route {
        AppRoute::ClusterView { kind, .. } => Some(kind.clone()),
        _ => None,
    };

    let nodes = app.active_sidebar_nodes();
    let mut tree_el = div()
        .id("sidebar-tree-scroll")
        .flex()
        .flex_col()
        .flex_1()
        .overflow_y_scroll()
        .py(px(4.0));

    for node in nodes {
        tree_el = tree_el.child(render_sidebar_node(
            node,
            0,
            &app.sidebar_expanded,
            active_route_kind.as_ref(),
            cluster_id.as_ref(),
            fg,
            fg_dim,
            active_fg,
            hover,
            active_bg,
            cx,
        ));
    }

    div()
        .w(px(app.sidebar_width))
        .h_full()
        .flex()
        .flex_col()
        .bg(bg)
        .border_r_1()
        .border_color(border)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .px(px(10.0))
                .py(px(8.0))
                .border_b_1()
                .border_color(border)
                .child(
                    Button::new("sidebar-cluster-btn")
                        .ghost()
                        .label(format!("{cluster_name} ▾"))
                        .accessibility_label(cluster_name)
                        .h(px(26.0))
                        .text_size(px(13.0))
                        .text_color(fg)
                        .px(px(4.0))
                        .rounded(px(4.0))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.cluster_menu_open = !this.cluster_menu_open;
                            cx.notify();
                        })),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(2.0))
                        .child(
                            icon_btn("sb-narrow", "−", "Narrow Sidebar", fg_dim, hover).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.sidebar_width = (this.sidebar_width - 24.0).max(150.0);
                                    cx.notify();
                                }),
                            ),
                        )
                        .child(
                            icon_btn("sb-widen", "+", "Widen Sidebar", fg_dim, hover).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.sidebar_width = (this.sidebar_width + 24.0).min(400.0);
                                    cx.notify();
                                }),
                            ),
                        ),
                ),
        )
        .when(app.cluster_menu_open, |el| {
            let cid_settings = cluster_id.clone();
            el.child(
                div()
                    .flex()
                    .flex_col()
                    .bg(app.theme.dialog_bg())
                    .border_b_1()
                    .border_color(border)
                    .py(px(4.0))
                    .child(
                        menu_item("cm-settings", "Cluster Settings", fg, hover).on_click(
                            cx.listener(move |this, _, _, cx| {
                                if let Some(cid) = &cid_settings {
                                    this.navigate(
                                        AppRoute::EntitySettings {
                                            entity_id: cid.0.clone(),
                                            tab: EntitySettingsTab::General,
                                        },
                                        cx,
                                    );
                                }
                            }),
                        ),
                    )
                    .child(
                        menu_item("cm-reconnect", "Reconnect Cluster", fg, hover).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.cluster_menu_open = false;
                                if let Some(cid) = this.active_cluster_id.clone() {
                                    this.activate_cluster(cid);
                                    cx.notify();
                                }
                            }),
                        ),
                    )
                    .child(
                        menu_item("cm-disconnect", "Disconnect", app.theme.err(), hover).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.cluster_menu_open = false;
                                this.disconnect_active_cluster(cx);
                            }),
                        ),
                    ),
            )
        })
        .child(tree_el)
}

#[allow(clippy::too_many_arguments)]
fn render_sidebar_node(
    node: SidebarNode,
    depth: usize,
    expanded: &std::collections::BTreeSet<String>,
    active_kind: Option<&ResourceKind>,
    cluster_id: Option<&kh_core::ClusterId>,
    fg: gpui_kit::Hsla,
    fg_dim: gpui_kit::Hsla,
    active_fg: gpui_kit::Hsla,
    hover: gpui_kit::Hsla,
    active_bg: gpui_kit::Hsla,
    cx: &mut Context<KubeHorizonApp>,
) -> gpui_kit::Div {
    let has_children = !node.children.is_empty();
    let is_expanded = expanded.contains(&node.id);
    let is_selected = node
        .resource_kind
        .as_ref()
        .is_some_and(|k| active_kind == Some(k));
    let indent = px(10.0 + depth as f32 * 14.0);
    let node_id = node.id.clone();
    let node_kind = node.resource_kind.clone();
    let cid_opt = cluster_id.cloned();
    let label = node.title.clone();
    let display = if has_children {
        format!("{} {}", if is_expanded { "▾" } else { "▸" }, label)
    } else {
        label.clone()
    };

    let mut container = div().flex().flex_col();
    container = container.child(
        Button::new(SharedString::from(format!("nav-{node_id}")))
            .ghost()
            .label(display)
            .accessibility_label(label)
            .w_full()
            .justify_start()
            .h(px(28.0))
            .rounded(px(4.0))
            .pl(indent)
            .pr(px(8.0))
            .text_size(px(12.0))
            .text_color(if is_selected {
                active_fg
            } else if depth == 0 {
                fg
            } else {
                fg_dim
            })
            .bg(if is_selected {
                active_bg
            } else {
                gpui_kit::transparent_black()
            })
            
            .on_click(cx.listener(move |this, _, _, cx| {
                if has_children && node_kind.is_none() {
                    if this.sidebar_expanded.contains(&node_id) {
                        this.sidebar_expanded.remove(&node_id);
                    } else {
                        this.sidebar_expanded.insert(node_id.clone());
                    }
                    cx.notify();
                } else if let (Some(kind), Some(cid)) = (node_kind.clone(), cid_opt.clone()) {
                    this.navigate(
                        AppRoute::ClusterView {
                            cluster_id: cid,
                            kind,
                        },
                        cx,
                    );
                }
            })),
    );

    if has_children && is_expanded {
        for child in node.children {
            container = container.child(render_sidebar_node(
                child,
                depth + 1,
                expanded,
                active_kind,
                cluster_id,
                fg,
                fg_dim,
                active_fg,
                hover,
                active_bg,
                cx,
            ));
        }
    }
    container
}

pub fn render_cluster_status(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let primary = app.theme.primary();
    let _hover = app.theme.hover_bg();
    let cid = app.active_cluster_id.clone();
    let logs = cid
        .as_ref()
        .and_then(|id| app.cluster_logs.get(id))
        .cloned()
        .unwrap_or_default();
    let phase = cid
        .as_ref()
        .and_then(|id| app.cluster_states.get(id))
        .map(|s| format!("{:?}", s.phase))
        .unwrap_or_else(|| "Connecting".to_string());

    div()
        .flex_1()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(12.0))
        .p(px(24.0))
        .child(
            div()
                .text_size(px(18.0))
                .text_color(fg)
                .child(format!("Cluster status: {phase}")),
        )
        .child(
            div()
                .id("cs-logs-scroll")
                .w(px(560.0))
                .max_h(px(260.0))
                .overflow_y_scroll()
                .bg(app.theme.logs_bg())
                .border_1()
                .border_color(app.theme.border())
                .rounded(px(6.0))
                .p(px(10.0))
                .flex()
                .flex_col()
                .gap(px(3.0))
                .text_size(px(11.0))
                .text_color(app.theme.logs_fg())
                .children(if logs.is_empty() {
                    vec![div().child("Connecting to Kubernetes API server...")]
                } else {
                    logs.into_iter().map(|line| div().child(line)).collect()
                }),
        )
        .child(
            div()
                .flex()
                .gap(px(8.0))
                .child(
                    Button::new("cs-reconnect")
                        .label("Reconnect")
                        .accessibility_label("Reconnect")
                        .px(px(14.0))
                        .py(px(6.0))
                        .rounded(px(4.0))
                        .bg(primary)
                        .text_color(fg)
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(id) = this.active_cluster_id.clone() {
                                this.activate_cluster(id);
                                cx.notify();
                            }
                        })),
                )
                .child(
                    Button::new("cs-catalog")
                        .ghost()
                        .label("Back to Catalog")
                        .accessibility_label("Back to Catalog")
                        .h(px(32.0))
                        .px(px(14.0))
                        .rounded(px(4.0))
                        .border_1()
                        .border_color(app.theme.border())
                        .text_color(fg_dim)
                        
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.navigate(
                                AppRoute::Catalog {
                                    category: CATEGORY_KUBERNETES_CLUSTERS.to_string(),
                                },
                                cx,
                            );
                        })),
                ),
        )
}

pub fn render_command_palette(
    app: &mut KubeHorizonApp,
    _window: &mut Window,
    cx: &mut Context<KubeHorizonApp>,
) -> impl IntoElement {
    let scrim = app.theme.overlay_scrim();
    let bg = app.theme.dialog_bg();
    let border = app.theme.border();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let active_bg = app.theme.active_row_bg();
    let _hover = app.theme.hover_bg();

    let ctx = app.command_context();
    let matches = app.commands.search(&ctx, &app.command_query);
    let visible: Vec<_> = matches.into_iter().take(12).collect();

    div()
        .absolute()
        .top_0()
        .left_0()
        .w_full()
        .h_full()
        .bg(scrim)
        .flex()
        .justify_center()
        .pt(px(80.0))
        .child(
            div()
                .w(px(580.0))
                .max_h(px(440.0))
                .bg(bg)
                .border_1()
                .border_color(border)
                .rounded(px(8.0))
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(
                    div()
                        .p(px(10.0))
                        .border_b_1()
                        .border_color(border)
                        .child(Input::new(&app.palette_input)),
                )
                .child(
                    div()
                        .id("cmd-palette-scroll")
                        .flex()
                        .flex_col()
                        .overflow_y_scroll()
                        .py(px(4.0))
                        .children(visible.into_iter().enumerate().map(|(i, m)| {
                            let is_sel = i == app.command_selected_idx;
                            let action = m.command.action.clone();
                            let title = m.command.title.clone();
                            let id = m.command.id.clone();
                            Button::new(SharedString::from(format!("cmd-{id}")))
                                .ghost()
                                .label(title.clone())
                                .accessibility_label(title)
                                .w_full()
                                .justify_start()
                                .h(px(32.0))
                                .px(px(14.0))
                                .rounded(px(0.0))
                                .text_size(px(13.0))
                                .text_color(fg)
                                .bg(if is_sel {
                                    active_bg
                                } else {
                                    gpui_kit::transparent_black()
                                })
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.execute_command(action.clone(), window, cx);
                                }))
                        })),
                )
                .child(
                    div()
                        .px(px(12.0))
                        .py(px(6.0))
                        .border_t_1()
                        .border_color(border)
                        .flex()
                        .items_center()
                        .justify_between()
                        .text_size(px(11.0))
                        .text_color(fg_dim)
                        .child("Click a command to run")
                        .child(
                            Button::new("palette-close")
                                .ghost()
                                .label("Close (Esc)")
                                .accessibility_label("Close Command Palette")
                                .h(px(22.0))
                                .text_size(px(11.0))
                                .text_color(fg_dim)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.command_palette_open = false;
                                    cx.notify();
                                })),
                        ),
                ),
        )
}

pub fn render_notifications(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let items: Vec<_> = app.notifications.items().iter().cloned().collect();
    if items.is_empty() {
        return div();
    }
    let bg = app.theme.dialog_bg();
    let fg = app.theme.text_primary();
    let ok = app.theme.ok();
    let info = app.theme.info();
    let err = app.theme.err();

    div()
        .absolute()
        .top(px(48.0))
        .right(px(14.0))
        .w(px(360.0))
        .flex()
        .flex_col()
        .gap(px(6.0))
        .children(items.into_iter().map(|n| {
            let accent = match n.status {
                NotificationStatus::Ok => ok,
                NotificationStatus::Info => info,
                NotificationStatus::Error => err,
            };
            let id = n.id.clone();
            div()
                .w_full()
                .overflow_hidden()
                .bg(bg)
                .border_1()
                .border_color(accent)
                .border_l_4()
                .rounded(px(4.0))
                .px(px(10.0))
                .py(px(8.0))
                .flex()
                .items_start()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .text_size(px(12.0))
                        .text_color(fg)
                        .overflow_hidden()
                        .child(n.message),
                )
                .child(
                    Button::new(SharedString::from(format!("toast-x-{id}")))
                        .ghost()
                        .label("×")
                        .accessibility_label("Dismiss notification")
                        .h(px(20.0))
                        .text_color(fg)
                        .px(px(4.0))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.notifications.dismiss(&id);
                            cx.notify();
                        })),
                )
        }))
}

trait WhenExt: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if cond { f(self) } else { self }
    }
    fn when_some<T>(self, opt: Option<T>, f: impl FnOnce(Self, T) -> Self) -> Self {
        match opt {
            Some(v) => f(self, v),
            None => self,
        }
    }
}

impl<T> WhenExt for T {}
