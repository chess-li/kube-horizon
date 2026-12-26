//! Top-level pages: Welcome, Catalog (virtualized table + tabs + Add menu), AddCluster YAML
//! page, SettingLayout (Preferences 6 tabs + Entity Settings 6 tabs), and Extensions Manager.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Editor, Input};
use gpui_kit::{
    Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px, uniform_list,
};
use kh_core::{
    BROWSE_ALL_CATEGORY_ID, CATEGORY_GENERAL, CATEGORY_KUBERNETES_CLUSTERS, CATEGORY_WEB_LINKS,
    CatalogEntityKind, ClusterId, ClusterModel, ExtensionInstallInput, NotificationStatus,
    ThemePreference,
};
use kh_kube::{add_cluster_from_yaml, validate_kubeconfig_yaml};

use crate::app_state::{
    ActiveModal, AppRoute, ConfirmAction, EntitySettingsTab, KubeHorizonApp, PreferencesTab,
};

pub fn render_welcome(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let primary = app.theme.primary();
    let card_bg = app.theme.content_bg();
    let border = app.theme.border();
    let cluster_count = app.clusters.len();

    div()
        .flex_1()
        .h_full()
        .bg(bg)
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(18.0))
        .p(px(32.0))
        .child(
            div()
                .w(px(64.0))
                .h(px(64.0))
                .rounded(px(16.0))
                .bg(primary)
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(28.0))
                .text_color(gpui_kit::white())
                .child("KH"),
        )
        .child(
            div()
                .text_size(px(26.0))
                .text_color(fg)
                .child("Welcome to Kube Horizon"),
        )
        .child(
            div()
                .text_size(px(13.0))
                .text_color(fg_dim)
                .child("GPUI + Rust Kubernetes IDE — OpenLens 6.5.0 feature parity (< 500 MB RAM)"),
        )
        .child(
            div()
                .flex()
                .gap(px(12.0))
                .child(
                    Button::new("welcome-browse-catalog")
                        .label("Browse Clusters in Catalog")
                        .accessibility_label("Browse Clusters in Catalog")
                        .h(px(38.0))
                        .px(px(18.0))
                        .rounded(px(6.0))
                        .bg(primary)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.navigate(
                                AppRoute::Catalog {
                                    category: BROWSE_ALL_CATEGORY_ID.to_string(),
                                },
                                cx,
                            );
                        })),
                )
                .child(
                    Button::new("welcome-add-cluster")
                        .ghost()
                        .label("Add Cluster from YAML")
                        .accessibility_label("Add Cluster from YAML")
                        .h(px(38.0))
                        .px(px(18.0))
                        .rounded(px(6.0))
                        .bg(card_bg)
                        .border_1()
                        .border_color(border)
                        .text_color(fg)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.navigate(AppRoute::AddCluster, cx);
                        })),
                ),
        )
        .child(
            div()
                .mt(px(12.0))
                .px(px(18.0))
                .py(px(12.0))
                .rounded(px(8.0))
                .bg(card_bg)
                .border_1()
                .border_color(border)
                .flex()
                .items_center()
                .gap(px(20.0))
                .text_size(px(12.0))
                .text_color(fg_dim)
                .child(format!("Synced clusters: {cluster_count}"))
                .child("·")
                .child(format!("Built-in YAML templates: {}", app.templates.len()))
                .child("·")
                .child("Shortcuts: Shift+Ctrl+P · Shift+Esc"),
        )
}

pub fn render_catalog(
    app: &mut KubeHorizonApp,
    category: &str,
    cx: &mut Context<KubeHorizonApp>,
) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let header_bg = app.theme.header_bg();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let border = app.theme.border_faint();
    let primary = app.theme.primary();
    let hover = app.theme.hover_bg();
    let active_bg = app.theme.active_row_bg();
    let cat_owned = category.to_string();

    let tabs = [
        (BROWSE_ALL_CATEGORY_ID, "Browse"),
        (CATEGORY_WEB_LINKS, "Web Links"),
        (CATEGORY_KUBERNETES_CLUSTERS, "Clusters"),
        (CATEGORY_GENERAL, "General"),
    ];

    let entities = app.filtered_catalog_entities(category);
    let count = entities.len();
    let entity_rows = entities.clone();
    let ok_col = app.theme.ok();
    let stripe = app.theme.table_stripe();
    let err_col = app.theme.err();

    let list_el = uniform_list(
        "catalog-table",
        count,
        cx.processor(move |this: &mut KubeHorizonApp, range: std::ops::Range<usize>, _window, cx| {
            range
                .filter_map(|idx| entity_rows.get(idx).cloned())
                .enumerate()
                .map(|(offset, ent)| {
                    let row_idx = offset;
                    let uid = ent.metadata.uid.clone();
                    let name = ent.metadata.name.clone();
                    let kind_label = format!("{:?}", ent.kind);
                    let source = if ent.metadata.source.is_empty() {
                        "local".to_string()
                    } else {
                        ent.metadata.source.clone()
                    };
                    let is_cluster = matches!(ent.kind, CatalogEntityKind::KubernetesCluster);
                    let cid = ClusterId(uid.clone());
                    let status = if is_cluster {
                        this.cluster_states
                            .get(&cid)
                            .map(|s| format!("{:?}", s.phase))
                            .unwrap_or_else(|| "Disconnected".to_string())
                    } else {
                        ent.status.phase.clone()
                    };
                    let distro = if is_cluster {
                        this.clusters
                            .get(&cid)
                            .map(|c| format!("{:?}", c.metadata.distribution))
                            .unwrap_or_else(|| "-".to_string())
                    } else {
                        "-".to_string()
                    };
                    let k8s_ver = if is_cluster {
                        this.clusters
                            .get(&cid)
                            .and_then(|c| c.metadata.version.clone())
                            .unwrap_or_else(|| "-".to_string())
                    } else {
                        "-".to_string()
                    };
                    let uid_open = uid.clone();
                    let uid_pin = uid.clone();
                    let name_pin = name.clone();
                    let uid_del = uid.clone();
                    let name_del = name.clone();

                    div()
                        .h(px(36.0))
                        .w_full()
                        .flex()
                        .items_center()
                        .px(px(12.0))
                        .border_b_1()
                        .border_color(border)
                        .bg(if row_idx % 2 == 1 {
                            stripe
                        } else {
                            gpui_kit::transparent_black()
                        })
                        .hover(move |s| s.bg(hover))
                        .text_size(px(12.0))
                        .child(
                            div().w(px(220.0)).text_color(fg).child(
                                Button::new(SharedString::from(format!("cat-open-{uid_open}")))
                                    .ghost()
                                    .label(name)
                                    .accessibility_label(ent.metadata.name.clone())
                                    .justify_start()
                                    .px(px(4.0))
                                    .h(px(28.0))
                                    .text_color(fg)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.open_catalog_entity(&uid_open, cx);
                                    })),
                            ),
                        )
                        .child(div().w(px(150.0)).text_color(fg_dim).child(kind_label))
                        .child(div().w(px(110.0)).text_color(fg_dim).child(source))
                        .child(div().w(px(110.0)).text_color(fg_dim).child(distro))
                        .child(div().w(px(100.0)).text_color(fg_dim).child(k8s_ver))
                        .child(
                            div()
                                .w(px(110.0))
                                .text_color(if status == "Connected" || status == "active" {
                                    ok_col
                                } else {
                                    fg_dim
                                })
                                .child(status),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    Button::new(SharedString::from(format!("cat-pin-{uid_pin}")))
                                        .ghost()
                                        .label("Pin")
                                        .accessibility_label("Pin to Hotbar")
                                        .h(px(24.0))
                                        .px(px(6.0))
                                        .text_size(px(11.0))
                                        .text_color(primary)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let _ = this.hotbars.add_item(
                                                kh_core::HotbarItem::new(
                                                    uid_pin.clone(),
                                                    name_pin.clone(),
                                                    None,
                                                ),
                                                None,
                                            );
                                            this.persist_hotbars();
                                            this.notify(
                                                NotificationStatus::Ok,
                                                format!("Pinned '{name_pin}' to hotbar"),
                                            );
                                            cx.notify();
                                        })),
                                )
                                .child(if is_cluster {
                                    Button::new(SharedString::from(format!("cat-del-{uid_del}")))
                                        .ghost()
                                        .label("Delete")
                                        .accessibility_label("Delete Cluster")
                                        .h(px(24.0))
                                        .px(px(6.0))
                                        .text_size(px(11.0))
                                        .text_color(err_col)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let cid = ClusterId(uid_del.clone());
                                            if let Some(c) = this.clusters.get(&cid) {
                                                let others: Vec<String> = this
                                                    .clusters
                                                    .values()
                                                    .filter(|m| {
                                                        m.kube_config_path == c.kube_config_path
                                                            && m.context_name != c.context_name
                                                    })
                                                    .map(|m| m.context_name.clone())
                                                    .collect();
                                                this.modal = Some(ActiveModal::DeleteCluster {
                                                    cluster_id: cid,
                                                    name: name_del.clone(),
                                                    kubeconfig_path: c.kube_config_path.clone(),
                                                    context_name: c.context_name.clone(),
                                                    selected_replacement: others.first().cloned(),
                                                    remaining_contexts: others,
                                                });
                                                cx.notify();
                                            }
                                        }))
                                } else {
                                    Button::new(SharedString::from(format!("cat-info-{uid_del}")))
                                        .ghost()
                                        .label("Details")
                                        .accessibility_label("Entity Details")
                                        .h(px(24.0))
                                        .px(px(6.0))
                                        .text_size(px(11.0))
                                        .text_color(fg_dim)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.drawer.open = true;
                                            this.drawer.target =
                                                Some(crate::app_state::DrawerTarget::CatalogEntity {
                                                    uid: uid_del.clone(),
                                                });
                                            cx.notify();
                                        }))
                                }),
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
                .px(px(16.0))
                .py(px(12.0))
                .border_b_1()
                .border_color(border)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .children(tabs.into_iter().map(|(id, label)| {
                            let is_active = cat_owned == id;
                            let id_s = id.to_string();
                            Button::new(SharedString::from(format!("cat-tab-{id}")))
                                .ghost()
                                .label(label)
                                .accessibility_label(label)
                                .px(px(12.0))
                                .py(px(5.0))
                                .rounded(px(4.0))
                                .text_size(px(12.0))
                                .text_color(if is_active { primary } else { fg_dim })
                                .bg(if is_active {
                                    active_bg
                                } else {
                                    gpui_kit::transparent_black()
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.navigate(
                                        AppRoute::Catalog {
                                            category: id_s.clone(),
                                        },
                                        cx,
                                    );
                                }))
                        })),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .w(px(240.0))
                                .child(Input::new(&app.catalog_search_input)),
                        )
                        .child(
                            Button::new("catalog-add-btn")
                                .label("+ Add")
                                .accessibility_label("Add")
                                .px(px(12.0))
                                .py(px(5.0))
                                .rounded(px(4.0))
                                .bg(primary)
                                .text_color(gpui_kit::white())
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.catalog_add_menu_open = !this.catalog_add_menu_open;
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(if app.catalog_add_menu_open {
            div()
                .px(px(16.0))
                .py(px(6.0))
                .bg(app.theme.dialog_bg())
                .border_b_1()
                .border_color(border)
                .flex()
                .justify_end()
                .gap(px(8.0))
                .child(
                    Button::new("cat-add-cluster")
                        .label("Add Cluster from YAML")
                        .accessibility_label("Add Cluster from YAML")
                        .px(px(10.0))
                        .py(px(4.0))
                        .text_size(px(12.0))
                        .text_color(fg)
                        .border_1()
                        .border_color(border)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.catalog_add_menu_open = false;
                            this.navigate(AppRoute::AddCluster, cx);
                        })),
                )
                .child(
                    Button::new("cat-add-weblink")
                        .label("Add Web Link")
                        .accessibility_label("Add Web Link")
                        .px(px(10.0))
                        .py(px(4.0))
                        .text_size(px(12.0))
                        .text_color(fg)
                        .border_1()
                        .border_color(border)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.catalog_add_menu_open = false;
                            this.modal_input_a.update(cx, |i, cx| i.set_value("", window, cx));
                            this.modal_input_b.update(cx, |i, cx| i.set_value("https://", window, cx));
                            this.modal = Some(ActiveModal::WeblinkAdd);
                            cx.notify();
                        })),
                )
        } else {
            div()
        })
        .child(
            div()
                .h(px(32.0))
                .px(px(12.0))
                .flex()
                .items_center()
                .bg(header_bg)
                .border_b_1()
                .border_color(border)
                .text_size(px(11.0))
                .text_color(fg_dim)
                .child(div().w(px(220.0)).child("Name"))
                .child(div().w(px(150.0)).child("Kind"))
                .child(div().w(px(110.0)).child("Source"))
                .child(div().w(px(110.0)).child("Distro"))
                .child(div().w(px(100.0)).child("Version"))
                .child(div().w(px(110.0)).child("Status"))
                .child(div().child("Actions")),
        )
        .child(if count == 0 {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(fg_dim)
                .child("No matching catalog entities. Click '+ Add' to import a kubeconfig.")
        } else {
            div().flex_1().flex().flex_col().child(list_el)
        })
}

pub fn render_add_cluster(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let border = app.theme.border();
    let primary = app.theme.primary();
    let err = app.theme.err();
    let err_msg = app.add_cluster_error.clone();

    div()
        .flex_1()
        .h_full()
        .bg(bg)
        .flex()
        .flex_col()
        .p(px(24.0))
        .gap(px(12.0))
        .child(
            div()
                .flex()
                .justify_between()
                .items_center()
                .child(
                    div()
                        .text_size(px(20.0))
                        .text_color(fg)
                        .child("Add Clusters from Kubeconfig YAML"),
                )
                .child(
                    Button::new("ac-close")
                        .label("Back")
                        .accessibility_label("Back")
                        .px(px(10.0))
                        .py(px(5.0))
                        .border_1()
                        .border_color(border)
                        .text_color(fg_dim)
                        .on_click(cx.listener(|this, _, _, cx| this.navigate_back(cx))),
                ),
        )
        .child(
            div()
                .flex_1()
                .border_1()
                .border_color(border)
                .rounded(px(6.0))
                .overflow_hidden()
                .child(Editor::new(&app.add_cluster_editor)),
        )
        .child(if let Some(msg) = err_msg {
            div().text_size(px(12.0)).text_color(err).child(msg)
        } else {
            div()
        })
        .child(
            div()
                .flex()
                .justify_end()
                .gap(px(10.0))
                .child(
                    Button::new("ac-validate")
                        .label("Validate YAML")
                        .accessibility_label("Validate YAML")
                        .px(px(14.0))
                        .py(px(7.0))
                        .border_1()
                        .border_color(border)
                        .text_color(fg)
                        .on_click(cx.listener(|this, _, _, cx| {
                            let yaml = this.add_cluster_editor.read(cx).value().to_string();
                            let res = validate_kubeconfig_yaml(&yaml);
                            if res.valid {
                                this.add_cluster_error = None;
                                this.notify(
                                    NotificationStatus::Ok,
                                    format!(
                                        "Valid kubeconfig ({} context(s))",
                                        res.valid_contexts.len()
                                    ),
                                );
                            } else {
                                this.add_cluster_error = Some(res.errors.join("; "));
                            }
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("ac-submit")
                        .label("Add Clusters")
                        .accessibility_label("Add Clusters")
                        .px(px(16.0))
                        .py(px(7.0))
                        .rounded(px(4.0))
                        .bg(primary)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(|this, _, _, cx| {
                            let yaml = this.add_cluster_editor.read(cx).value().to_string();
                            let cfg_dir = this.persistence.config_dir();
                            match add_cluster_from_yaml(cfg_dir, &yaml) {
                                Ok(added) => {
                                    this.add_cluster_error = None;
                                    for spec in added.contexts {
                                        let model = ClusterModel::new(
                                            spec.kubeconfig_path.to_string_lossy().to_string(),
                                            spec.context_name.clone(),
                                        );
                                        let st = kh_core::ClusterState::default();
                                        this.catalog.upsert_entity(
                                            kh_core::CatalogEntity::from_cluster(&model, Some(&st)),
                                        );
                                        this.cluster_manager.register_cluster(model.clone());
                                        this.cluster_states.insert(model.id.clone(), st);
                                        this.clusters.insert(model.id.clone(), model);
                                    }
                                    this.notify(
                                        NotificationStatus::Ok,
                                        "Added cluster kubeconfig (0o600)",
                                    );
                                    this.navigate(
                                        AppRoute::Catalog {
                                            category: CATEGORY_KUBERNETES_CLUSTERS.to_string(),
                                        },
                                        cx,
                                    );
                                }
                                Err(e) => {
                                    this.add_cluster_error = Some(e.to_string());
                                    cx.notify();
                                }
                            }
                        })),
                ),
        )
}

pub fn render_preferences(
    app: &mut KubeHorizonApp,
    tab: PreferencesTab,
    cx: &mut Context<KubeHorizonApp>,
) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let sidebar_bg = app.theme.sidebar_bg();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let border = app.theme.border_faint();
    let primary = app.theme.primary();
    let _hover = app.theme.hover_bg();
    let active_bg = app.theme.active_row_bg();

    let body = match tab {
        PreferencesTab::App => div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(div().text_size(px(16.0)).text_color(fg).child("Appearance & App"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(div().text_color(fg_dim).child("Theme:"))
                    .children([
                        (ThemePreference::Dark, "Dark"),
                        (ThemePreference::Light, "Light"),
                        (ThemePreference::System, "Sync with computer"),
                    ].into_iter().map(|(pref, label)| {
                        let active = app.user_prefs.color_theme == pref;
                        Button::new(SharedString::from(format!("pref-theme-{label}")))
                            .ghost()
                            .label(label)
                            .accessibility_label(label)
                            .h(px(30.0))
                            .px(px(12.0))
                            .rounded(px(4.0))
                            .bg(if active { primary } else { app.theme.button_default_bg() })
                            .text_color(if active { gpui_kit::white() } else { fg })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.set_theme_preference(pref, cx);
                            }))
                    })),
            )
            .child(div().text_color(fg_dim).text_size(px(12.0)).child(format!(
                "Timezone: {}  ·  Update Channel: {:?}",
                app.user_prefs.locale_timezone, app.user_prefs.update_channel
            )))
            .child(
                div().flex().pt(px(8.0)).child(
                    Button::new("pref-reset")
                        .ghost()
                        .label("Reset Preferences")
                        .accessibility_label("Reset Preferences")
                        .h(px(32.0))
                        .px(px(14.0))
                        .rounded(px(4.0))
                        .border_1()
                        .border_color(app.theme.err())
                        .text_color(app.theme.err())
                        .on_click(cx.listener(|this, _, _, cx| {
                        this.modal = Some(ActiveModal::Confirm {
                            title: "Reset Preferences".to_string(),
                            body: "Reset all user preferences to defaults?".to_string(),
                            action: ConfirmAction::ResetPreferences,
                        });
                        cx.notify();
                    })),
                ),
            ),
        PreferencesTab::Proxy => div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(div().text_size(px(16.0)).text_color(fg).child("HTTP / HTTPS Proxy"))
            .child(div().text_size(px(12.0)).text_color(fg_dim).child(format!(
                "Current HTTPS Proxy: {}",
                app.user_prefs.https_proxy.as_deref().unwrap_or("(none)")
            )))
            .child(div().text_size(px(12.0)).text_color(fg_dim).child(format!(
                "Allow untrusted CAs: {}",
                app.user_prefs.allow_untrusted_cas
            )))
            .child(
                Button::new("pref-toggle-ca")
                    .label("Toggle Allow Untrusted CAs")
                    .accessibility_label("Toggle Allow Untrusted CAs")
                    .px(px(12.0))
                    .py(px(5.0))
                    .border_1()
                    .border_color(border)
                    .text_color(fg)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.user_prefs.allow_untrusted_cas = !this.user_prefs.allow_untrusted_cas;
                        this.persist_user_prefs();
                        cx.notify();
                    })),
            ),
        PreferencesTab::Kubernetes => div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(div().text_size(px(16.0)).text_color(fg).child("Kubernetes & Helm"))
            .child(div().text_size(px(12.0)).text_color(fg_dim).child(format!(
                "Kubectl auto-download: {}  ·  Mirror: {:?}",
                app.user_prefs.download_kubectl_binaries, app.user_prefs.download_mirror
            )))
            .child(div().text_size(px(12.0)).text_color(fg_dim).child(format!(
                "Kubeconfig sync paths: {}",
                app.user_prefs.sync_kubeconfig_entries.len()
            )))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(div().text_size(px(14.0)).text_color(fg).child("Helm Repositories"))
                    .child(
                        Button::new("pref-add-helm-repo")
                            .label("+ Add Custom Repo")
                            .accessibility_label("Add Custom Helm Repo")
                            .px(px(10.0))
                            .py(px(4.0))
                            .bg(primary)
                            .text_color(gpui_kit::white())
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.modal_input_a.update(cx, |i, cx| i.set_value("", window, cx));
                                this.modal_input_b.update(cx, |i, cx| i.set_value("https://", window, cx));
                                this.modal = Some(ActiveModal::AddCustomHelmRepo);
                                cx.notify();
                            })),
                    ),
            )
            .children(app.helm_repos.iter().map(|r| {
                let rname = r.name.clone();
                let rname_rm = r.name.clone();
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .p(px(8.0))
                    .border_1()
                    .border_color(border)
                    .rounded(px(4.0))
                    .child(div().text_size(px(12.0)).text_color(fg).child(format!("{rname} — {}", r.url)))
                    .child(
                        Button::new(SharedString::from(format!("rm-repo-{rname_rm}")))
                            .label("Remove")
                            .accessibility_label("Remove Helm Repo")
                            .text_size(px(11.0))
                            .text_color(app.theme.err())
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.modal = Some(ActiveModal::Confirm {
                                    title: "Remove Helm Repository".to_string(),
                                    body: format!("Remove Helm repository '{rname_rm}'?"),
                                    action: ConfirmAction::RemoveHelmRepo { name: rname_rm.clone() },
                                });
                                cx.notify();
                            })),
                    )
            })),
        PreferencesTab::Editor => div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(div().text_size(px(16.0)).text_color(fg).child("YAML Editor"))
            .child(div().text_size(px(12.0)).text_color(fg_dim).child(format!(
                "Font size: {}px  ·  Tab size: {}  ·  Minimap: {}",
                app.user_prefs.editor_configuration.font_size,
                app.user_prefs.editor_configuration.tab_size,
                app.user_prefs.editor_configuration.minimap.enabled
            ))),
        PreferencesTab::Terminal => div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(div().text_size(px(16.0)).text_color(fg).child("Integrated Terminal"))
            .child(div().text_size(px(12.0)).text_color(fg_dim).child(format!(
                "Shell override: {}  ·  Copy on select: {}  ·  Font size: {}px",
                app.user_prefs.shell.as_deref().unwrap_or("(system default)"),
                app.user_prefs.terminal_copy_on_select,
                app.user_prefs.terminal_config.font_size
            )))
            .child(
                Button::new("pref-toggle-cos")
                    .label("Toggle Copy on Select")
                    .accessibility_label("Toggle Copy on Select")
                    .px(px(12.0))
                    .py(px(5.0))
                    .border_1()
                    .border_color(border)
                    .text_color(fg)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.user_prefs.terminal_copy_on_select =
                            !this.user_prefs.terminal_copy_on_select;
                        this.persist_user_prefs();
                        cx.notify();
                    })),
            ),
        PreferencesTab::Telemetry => div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(div().text_size(px(16.0)).text_color(fg).child("Telemetry & Memory"))
            .child(div().text_size(px(12.0)).text_color(fg_dim).child(
                "Telemetry is disabled in Kube Horizon open-source builds.",
            ))
            .child(div().text_size(px(12.0)).text_color(app.theme.ok()).child(
                app.last_memory
                    .as_ref()
                    .map(|m| format!("Process memory: {m}"))
                    .unwrap_or_else(|| "Memory stats unavailable".to_string()),
            )),
    };

    div()
        .flex_1()
        .h_full()
        .bg(bg)
        .flex()
        .child(
            div()
                .w(px(210.0))
                .h_full()
                .bg(sidebar_bg)
                .border_r_1()
                .border_color(border)
                .p(px(12.0))
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(div().text_size(px(11.0)).text_color(fg_dim).pb(px(6.0)).child("PREFERENCES"))
                .children(PreferencesTab::ALL.into_iter().map(|t| {
                    let active = t == tab;
                    Button::new(SharedString::from(format!("pref-tab-{}", t.label())))
                        .ghost()
                        .label(t.label())
                        .accessibility_label(t.label())
                        .w_full()
                        .justify_start()
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(4.0))
                        .text_size(px(13.0))
                        .text_color(if active { primary } else { fg })
                        .bg(if active { active_bg } else { gpui_kit::transparent_black() })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.navigate(AppRoute::Preferences { tab: t }, cx);
                        }))
                }))
                .child(
                    Button::new("pref-close")
                        .label("← Close (Esc)")
                        .accessibility_label("Close Preferences")
                        .mt(px(16.0))
                        .px(px(10.0))
                        .py(px(6.0))
                        .text_color(fg_dim)
                        .on_click(cx.listener(|this, _, _, cx| this.navigate_back(cx))),
                ),
        )
        .child(
            div()
                .id("pref-body-scroll")
                .flex_1()
                .p(px(28.0))
                .overflow_y_scroll()
                .child(body),
        )
}

pub fn render_entity_settings(
    app: &mut KubeHorizonApp,
    entity_id: &str,
    tab: EntitySettingsTab,
    cx: &mut Context<KubeHorizonApp>,
) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let sidebar_bg = app.theme.sidebar_bg();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let border = app.theme.border_faint();
    let primary = app.theme.primary();
    let _hover = app.theme.hover_bg();
    let active_bg = app.theme.active_row_bg();
    let eid = entity_id.to_string();
    let cluster = app.clusters.get(&ClusterId(eid.clone())).cloned();

    let body = match cluster {
        None => div().text_color(fg_dim).child("Entity not found."),
        Some(c) => div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .text_size(px(18.0))
                    .text_color(fg)
                    .child(format!("{} — {}", c.display_name(), tab.label())),
            )
            .child(div().text_size(px(12.0)).text_color(fg_dim).child(format!(
                "Context: {}  ·  Kubeconfig: {}",
                c.context_name, c.kube_config_path
            )))
            .child(div().text_size(px(12.0)).text_color(fg_dim).child(match tab {
                EntitySettingsTab::General => format!("Cluster ID: {}", c.id.0),
                EntitySettingsTab::Proxy => format!(
                    "HTTPS Proxy: {}",
                    c.preferences.https_proxy.as_deref().unwrap_or("(inherit global)")
                ),
                EntitySettingsTab::Terminal => format!(
                    "Default working dir: {}",
                    c.preferences.terminal_cwd.as_deref().unwrap_or("(home)")
                ),
                EntitySettingsTab::Namespace => format!(
                    "Accessible namespaces: {}",
                    c.accessible_namespaces.join(", ")
                ),
                EntitySettingsTab::Metrics => format!(
                    "Prometheus provider: {:?}",
                    c.preferences.prometheus_provider
                ),
                EntitySettingsTab::NodeShell => format!(
                    "Node Shell image: {}",
                    c.preferences.node_shell_image
                ),
            })),
    };

    div()
        .flex_1()
        .h_full()
        .bg(bg)
        .flex()
        .child(
            div()
                .w(px(210.0))
                .h_full()
                .bg(sidebar_bg)
                .border_r_1()
                .border_color(border)
                .p(px(12.0))
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(div().text_size(px(11.0)).text_color(fg_dim).pb(px(6.0)).child("CLUSTER SETTINGS"))
                .children(EntitySettingsTab::ALL.into_iter().map(|t| {
                    let active = t == tab;
                    let eid_c = eid.clone();
                    Button::new(SharedString::from(format!("es-tab-{}", t.label())))
                        .ghost()
                        .label(t.label())
                        .accessibility_label(t.label())
                        .w_full()
                        .justify_start()
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(4.0))
                        .text_size(px(13.0))
                        .text_color(if active { primary } else { fg })
                        .bg(if active { active_bg } else { gpui_kit::transparent_black() })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.navigate(
                                AppRoute::EntitySettings {
                                    entity_id: eid_c.clone(),
                                    tab: t,
                                },
                                cx,
                            );
                        }))
                }))
                .child(
                    Button::new("es-close")
                        .label("← Close (Esc)")
                        .accessibility_label("Close Settings")
                        .mt(px(16.0))
                        .text_color(fg_dim)
                        .on_click(cx.listener(|this, _, _, cx| this.navigate_back(cx))),
                ),
        )
        .child(div().flex_1().p(px(28.0)).child(body))
}

pub fn render_extensions(app: &mut KubeHorizonApp, cx: &mut Context<KubeHorizonApp>) -> impl IntoElement {
    let bg = app.theme.main_bg();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let border = app.theme.border();
    let primary = app.theme.primary();
    let ok = app.theme.ok();
    let err = app.theme.err();
    let records: Vec<_> = app.extensions.list().into_iter().cloned().collect();

    div()
        .flex_1()
        .h_full()
        .bg(bg)
        .p(px(28.0))
        .flex()
        .flex_col()
        .gap(px(16.0))
        .child(
            div()
                .flex()
                .justify_between()
                .items_center()
                .child(div().text_size(px(22.0)).text_color(fg).child("Manage Extensions"))
                .child(
                    Button::new("ext-close")
                        .label("← Close (Esc)")
                        .accessibility_label("Close Extensions")
                        .text_color(fg_dim)
                        .on_click(cx.listener(|this, _, _, cx| this.navigate_back(cx))),
                ),
        )
        .child(
            div()
                .flex()
                .gap(px(8.0))
                .child(div().flex_1().child(Input::new(&app.ext_install_input)))
                .child(
                    Button::new("ext-install")
                        .label("Install")
                        .accessibility_label("Install Extension")
                        .px(px(16.0))
                        .py(px(6.0))
                        .rounded(px(4.0))
                        .bg(primary)
                        .text_color(gpui_kit::white())
                        .on_click(cx.listener(|this, _, _, cx| {
                            let raw = this.ext_install_input.read(cx).value().to_string();
                            let trimmed = raw.trim();
                            if trimmed.is_empty() {
                                return;
                            }
                            let path = std::path::PathBuf::from(trimmed);
                            let res = this.extensions.install_from_path(&path);
                            match res {
                                Ok(rec) => {
                                    this.notify(
                                        NotificationStatus::Ok,
                                        format!("Installed extension '{}'", rec.manifest.name),
                                    );
                                }
                                Err(e) => {
                                    this.notify(
                                        NotificationStatus::Error,
                                        format!("Install failed: {e}"),
                                    );
                                }
                            }
                            let _ = ExtensionInstallInput::LocalPath(path);
                            cx.notify();
                        })),
                ),
        )
        .child(
            div()
                .id("ext-list-scroll")
                .flex()
                .flex_col()
                .gap(px(8.0))
                .overflow_y_scroll()
                .children(if records.is_empty() {
                    vec![
                        div()
                            .text_size(px(13.0))
                            .text_color(fg_dim)
                            .child("No extensions installed. Enter a local directory or .tgz archive path above."),
                    ]
                } else {
                    records
                        .into_iter()
                        .map(|rec| {
                            let id = rec.id.clone();
                            let id_toggle = id.clone();
                            let id_del = id.clone();
                            let is_enabled =
                                matches!(rec.status, kh_core::ExtensionStatus::Enabled);
                            div()
                                .p(px(12.0))
                                .border_1()
                                .border_color(border)
                                .rounded(px(6.0))
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.0))
                                        .child(
                                            div().text_size(px(14.0)).text_color(fg).child(format!(
                                                "{} ({})",
                                                rec.manifest.name, rec.manifest.version
                                            )),
                                        )
                                        .child(
                                            div().text_size(px(11.0)).text_color(if is_enabled {
                                                ok
                                            } else {
                                                fg_dim
                                            }).child(format!("{:?}", rec.status)),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .gap(px(8.0))
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "ext-tog-{id_toggle}"
                                            )))
                                            .label(if is_enabled { "Disable" } else { "Enable" })
                                            .accessibility_label(if is_enabled {
                                                "Disable Extension"
                                            } else {
                                                "Enable Extension"
                                            })
                                            .px(px(10.0))
                                            .py(px(4.0))
                                            .border_1()
                                            .border_color(border)
                                            .text_color(fg)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let r = if is_enabled {
                                                    this.extensions.disable(&id_toggle)
                                                } else {
                                                    this.extensions.enable(&id_toggle)
                                                };
                                                if let Err(e) = r {
                                                    this.notify(
                                                        NotificationStatus::Error,
                                                        e.to_string(),
                                                    );
                                                }
                                                cx.notify();
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "ext-rm-{id_del}"
                                            )))
                                            .label("Uninstall")
                                            .accessibility_label("Uninstall Extension")
                                            .px(px(10.0))
                                            .py(px(4.0))
                                            .text_color(err)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.modal = Some(ActiveModal::Confirm {
                                                    title: "Uninstall Extension".to_string(),
                                                    body: format!("Uninstall extension '{id_del}'?"),
                                                    action: ConfirmAction::UninstallExtension {
                                                        id: id_del.clone(),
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
