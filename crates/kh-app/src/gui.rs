//! GPUI desktop window entry point, `Render` impl for `KubeHorizonApp`, and global keybindings.

use gpui_kit::{
    AppContext, Bounds, Context, Focusable, InteractiveElement, IntoElement, KeyBinding,
    ParentElement, Render, Styled, Window, WindowBounds, WindowOptions, div, px, size,
};
use kh_core::ResourceKind;

use crate::CliOptions;
use crate::app_state::{AppRoute, KubeHorizonApp, PreferencesTab};
use crate::dialogs::render_modal;
use crate::dock::render_dock;
use crate::pages::{
    render_add_cluster, render_catalog, render_entity_settings, render_extensions,
    render_preferences, render_welcome,
};
use crate::shell::{
    render_app_menu_popover, render_cluster_status, render_command_palette, render_hotbar,
    render_notifications, render_sidebar, render_statusbar, render_topbar,
};
use crate::views::{
    render_cluster_overview, render_drawer, render_helm_charts, render_helm_releases,
    render_kube_object_list, render_port_forwarding, render_workloads_overview,
};

gpui_kit::actions!(
    kube_horizon,
    [
        ToggleCommandPalette,
        ToggleDock,
        CloseDockTab,
        OpenPreferences,
        EscapeAction,
        FocusSearch,
    ]
);

impl Render for KubeHorizonApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let main_bg = self.theme.main_bg();
        let fg = self.theme.text_primary();

        let in_cluster = matches!(self.route, AppRoute::ClusterView { .. });
        let cluster_ready = self
            .active_cluster_id
            .as_ref()
            .and_then(|id| self.cluster_states.get(id))
            .is_some_and(|s| s.ready)
            && self.active_client.is_some();

        let main_content = match self.route.clone() {
            AppRoute::Welcome => div().flex_1().flex().child(render_welcome(self, cx)),
            AppRoute::Catalog { category } => {
                div().flex_1().flex().child(render_catalog(self, &category, cx))
            }
            AppRoute::AddCluster => div().flex_1().flex().child(render_add_cluster(self, cx)),
            AppRoute::Preferences { tab } => {
                div().flex_1().flex().child(render_preferences(self, tab, cx))
            }
            AppRoute::Extensions => div().flex_1().flex().child(render_extensions(self, cx)),
            AppRoute::EntitySettings { entity_id, tab } => div()
                .flex_1()
                .flex()
                .child(render_entity_settings(self, &entity_id, tab, cx)),
            AppRoute::ClusterView { kind, .. } => {
                let page = if !cluster_ready {
                    div().flex_1().flex().child(render_cluster_status(self, cx))
                } else {
                    match kind {
                        ResourceKind::ClusterOverview => {
                            div().flex_1().flex().child(render_cluster_overview(self, cx))
                        }
                        ResourceKind::WorkloadsOverview => div()
                            .flex_1()
                            .flex()
                            .child(render_workloads_overview(self, cx)),
                        ResourceKind::HelmCharts => {
                            div().flex_1().flex().child(render_helm_charts(self, cx))
                        }
                        ResourceKind::HelmReleases => {
                            div().flex_1().flex().child(render_helm_releases(self, cx))
                        }
                        ResourceKind::PortForwarding => {
                            div().flex_1().flex().child(render_port_forwarding(self, cx))
                        }
                        other => div()
                            .flex_1()
                            .flex()
                            .child(render_kube_object_list(self, &other, cx)),
                    }
                };
                div()
                    .flex_1()
                    .flex()
                    .overflow_hidden()
                    .child(render_sidebar(self, cx))
                    .child(page)
            }
        };

        let show_dock = self.dock.open;
        let show_drawer = self.drawer.open;
        let show_menu = self.app_menu_open;
        let show_palette = self.command_palette_open;
        let has_modal = self.modal.is_some();

        let _ = in_cluster;

        let mut root = div()
            .id("kh-root")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &ToggleCommandPalette, window, cx| {
                this.command_palette_open = !this.command_palette_open;
                if this.command_palette_open {
                    this.command_query.clear();
                    this.palette_input
                        .update(cx, |i, cx| i.set_value("", window, cx));
                }
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleDock, _, cx| {
                this.dock.open = !this.dock.open;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &CloseDockTab, _, cx| {
                if let Some(tid) = this.dock.active_tab_id.clone() {
                    this.close_dock_tab(&tid, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &OpenPreferences, _, cx| {
                this.navigate(
                    AppRoute::Preferences {
                        tab: PreferencesTab::App,
                    },
                    cx,
                );
            }))
            .on_action(cx.listener(|this, _: &EscapeAction, _, cx| {
                this.handle_escape(cx);
            }))
            .on_action(cx.listener(|this, _: &FocusSearch, window, cx| {
                if matches!(this.route, AppRoute::Catalog { .. }) {
                    this.catalog_search_input
                        .read(cx)
                        .focus_handle(cx)
                        .focus(window, cx);
                } else {
                    this.search_input
                        .read(cx)
                        .focus_handle(cx)
                        .focus(window, cx);
                }
            }))
            .w_full()
            .h_full()
            .bg(main_bg)
            .text_color(fg)
            .flex()
            .flex_col()
            .overflow_hidden()
            .relative()
            .child(
                div()
                    .flex_1()
                    .flex()
                    .overflow_hidden()
                    .child(render_hotbar(self, cx))
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .overflow_hidden()
                            .child(render_topbar(self, window, cx))
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .flex_1()
                                            .flex()
                                            .flex_col()
                                            .overflow_hidden()
                                            .child(main_content)
                                            .child(if show_dock {
                                                div().child(render_dock(self, window, cx))
                                            } else {
                                                div()
                                            }),
                                    )
                                    .child(if show_drawer {
                                        div().h_full().child(render_drawer(self, cx))
                                    } else {
                                        div()
                                    }),
                            ),
                    ),
            )
            .child(render_statusbar(self, cx))
            .child(render_notifications(self, cx));

        if show_menu {
            root = root.child(render_app_menu_popover(self, cx));
        }
        if show_palette {
            root = root.child(render_command_palette(self, window, cx));
        }
        if has_modal {
            root = root.child(render_modal(self, window, cx));
        }

        root
    }
}

/// Launches the full GPUI desktop window (`1440×900`, min `700×500`).
pub fn launch_gui(cli: CliOptions) -> u8 {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::INFO)
        .try_init();
    let config_dir = kh_core::resolve_config_dir(cli.config_dir.as_deref())
        .unwrap_or_else(|_| std::env::temp_dir().join("kube-horizon"));
    let persistence = kh_core::PersistenceManager::new(&config_dir);
    let ws = persistence.load_window_state();
    let width = ws.width.clamp(700, 3840) as f32;
    let height = ws.height.clamp(500, 2160) as f32;

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            cx.bind_keys([
                KeyBinding::new("ctrl-shift-p", ToggleCommandPalette, None),
                KeyBinding::new("cmd-shift-p", ToggleCommandPalette, None),
                KeyBinding::new("shift-escape", ToggleDock, None),
                KeyBinding::new("ctrl-w", CloseDockTab, None),
                KeyBinding::new("cmd-w", CloseDockTab, None),
                KeyBinding::new("ctrl-,", OpenPreferences, None),
                KeyBinding::new("cmd-,", OpenPreferences, None),
                KeyBinding::new("ctrl-f", FocusSearch, None),
                KeyBinding::new("cmd-f", FocusSearch, None),
                KeyBinding::new("escape", EscapeAction, None),
            ]);

            let bounds = Bounds::centered(None, size(px(width), px(height)), cx);
            let options = WindowOptions {
                titlebar: Some(gpui_kit::TitlebarOptions {
                    title: Some("Kube Horizon".into()),
                    ..Default::default()
                }),
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(700.0), px(500.0))),
                ..Default::default()
            };

            let cli_for_view = cli.clone();
            gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| KubeHorizonApp::new(cli_for_view, window, cx))
            })
            .detach();
        });
    0
}
