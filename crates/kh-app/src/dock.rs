//! Bottom resizable Dock container and all 6 interactive Dock tab kinds:
//! 1. `Terminal` (live `portable-pty` / Pod Exec / Pod Attach / Node Shell + bounded `vt100` canvas)
//! 2. `Pod Logs` (virtualized `uniform_list` backed by `BoundedLogBuffer`, 10k lines / 8 MiB)
//! 3. `Create Resource` (21 built-in + user YAML templates + Tree-sitter `Editor`)
//! 4. `Edit Resource` (live YAML + RFC 6902 JSON Patch)
//! 5. `Install Chart` (Helm values YAML + notes output)
//! 6. `Upgrade Chart` (Helm release upgrade values + notes output)

use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Editor;
use gpui_kit::{
    Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, Window, div, px, uniform_list,
};
use kh_core::NotificationStatus;
use kh_helm::{InstallChartReq, UpgradeReleaseReq};
use kh_kube::PodLogQuery;
use serde_json::Value;

use crate::app_state::{AsyncEvent, DockTabContent, KubeHorizonApp, TerminalTabKind};
use crate::theme_bridge::to_hsla;

pub fn render_dock(
    app: &mut KubeHorizonApp,
    window: &mut Window,
    cx: &mut Context<KubeHorizonApp>,
) -> impl IntoElement {
    let head_bg = app.theme.dock_head_bg();
    let tab_active_bg = app.theme.dock_tab_active_bg();
    let bg = app.theme.content_bg();
    let border = app.theme.border();
    let fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let primary = app.theme.primary();
    let _hover = app.theme.hover_bg();

    let height = if app.dock.fullsize {
        px(620.0)
    } else {
        px(app.dock.height)
    };

    let tab_headers: Vec<(String, String, &'static str, bool)> = app
        .dock
        .tabs
        .iter()
        .map(|t| {
            (
                t.id.clone(),
                t.title.clone(),
                t.kind_badge(),
                app.dock.active_tab_id.as_deref() == Some(t.id.as_str()),
            )
        })
        .collect();

    let active_id = app.dock.active_tab_id.clone();

    // Hydrate any pending EditResource YAML into EditorState on the window thread.
    if let Some(tid) = active_id.as_deref()
        && let Some(tab) = app.dock.tabs.iter_mut().find(|t| t.id == tid)
        && let DockTabContent::EditResource {
            pending_yaml,
            editor,
            ..
        } = &mut tab.content
        && let Some(yaml_text) = pending_yaml.take()
    {
        let ed = editor.clone();
        ed.update(cx, |e, cx| e.set_value(yaml_text, window, cx));
    }

    let body = render_active_dock_body(app, active_id.as_deref(), cx);

    div()
        .w_full()
        .h(height)
        .bg(bg)
        .border_t_1()
        .border_color(border)
        .flex()
        .flex_col()
        .child(
            div()
                .h(px(34.0))
                .w_full()
                .bg(head_bg)
                .border_b_1()
                .border_color(border)
                .flex()
                .items_center()
                .justify_between()
                .px(px(6.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(2.0))
                        .flex_1()
                        .overflow_hidden()
                        .children(tab_headers.into_iter().map(|(id, title, badge, is_active)| {
                            let id_sel = id.clone();
                            let id_close = id.clone();
                            div()
                                .flex()
                                .items_center()
                                .gap(px(4.0))
                                .px(px(8.0))
                                .py(px(4.0))
                                .rounded_t(px(4.0))
                                .bg(if is_active {
                                    tab_active_bg
                                } else {
                                    gpui_kit::transparent_black()
                                })
                                .child(
                                    div()
                                        .text_size(px(9.0))
                                        .text_color(primary)
                                        .child(badge),
                                )
                                .child(
                                    Button::new(SharedString::from(format!("dock-tab-{id_sel}")))
                                        .ghost()
                                        .label(title.clone())
                                        .accessibility_label(title)
                                        .h(px(22.0))
                                        .px(px(4.0))
                                        .text_size(px(12.0))
                                        .text_color(if is_active { fg } else { fg_dim })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.dock.active_tab_id = Some(id_sel.clone());
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new(SharedString::from(format!("dock-tab-x-{id_close}")))
                                        .ghost()
                                        .label("×")
                                        .accessibility_label("Close tab")
                                        .h(px(20.0))
                                        .px(px(4.0))
                                        .text_size(px(11.0))
                                        .text_color(fg_dim)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.close_dock_tab(&id_close, cx);
                                        })),
                                )
                        }))
                        .child(
                            Button::new("dock-new-tab")
                                .ghost()
                                .label("+")
                                .accessibility_label("New Dock Tab")
                                .h(px(24.0))
                                .px(px(8.0))
                                .rounded(px(4.0))
                                .text_color(fg)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.dock.new_tab_menu_open = !this.dock.new_tab_menu_open;
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(2.0))
                        .child(
                            Button::new("dock-shorter")
                                .ghost()
                                .label("▾")
                                .accessibility_label("Shrink Dock")
                                .h(px(24.0))
                                .px(px(6.0))
                                .text_color(fg_dim)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.dock.fullsize = false;
                                    this.dock.height = (this.dock.height - 60.0).max(120.0);
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("dock-taller")
                                .ghost()
                                .label("▴")
                                .accessibility_label("Grow Dock")
                                .h(px(24.0))
                                .px(px(6.0))
                                .text_color(fg_dim)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.dock.height = (this.dock.height + 60.0).min(560.0);
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("dock-fullsize")
                                .ghost()
                                .label(if app.dock.fullsize { "⤡" } else { "⤢" })
                                .accessibility_label("Toggle Fullsize Dock")
                                .h(px(24.0))
                                .px(px(6.0))
                                .text_color(fg_dim)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.dock.fullsize = !this.dock.fullsize;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("dock-close")
                                .ghost()
                                .label("×")
                                .accessibility_label("Close Dock")
                                .h(px(24.0))
                                .px(px(6.0))
                                .text_color(fg)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.dock.open = false;
                                    this.dock.new_tab_menu_open = false;
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(if app.dock.new_tab_menu_open {
            div()
                .px(px(10.0))
                .py(px(6.0))
                .bg(app.theme.dialog_bg())
                .border_b_1()
                .border_color(border)
                .flex()
                .gap(px(8.0))
                .child(
                    Button::new("dock-add-term")
                        .ghost()
                        .label("Terminal Session")
                        .accessibility_label("Terminal Session")
                        .h(px(26.0))
                        .px(px(10.0))
                        .border_1()
                        .border_color(border)
                        .text_size(px(12.0))
                        .text_color(fg)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.dock.new_tab_menu_open = false;
                            this.open_terminal_tab(
                                "Terminal".to_string(),
                                TerminalTabKind::Local,
                                cx,
                            );
                        })),
                )
                .child(
                    Button::new("dock-add-create")
                        .ghost()
                        .label("Create Resource")
                        .accessibility_label("Create Resource")
                        .h(px(26.0))
                        .px(px(10.0))
                        .border_1()
                        .border_color(border)
                        .text_size(px(12.0))
                        .text_color(fg)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.dock.new_tab_menu_open = false;
                            this.open_create_resource_tab(window, cx);
                        })),
                )
        } else {
            div()
        })
        .child(div().flex_1().overflow_hidden().flex().flex_col().child(body))
}

fn render_active_dock_body(
    app: &mut KubeHorizonApp,
    active_id: Option<&str>,
    cx: &mut Context<KubeHorizonApp>,
) -> gpui_kit::Div {
    let _fg = app.theme.text_primary();
    let fg_dim = app.theme.text_secondary();
    let border = app.theme.border_faint();
    let primary = app.theme.primary();
    let err_col = app.theme.err();
    let ok_col = app.theme.ok();

    let Some(tid) = active_id else {
        return div()
            .flex_1()
            .flex()
            .items_center()
            .justify_center()
            .text_size(px(12.0))
            .text_color(fg_dim)
            .child("Click '+' to open a Terminal session or Create Resource YAML editor.");
    };
    let Some(tab) = app.dock.tabs.iter().find(|t| t.id == tid) else {
        return div();
    };
    let tab_id = tab.id.clone();

    match &tab.content {
        DockTabContent::Terminal {
            snapshot,
            exited,
            error,
            ..
        } => {
            let term_bg = app.theme.terminal_bg();
            let term_fg = app.theme.terminal_fg();
            let lines: Vec<(String, gpui_kit::Hsla)> = snapshot
                .lines
                .iter()
                .map(|row| {
                    let mut text = String::with_capacity(row.cells.len());
                    for cell in &row.cells {
                        if cell.contents.is_empty() {
                            text.push(' ');
                        } else {
                            text.push_str(&cell.contents);
                        }
                    }
                    let color = row
                        .cells
                        .first()
                        .map(|c| to_hsla(c.fg))
                        .unwrap_or(term_fg);
                    (text.trim_end().to_string(), color)
                })
                .collect();
            let has_exited = exited.is_some();
            let tid_restart = tab_id.clone();
            let tid_key = tab_id.clone();
            let term_focus = app.terminal_focus.clone();
            let term_focus_click = term_focus.clone();
            let status_bar = div()
                .h(px(26.0))
                .px(px(10.0))
                .flex()
                .items_center()
                .justify_between()
                .border_b_1()
                .border_color(border)
                .text_size(px(11.0))
                .child(div().text_color(fg_dim).child(match (exited, error) {
                    (Some(code), _) => format!("Exited with status {code}"),
                    (_, Some(e)) => format!("Error: {e}"),
                    _ => format!("{}×{}  ·  vt100 (click terminal to type)", snapshot.cols, snapshot.rows),
                }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .children(if has_exited {
                            vec![
                                Button::new(SharedString::from(format!("term-restart-{tid_restart}")))
                                    .ghost()
                                    .label("Restart")
                                    .accessibility_label("Restart Terminal")
                                    .h(px(20.0))
                                    .px(px(6.0))
                                    .text_size(px(11.0))
                                    .text_color(primary)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let title_kind = this
                                            .dock
                                            .tabs
                                            .iter()
                                            .find(|t| t.id == tid_restart)
                                            .and_then(|t| match &t.content {
                                                DockTabContent::Terminal { spawn_kind, .. } => {
                                                    Some((t.title.clone(), spawn_kind.clone()))
                                                }
                                                _ => None,
                                            });
                                        if let Some((title, kind)) = title_kind {
                                            this.close_dock_tab(&tid_restart, cx);
                                            this.open_terminal_tab(title, kind, cx);
                                        }
                                    })),
                            ]
                        } else {
                            Vec::new()
                        })
                        .child(
                            Button::new(SharedString::from(format!("term-clr-{tab_id}")))
                                .ghost()
                                .label("Clear")
                                .accessibility_label("Clear Terminal")
                                .h(px(20.0))
                                .px(px(6.0))
                                .text_size(px(11.0))
                                .text_color(fg_dim)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(t) = this.dock.tabs.iter_mut().find(|t| t.id == tab_id)
                                        && let DockTabContent::Terminal { grid, snapshot, .. } =
                                            &mut t.content
                                    {
                                        let mut g = grid.lock();
                                        g.clear_scrollback();
                                        *snapshot = g.snapshot(this.theme.ansi());
                                    }
                                    cx.notify();
                                })),
                        ),
                );
            div()
                .flex_1()
                .flex()
                .flex_col()
                .bg(term_bg)
                .child(status_bar)
                .child(
                    div()
                        .id("dock-term-scroll")
                        .track_focus(&term_focus)
                        .on_mouse_down(gpui_kit::MouseButton::Left, move |_, window, cx| {
                            term_focus_click.focus(window, cx);
                        })
                        .on_key_down(cx.listener(move |this, ev: &gpui_kit::KeyDownEvent, _, _| {
                            if let Some(bytes) = encode_gpui_key_to_bytes(ev)
                                && let Some(t) = this.dock.tabs.iter().find(|t| t.id == tid_key)
                                && let DockTabContent::Terminal {
                                    session: Some(sess),
                                    ..
                                } = &t.content
                            {
                                match sess {
                                    crate::app_state::ActiveTerminalHandle::Pty(p) => {
                                        let _ = p.write_input(&bytes);
                                    }
                                    crate::app_state::ActiveTerminalHandle::Node(n) => {
                                        let _ = n.write_input(&bytes);
                                    }
                                }
                            }
                        }))
                        .flex_1()
                        .p(px(8.0))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .text_size(px(12.0))
                        .children(lines.into_iter().map(|(line, color)| {
                            div()
                                .h(px(16.0))
                                .text_color(color)
                                .child(if line.is_empty() { " ".to_string() } else { line })
                        })),
                )
        }
        DockTabContent::PodLogs {
            namespace,
            pod_name,
            container,
            timestamps,
            previous,
            buffer,
            tail_lines,
            ..
        } => {
            let logs_bg = app.theme.logs_bg();
            let logs_fg = app.theme.logs_fg();
            let line_count = buffer.len();
            let ts_flag = *timestamps;
            let prev_flag = *previous;
            let ns_c = namespace.clone();
            let pod_c = pod_name.clone();
            let cont_c = container.clone();
            let cur_tail = *tail_lines;
            let tid_ts = tab_id.clone();
            let tid_prev = tab_id.clone();
            let tid_more = tab_id.clone();
            let tid_row = tab_id.clone();

            let ns_m = ns_c.clone();
            let pod_m = pod_c.clone();
            let cont_m = cont_c.clone();

            let lines_snapshot: Vec<String> = buffer
                .iter()
                .map(|l| {
                    if ts_flag
                        && let Some(ts) = &l.timestamp
                    {
                        format!("{ts} {}", l.text)
                    } else {
                        l.text.clone()
                    }
                })
                .collect();

            let list = uniform_list(
                SharedString::from(format!("logs-list-{tid_row}")),
                line_count,
                cx.processor(move |_this, range: std::ops::Range<usize>, _window, _cx| {
                    range
                        .filter_map(|i| lines_snapshot.get(i).cloned())
                        .map(|text| {
                            div()
                                .h(px(18.0))
                                .px(px(10.0))
                                .text_size(px(11.0))
                                .text_color(logs_fg)
                                .child(text)
                        })
                        .collect()
                }),
            )
            .flex_1();

            div()
                .flex_1()
                .flex()
                .flex_col()
                .bg(logs_bg)
                .child(
                    div()
                        .h(px(30.0))
                        .px(px(10.0))
                        .flex()
                        .items_center()
                        .justify_between()
                        .border_b_1()
                        .border_color(border)
                        .text_size(px(11.0))
                        .child(
                            div()
                                .text_color(fg_dim)
                                .child(format!("{ns_c}/{pod_c}  ·  {line_count} lines (10k cap)")),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(px(8.0))
                                .child(
                                    Button::new(SharedString::from(format!("log-ts-{tid_ts}")))
                                        .label(if ts_flag { "✓ Timestamps" } else { "Timestamps" })
                                        .accessibility_label("Toggle Timestamps")
                                        .text_color(if ts_flag { primary } else { fg_dim })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(t) =
                                                this.dock.tabs.iter_mut().find(|t| t.id == tid_ts)
                                                && let DockTabContent::PodLogs { timestamps, .. } =
                                                    &mut t.content
                                            {
                                                *timestamps = !*timestamps;
                                            }
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new(SharedString::from(format!("log-prev-{tid_prev}")))
                                        .label(if prev_flag { "✓ Previous" } else { "Previous" })
                                        .accessibility_label("Toggle Previous")
                                        .text_color(if prev_flag { primary } else { fg_dim })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(t) =
                                                this.dock.tabs.iter_mut().find(|t| t.id == tid_prev)
                                                && let DockTabContent::PodLogs { previous, .. } =
                                                    &mut t.content
                                            {
                                                *previous = !*previous;
                                            }
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new(SharedString::from(format!("log-more-{tid_more}")))
                                        .label("+500 lines")
                                        .accessibility_label("Load more logs")
                                        .text_color(primary)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let next_tail = cur_tail + 500;
                                            if let Some(t) =
                                                this.dock.tabs.iter_mut().find(|t| t.id == tid_more)
                                                && let DockTabContent::PodLogs { tail_lines, .. } =
                                                    &mut t.content
                                            {
                                                *tail_lines = next_tail;
                                            }
                                            if let Some(client) = this.active_client.clone() {
                                                let tx = this.event_tx.clone();
                                                let tid = tid_more.clone();
                                                let q = PodLogQuery {
                                                    namespace: ns_m.clone(),
                                                    pod_name: pod_m.clone(),
                                                    container: cont_m.clone(),
                                                    tail_lines: Some(next_tail),
                                                    timestamps: ts_flag,
                                                    previous: prev_flag,
                                                    ..PodLogQuery::default()
                                                };
                                                this.tokio.spawn(async move {
                                                    if let Ok(lines) =
                                                        client.fetch_pod_logs(&q).await
                                                    {
                                                        let _ = tx.send(AsyncEvent::PodLogsBatch {
                                                            tab_id: tid,
                                                            lines,
                                                            replace: true,
                                                        });
                                                    }
                                                });
                                            }
                                            cx.notify();
                                        })),
                                ),
                        ),
                )
                .child(div().flex_1().flex().flex_col().child(list))
        }
        DockTabContent::CreateResource {
            selected_template,
            editor,
        } => {
            let tpl_names: Vec<(String, String)> = app
                .templates
                .iter()
                .map(|t| (t.name.clone(), t.content.clone()))
                .collect();
            let ed = editor.clone();
            let tid_apply = tab_id.clone();
            let cur_tpl = selected_template.clone();
            div()
                .flex_1()
                .flex()
                .flex_col()
                .child(
                    div()
                        .h(px(34.0))
                        .px(px(10.0))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .border_b_1()
                        .border_color(border)
                        .child(
                            div()
                                .id("cr-tpl-scroll")
                                .flex_1()
                                .flex()
                                .items_center()
                                .gap(px(4.0))
                                .overflow_x_scroll()
                                .children(tpl_names.into_iter().map(|(name, content)| {
                                    let active = name == cur_tpl;
                                    let nm = name.clone();
                                    let tid_t = tab_id.clone();
                                    let ed_t = ed.clone();
                                    Button::new(SharedString::from(format!("tpl-{nm}")))
                                        .ghost()
                                        .label(name)
                                        .accessibility_label(nm.clone())
                                        .h(px(22.0))
                                        .px(px(6.0))
                                        .rounded(px(3.0))
                                        .text_size(px(10.0))
                                        .text_color(if active { primary } else { fg_dim })
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            if let Some(t) =
                                                this.dock.tabs.iter_mut().find(|t| t.id == tid_t)
                                                && let DockTabContent::CreateResource {
                                                    selected_template,
                                                    ..
                                                } = &mut t.content
                                            {
                                                *selected_template = nm.clone();
                                            }
                                            ed_t.update(cx, |e, cx| {
                                                e.set_value(content.clone(), window, cx)
                                            });
                                            cx.notify();
                                        }))
                                })),
                        )
                        .child(
                            Button::new(SharedString::from(format!("cr-apply-{tid_apply}")))
                                .label("Create")
                                .accessibility_label("Create")
                                .px(px(12.0))
                                .py(px(3.0))
                                .rounded(px(4.0))
                                .bg(primary)
                                .text_color(gpui_kit::white())
                                .text_size(px(11.0))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let yaml = ed.read(cx).value().to_string();
                                    if let Some(client) = this.active_client.clone() {
                                        let tx = this.event_tx.clone();
                                        this.tokio.spawn(async move {
                                            let (status, message) = match client
                                                .apply_yaml_documents(&yaml)
                                                .await
                                            {
                                                Ok(applied) => (
                                                    NotificationStatus::Ok,
                                                    format!("Applied {} resource(s)", applied.len()),
                                                ),
                                                Err(e) => (NotificationStatus::Error, e.to_string()),
                                            };
                                            let _ = tx.send(AsyncEvent::ActionToast {
                                                status,
                                                message,
                                            });
                                        });
                                    } else {
                                        this.notify(
                                            NotificationStatus::Error,
                                            "Connect to a cluster first",
                                        );
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .child(div().flex_1().min_h_0().h_full().flex().flex_col().overflow_hidden().child(Editor::new(editor).h_full()))
        }
        DockTabContent::EditResource {
            kind,
            namespace,
            name,
            original_json,
            editor,
            loading,
            error,
            ..
        } => {
            let ed = editor.clone();
            let k = kind.clone();
            let ns = namespace.clone();
            let nm = name.clone();
            let orig = original_json.clone();
            div()
                .flex_1()
                .flex()
                .flex_col()
                .child(
                    div()
                        .h(px(32.0))
                        .px(px(10.0))
                        .flex()
                        .items_center()
                        .justify_between()
                        .border_b_1()
                        .border_color(border)
                        .child(div().text_size(px(11.0)).text_color(fg_dim).child(
                            if *loading {
                                format!("Loading {name}...")
                            } else if let Some(e) = error {
                                format!("Error: {e}")
                            } else {
                                format!("Editing {}: {name} (RFC 6902 patch)", kind.display_name())
                            },
                        ))
                        .child(
                            Button::new(SharedString::from(format!("ed-save-{tab_id}")))
                                .label("Save")
                                .accessibility_label("Save YAML")
                                .px(px(12.0))
                                .py(px(3.0))
                                .rounded(px(4.0))
                                .bg(primary)
                                .text_color(gpui_kit::white())
                                .text_size(px(11.0))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let yaml = ed.read(cx).value().to_string();
                                    let parsed: Result<Value, _> = serde_saphyr::from_str(&yaml);
                                    match (parsed, this.active_client.clone()) {
                                        (Ok(modified), Some(client)) => {
                                            let tx = this.event_tx.clone();
                                            let kk = k.clone();
                                            let nn = ns.clone();
                                            let mm = nm.clone();
                                            let oo = orig.clone().unwrap_or(Value::Null);
                                            this.tokio.spawn(async move {
                                                let (status, message) = match client
                                                    .patch_json_rfc6902(
                                                        &kk,
                                                        nn.as_deref(),
                                                        &mm,
                                                        &oo,
                                                        &modified,
                                                    )
                                                    .await
                                                {
                                                    Ok(_) => (
                                                        NotificationStatus::Ok,
                                                        format!("Saved {mm}"),
                                                    ),
                                                    Err(e) => {
                                                        (NotificationStatus::Error, e.to_string())
                                                    }
                                                };
                                                let _ = tx.send(AsyncEvent::ActionToast {
                                                    status,
                                                    message,
                                                });
                                            });
                                        }
                                        (Err(e), _) => {
                                            this.notify(
                                                NotificationStatus::Error,
                                                format!("Invalid YAML: {e}"),
                                            );
                                        }
                                        (_, None) => {
                                            this.notify(
                                                NotificationStatus::Error,
                                                "No active cluster",
                                            );
                                        }
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .child(div().flex_1().min_h_0().h_full().flex().flex_col().overflow_hidden().child(Editor::new(editor).h_full()))
        }
        DockTabContent::InstallChart {
            repo,
            chart_name,
            version,
            namespace,
            release_name,
            editor,
            completed_notes,
            error,
            ..
        } => {
            let ed = editor.clone();
            let chart_ref = format!("{repo}/{chart_name}");
            let ver = version.clone();
            let ns = namespace.clone();
            let rel = release_name.clone();
            let tid_i = tab_id.clone();
            div()
                .flex_1()
                .flex()
                .flex_col()
                .child(
                    div()
                        .h(px(32.0))
                        .px(px(10.0))
                        .flex()
                        .items_center()
                        .justify_between()
                        .border_b_1()
                        .border_color(border)
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(if error.is_some() { err_col } else if completed_notes.is_some() { ok_col } else { fg_dim })
                                .child(
                                    error
                                        .clone()
                                        .or_else(|| completed_notes.as_ref().map(|_| "Installed! See notes below.".to_string()))
                                        .unwrap_or_else(|| format!("Install {chart_ref} v{ver} into '{ns}'")),
                                ),
                        )
                        .child(
                            Button::new(SharedString::from(format!("ic-go-{tid_i}")))
                                .label("Install")
                                .accessibility_label("Install")
                                .px(px(12.0))
                                .py(px(3.0))
                                .rounded(px(4.0))
                                .bg(primary)
                                .text_color(gpui_kit::white())
                                .text_size(px(11.0))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let values_yaml = ed.read(cx).value().to_string();
                                    if let Some(client) = this.active_client.clone() {
                                        let helm = Arc::clone(&this.helm);
                                        let kc = client.context().temp_kubeconfig().to_path_buf();
                                        let tx = this.event_tx.clone();
                                        let req = InstallChartReq {
                                            chart: chart_ref.clone(),
                                            name: Some(rel.clone()),
                                            namespace: ns.clone(),
                                            version: if ver.is_empty() {
                                                None
                                            } else {
                                                Some(ver.clone())
                                            },
                                            values_yaml: Some(values_yaml),
                                            create_namespace: true,
                                        };
                                        let tid = tid_i.clone();
                                        this.tokio.spawn(async move {
                                            let result = helm
                                                .install_chart(&kc, &req)
                                                .await
                                                .map(|r| r.notes)
                                                .map_err(|e| e.to_string());
                                            let _ = tx.send(AsyncEvent::ChartInstallDone {
                                                tab_id: tid,
                                                result,
                                            });
                                        });
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .child(div().flex_1().min_h_0().h_full().flex().flex_col().overflow_hidden().child(Editor::new(editor).h_full()))
        }
        DockTabContent::UpgradeChart {
            namespace,
            release_name,
            chart,
            version,
            editor,
            completed_output,
            error,
            ..
        } => {
            let ed = editor.clone();
            let ns = namespace.clone();
            let rel = release_name.clone();
            let ch = chart.clone();
            let ver = version.clone();
            let tid_u = tab_id.clone();
            div()
                .flex_1()
                .flex()
                .flex_col()
                .child(
                    div()
                        .h(px(32.0))
                        .px(px(10.0))
                        .flex()
                        .items_center()
                        .justify_between()
                        .border_b_1()
                        .border_color(border)
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(if error.is_some() { err_col } else if completed_output.is_some() { ok_col } else { fg_dim })
                                .child(
                                    error
                                        .clone()
                                        .or_else(|| completed_output.as_ref().map(|_| "Upgrade succeeded.".to_string()))
                                        .unwrap_or_else(|| format!("Upgrade {ns}/{rel} ({ch} v{ver})")),
                                ),
                        )
                        .child(
                            Button::new(SharedString::from(format!("uc-go-{tid_u}")))
                                .label("Upgrade")
                                .accessibility_label("Upgrade")
                                .px(px(12.0))
                                .py(px(3.0))
                                .rounded(px(4.0))
                                .bg(primary)
                                .text_color(gpui_kit::white())
                                .text_size(px(11.0))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let values_yaml = ed.read(cx).value().to_string();
                                    if let Some(client) = this.active_client.clone() {
                                        let helm = Arc::clone(&this.helm);
                                        let kc = client.context().temp_kubeconfig().to_path_buf();
                                        let tx = this.event_tx.clone();
                                        let req = UpgradeReleaseReq {
                                            release_name: rel.clone(),
                                            namespace: ns.clone(),
                                            chart: Some(ch.clone()),
                                            version: if ver.is_empty() {
                                                None
                                            } else {
                                                Some(ver.clone())
                                            },
                                            values_yaml: Some(values_yaml),
                                            reuse_values: false,
                                            reset_values: false,
                                        };
                                        let tid = tid_u.clone();
                                        this.tokio.spawn(async move {
                                            let result = helm
                                                .upgrade_release(&kc, &req)
                                                .await
                                                .map_err(|e| e.to_string());
                                            let _ = tx.send(AsyncEvent::ChartUpgradeDone {
                                                tab_id: tid,
                                                result,
                                            });
                                        });
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .child(div().flex_1().min_h_0().h_full().flex().flex_col().overflow_hidden().child(Editor::new(editor).h_full()))
        }
    }
}

/// Encodes a GPUI `KeyDownEvent` into ANSI/UTF-8 bytes suitable for PTY or NodeShell stdin.
fn encode_gpui_key_to_bytes(ev: &gpui_kit::KeyDownEvent) -> Option<Vec<u8>> {
    let ks = &ev.keystroke;
    let ctrl = ks.modifiers.control;
    let alt = ks.modifiers.alt;
    let key = ks.key.as_str();

    if ctrl && !ks.modifiers.platform && key.len() == 1 {
        let ch = key.as_bytes()[0].to_ascii_lowercase();
        if ch.is_ascii_lowercase() {
            let code = ch - b'a' + 1;
            return Some(if alt { vec![0x1b, code] } else { vec![code] });
        }
        return match ch {
            b'[' => Some(vec![0x1b]),
            b'\\' => Some(vec![0x1c]),
            b']' => Some(vec![0x1d]),
            b'^' => Some(vec![0x1e]),
            b'_' => Some(vec![0x1f]),
            b' ' => Some(vec![0x00]),
            _ => None,
        };
    }

    let seq: Option<&[u8]> = match key {
        "enter" => Some(b"\r"),
        "backspace" => Some(b"\x7f"),
        "tab" => Some(if ks.modifiers.shift { b"\x1b[Z" } else { b"\t" }),
        "escape" => Some(b"\x1b"),
        "up" => Some(b"\x1b[A"),
        "down" => Some(b"\x1b[B"),
        "right" => Some(b"\x1b[C"),
        "left" => Some(b"\x1b[D"),
        "home" => Some(b"\x1b[H"),
        "end" => Some(b"\x1b[F"),
        "pageup" => Some(b"\x1b[5~"),
        "pagedown" => Some(b"\x1b[6~"),
        "delete" => Some(b"\x1b[3~"),
        "insert" => Some(b"\x1b[2~"),
        "space" => Some(b" "),
        _ => None,
    };
    if let Some(bytes) = seq {
        let mut out = Vec::with_capacity(bytes.len() + usize::from(alt));
        if alt {
            out.push(0x1b);
        }
        out.extend_from_slice(bytes);
        return Some(out);
    }

    if let Some(kc) = ks.key_char.as_deref()
        && !kc.is_empty()
    {
        let mut out = Vec::with_capacity(kc.len() + usize::from(alt));
        if alt {
            out.push(0x1b);
        }
        out.extend_from_slice(kc.as_bytes());
        return Some(out);
    }

    if key.len() == 1 {
        let mut ch = key.to_string();
        if ks.modifiers.shift {
            ch = ch.to_uppercase();
        }
        let mut out = Vec::with_capacity(ch.len() + usize::from(alt));
        if alt {
            out.push(0x1b);
        }
        out.extend_from_slice(ch.as_bytes());
        return Some(out);
    }

    None
}

