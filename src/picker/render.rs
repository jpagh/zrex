use std::env;
use std::io::{self, Write};
use std::time::Duration;

use crossterm::{
    cursor::MoveTo,
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute, queue,
    style::{Attribute, Color, Print, SetAttribute, SetForegroundColor},
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use unicode_width::UnicodeWidthStr;

use super::forwards::ForwardsView;
use super::model::{ProgramState, SessionChoice};
use super::state::{AttachView, Feedback, ManageChoice, Mode, PickerState, StepEvent, TextInput};
use super::style::{
    StyleRole, StyledSpan, styled_scope_row, styled_server_row, styled_tree_manage_row,
    styled_tree_session_row,
};
use super::tree::{
    ManageTreeLine, SessionTreeLine, TreeLine, build_manage_tree_lines, build_session_tree_lines,
    build_tree_lines, scroll_first, scroll_tree_first, scroll_tree_rows,
};
use super::{PickerDiscoveryStream, format_warnings_summary};
use crate::config::{DetachKey, PickerLayout};
use crate::forward::tunnel::{ForwardEntry, ForwardState};
use crate::session::ListeningPort;
use crate::text::truncate_with_ellipsis;

const MIN_INPUT_WIDTH: usize = 12;
const SCOPE_COLUMN_WIDTH: usize = 9;

impl PickerState {
    fn loading_message(&self) -> Option<String> {
        if !self.loading.is_empty() {
            Some(format_loading(&self.loading, self.loading_is_refresh))
        } else if self.refreshing {
            Some("Refreshing…".to_owned())
        } else {
            None
        }
    }

    pub(super) fn render(
        &mut self,
        out: &mut impl Write,
        columns: u16,
        rows: u16,
        use_color: bool,
    ) -> io::Result<()> {
        let loading_in_body = matches!(self.mode, Mode::Attach)
            && self.targets.is_empty()
            && self.servers.is_empty()
            && self.loading_message().is_some();
        let banner = self.feedback.clone().or_else(|| {
            if let Mode::Forwards(view) = &self.mode
                && let Some(err) = &view.error
            {
                return Some(Feedback {
                    text: err.clone(),
                    is_error: true,
                });
            }
            if let Some(warn) = format_warnings_summary(&self.discovery_warnings) {
                let text = if !loading_in_body && let Some(loading) = self.loading_message() {
                    format!("{warn} · {loading}")
                } else {
                    warn
                };
                Some(Feedback {
                    text,
                    is_error: true,
                })
            } else if !loading_in_body {
                self.loading_message().map(|text| Feedback {
                    text,
                    is_error: false,
                })
            } else {
                None
            }
        });
        self.render_with_banner(out, columns, rows, use_color, banner.as_ref())
    }

    fn render_with_banner(
        &mut self,
        out: &mut impl Write,
        columns: u16,
        rows: u16,
        use_color: bool,
        banner: Option<&Feedback>,
    ) -> io::Result<()> {
        let width = usize::from(columns.saturating_sub(1));
        let show_banner = banner.is_some() && rows > 2 && width > 2;
        let list_rows = if show_banner {
            usize::from(rows.saturating_sub(2)).max(1)
        } else {
            usize::from(rows.saturating_sub(1)).max(1)
        };
        queue!(out, MoveTo(0, 0), Clear(ClearType::All))?;

        let (prompt, displayed, offset, prompt_color) = match &mut self.mode {
            Mode::Attach => {
                let use_tree =
                    self.layout == PickerLayout::Tree && self.attach_input.text().is_empty();
                self.attach_first =
                    scroll_first(self.attach_first, self.attach_selected, list_rows);
                if rows > 1 && width > 2 {
                    if self.targets.is_empty() {
                        let loading_hint;
                        let hint: &str = if self.servers.is_empty() {
                            if !self.loading.is_empty() {
                                loading_hint =
                                    format_loading(&self.loading, self.loading_is_refresh);
                                &loading_hint
                            } else if self.refreshing {
                                "Refreshing…"
                            } else {
                                "No reachable servers — press Esc to quit"
                            }
                        } else if self.sessions.is_empty() {
                            "No sessions yet — press Ctrl-N to create one"
                        } else {
                            "No open windows — Ctrl-T new window, Ctrl-N new session, Ctrl-R rename, Ctrl-K kill"
                        };
                        queue!(out, MoveTo(0, 1))?;
                        render_hint(out, hint, width - 2)?;
                    } else if self.view == AttachView::Agents && !self.has_agents() {
                        let hint = "No active agents — press Ctrl-G or Esc to show all panes";
                        queue!(out, MoveTo(0, 1))?;
                        render_hint(out, hint, width - 2)?;
                    } else if use_tree {
                        let tree_lines = build_tree_lines(
                            &self.matches,
                            &self.targets,
                            &self.sessions,
                            &self.servers,
                        );
                        self.attach_tree_first = scroll_tree_first(
                            self.attach_tree_first,
                            &tree_lines,
                            self.attach_selected,
                            list_rows,
                        );
                        for (line, entry) in tree_lines
                            .iter()
                            .skip(self.attach_tree_first)
                            .take(list_rows)
                            .enumerate()
                        {
                            queue!(out, MoveTo(0, (line + 1) as u16))?;
                            match entry {
                                TreeLine::Host { name } => {
                                    let spans = styled_server_row(name, width - 2);
                                    render_row(out, &spans, &[], false, use_color)?;
                                }
                                TreeLine::Session {
                                    name,
                                    is_last_in_host,
                                } => {
                                    let spans =
                                        styled_tree_session_row(name, *is_last_in_host, width - 2);
                                    render_row(out, &spans, &[], false, use_color)?;
                                }
                                TreeLine::Target {
                                    match_pos,
                                    target_index,
                                    prefix,
                                } => {
                                    let active = *match_pos == self.attach_selected;
                                    let spans = self.targets[*target_index]
                                        .styled_tree_row(prefix, width - 2);
                                    render_row(out, &spans, &[], active, use_color)?;
                                }
                            }
                        }
                    } else {
                        for (line, &(index, ref indices)) in self
                            .matches
                            .iter()
                            .skip(self.attach_first)
                            .take(list_rows)
                            .enumerate()
                        {
                            let active = self.attach_first + line == self.attach_selected;
                            queue!(out, MoveTo(0, (line + 1) as u16))?;
                            let spans = self.targets[index].styled_row(width - 2);
                            render_row(out, &spans, indices, active, use_color)?;
                        }
                    }
                }
                let layout_hint = match self.layout {
                    PickerLayout::Compact => "tree",
                    PickerLayout::Tree => "compact",
                };
                let fwd_badge = format_active_forwards_badge(self.active_forwards_count);
                let (prompt, prompt_color) = match self.view {
                    AttachView::All => {
                        let prompt = attach_mode_prompt(
                            "Attach",
                            "agents",
                            layout_hint,
                            width,
                            !self.servers.is_empty(),
                            !self.sessions.is_empty(),
                            fwd_badge.as_deref(),
                            false,
                        );
                        (prompt, Color::DarkCyan)
                    }
                    AttachView::Agents => {
                        let prompt = attach_mode_prompt(
                            "Agents",
                            "all",
                            layout_hint,
                            width,
                            !self.servers.is_empty(),
                            !self.sessions.is_empty(),
                            fwd_badge.as_deref(),
                            true,
                        );
                        (prompt, Color::DarkMagenta)
                    }
                };
                let (displayed, offset) = self
                    .attach_input
                    .visible(width.saturating_sub(prompt.width()));
                (prompt, displayed, offset, prompt_color)
            }
            Mode::NewSession {
                server_index,
                first,
                input,
            } => {
                let server_label = format!("[{}]", self.servers[*server_index]);
                render_create_mode(
                    out,
                    &self.servers,
                    *server_index,
                    first,
                    input,
                    CreatePromptCopy {
                        noun: "session",
                        prep: "on",
                        container_noun: "server",
                        container_display: &server_label,
                    },
                    rows,
                    width,
                    list_rows,
                    use_color,
                    |server, cols| styled_server_row(server, cols),
                )?
            }
            Mode::NewWindow {
                session_index,
                first,
                input,
            } => {
                let session_label = self.sessions[*session_index].display_name();
                match self.layout {
                    PickerLayout::Tree => render_new_window_mode(
                        out,
                        &self.sessions,
                        *session_index,
                        first,
                        input,
                        &session_label,
                        rows,
                        width,
                        list_rows,
                        use_color,
                    )?,
                    PickerLayout::Compact => render_create_mode(
                        out,
                        &self.sessions,
                        *session_index,
                        first,
                        input,
                        CreatePromptCopy {
                            noun: "window",
                            prep: "in",
                            container_noun: "session",
                            container_display: &session_label,
                        },
                        rows,
                        width,
                        list_rows,
                        use_color,
                        |session, cols| session.styled_row(cols),
                    )?,
                }
            }
            Mode::Rename {
                choices,
                selected,
                first,
                input,
                ..
            } => {
                if rows > 1 && width > 2 {
                    let rendered = render_manage_choices(
                        out,
                        choices,
                        first,
                        *selected,
                        list_rows,
                        width - 2,
                        self.layout,
                        use_color,
                    )?;
                    if rendered < list_rows {
                        queue!(out, MoveTo(0, (rendered + 1) as u16))?;
                        render_hint(
                            out,
                            "Type a new name, or clear with Ctrl-U to restore the server default",
                            width - 2,
                        )?;
                    }
                }
                let kind = choices[*selected].target.kind_name();
                let prompt = if choices.len() > 1 {
                    let full = format!("Rename {kind} (Tab: target, Ctrl-U: reset, Esc: back)> ");
                    let medium = format!("Rename {kind} (Tab: target, Esc: back)> ");
                    let short = format!("Rename {kind} (Tab)> ");
                    let minimal = format!("Rename {kind}> ");
                    choose_prompt(width, &[&full, &medium, &short, &minimal, "Rename> "]).to_owned()
                } else {
                    let full = format!("Rename {kind} (Ctrl-U: reset, Esc: back)> ");
                    let medium = format!("Rename {kind} (Esc: back)> ");
                    let minimal = format!("Rename {kind}> ");
                    choose_prompt(width, &[&full, &medium, &minimal, "Rename> "]).to_owned()
                };
                let (displayed, offset) = input.visible(width.saturating_sub(prompt.width()));
                (prompt, displayed, offset, Color::DarkCyan)
            }
            Mode::Kill {
                choices,
                selected,
                first,
            } => {
                if rows > 1 && width > 2 {
                    let _ = render_manage_choices(
                        out,
                        choices,
                        first,
                        *selected,
                        list_rows,
                        width - 2,
                        self.layout,
                        use_color,
                    )?;
                }
                let kind = choices[*selected].target.kind_name();
                let prompt = if choices.len() > 1 {
                    let full =
                        format!("Kill {kind}? (Enter/y: kill, Tab/s/w/b: target, Esc: back) ");
                    let medium = format!("Kill {kind}? (Enter/y: kill, Tab: target, Esc: back) ");
                    let short = format!("Kill {kind}? (y/n, Tab) ");
                    let minimal = format!("Kill {kind}? (y/n) ");
                    choose_prompt_with_tail(width, 0, &[&full, &medium, &short, &minimal, "Kill? "])
                        .to_owned()
                } else {
                    let full = format!("Kill {kind}? (Enter/y: kill, Esc: back) ");
                    let minimal = format!("Kill {kind}? (y/n) ");
                    choose_prompt_with_tail(width, 0, &[&full, &minimal, "Kill? "]).to_owned()
                };
                (prompt, String::new(), 0, Color::DarkRed)
            }
            Mode::Forwards(view) => {
                render_forwards_mode(out, view, rows, width, list_rows, use_color)?
            }
        };

        if show_banner && let Some(banner) = banner {
            queue!(out, MoveTo(0, rows - 1))?;
            render_banner(out, banner, width - 2, use_color)?;
        }

        queue!(out, MoveTo(0, 0))?;
        render_prompt(out, &prompt, &displayed, prompt_color, use_color)?;
        queue!(out, MoveTo((prompt.width() + offset) as u16, 0))?;
        out.flush()
    }
}

fn format_active_forwards_badge(count: usize) -> Option<String> {
    (count > 0).then(|| {
        format!(
            "{count} {} active",
            if count == 1 { "forward" } else { "forwards" }
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn attach_mode_prompt(
    title: &str,
    view_toggle: &str,
    layout_hint: &str,
    width: usize,
    has_servers: bool,
    has_sessions: bool,
    fwd_badge: Option<&str>,
    is_agents: bool,
) -> String {
    let head = match fwd_badge {
        Some(badge) => format!("{title} [{badge}]"),
        None => title.to_owned(),
    };
    let esc_full = if is_agents { "Esc: back" } else { "Esc" };
    let fallback = format!("{head}> ");
    let bare = format!("{title}> ");
    if !has_servers {
        let full = if is_agents {
            format!("{head} (Ctrl-G {view_toggle}, {esc_full})> ")
        } else {
            format!("{head} ({esc_full})> ")
        };
        return choose_prompt(width, &[&full, &fallback, &bare]).to_owned();
    }
    if !has_sessions {
        let full = if is_agents {
            format!("{head} (Ctrl-G {view_toggle}, Ctrl-N new session, {esc_full})> ")
        } else {
            format!("{head} (Ctrl-N new session, {esc_full})> ")
        };
        let short = if is_agents {
            format!("{head} (^G {view_toggle}, ^N/Esc)> ")
        } else {
            format!("{head} (^N/Esc)> ")
        };
        return choose_prompt(width, &[&full, &short, &fallback, &bare]).to_owned();
    }
    let full = format!(
        "{head} (Ctrl-G {view_toggle}, Ctrl-V {layout_hint}, Ctrl-N session, Ctrl-T window, Ctrl-R rename, Ctrl-K kill, Ctrl-F forwards, {esc_full})> "
    );
    let medium = format!(
        "{head} (^G {view_toggle}, ^V {layout_hint}, ^N session, ^T window, ^R rename, ^K kill, ^F fwd, Esc)> "
    );
    let compact = format!("{head} (^G/^V/^N/^T/^R/^K/^F/Esc)> ");
    choose_prompt(width, &[&full, &medium, &compact, &fallback, &bare]).to_owned()
}

enum ForwardsLine {
    Header(&'static str),
    Empty(&'static str),
    Forward {
        row_index: usize,
        entry_index: usize,
    },
    Port {
        row_index: usize,
        port_index: usize,
    },
}

const FORWARDS_LEGEND: &str =
    "Enter forward  o open  n custom  a ssh-agent  d close  r refresh  Esc back";

fn render_forwards_mode(
    out: &mut impl Write,
    view: &mut ForwardsView,
    rows: u16,
    width: usize,
    list_rows: usize,
    use_color: bool,
) -> io::Result<(String, String, usize, Color)> {
    let show_legend = list_rows >= 2 && width > 2;
    let body_rows = if show_legend {
        list_rows - 1
    } else {
        list_rows
    };

    if rows > 1 && width > 2 {
        if view.loading {
            queue!(out, MoveTo(0, 1))?;
            render_hint(out, "Loading forwards and listening ports…", width - 2)?;
        } else {
            let mut lines = Vec::new();
            lines.push(ForwardsLine::Header("Active Forwards"));
            if view.forwards.is_empty() {
                lines.push(ForwardsLine::Empty("No active forwards"));
            } else {
                for entry_index in 0..view.forwards.len() {
                    lines.push(ForwardsLine::Forward {
                        row_index: entry_index,
                        entry_index,
                    });
                }
            }
            lines.push(ForwardsLine::Header("Listening Ports"));
            if view.block_id.is_none() {
                lines.push(ForwardsLine::Empty("No terminal selected"));
            } else if view.ports.is_empty() {
                lines.push(ForwardsLine::Empty("No listening TCP ports detected"));
            } else {
                for port_index in 0..view.ports.len() {
                    lines.push(ForwardsLine::Port {
                        row_index: view.forwards.len() + port_index,
                        port_index,
                    });
                }
            }

            view.first = scroll_tree_rows(
                view.first,
                &lines,
                body_rows,
                |line| {
                    matches!(
                        line,
                        ForwardsLine::Forward { .. } | ForwardsLine::Port { .. }
                    )
                },
                |line| {
                    matches!(
                        line,
                        ForwardsLine::Forward { row_index, .. }
                            | ForwardsLine::Port { row_index, .. }
                            if *row_index == view.selected
                    )
                },
            );

            for (line_idx, entry) in lines.iter().skip(view.first).take(body_rows).enumerate() {
                queue!(out, MoveTo(0, (line_idx + 1) as u16))?;
                match entry {
                    ForwardsLine::Header(title) => {
                        let spans = vec![StyledSpan {
                            role: StyleRole::Server,
                            text: truncate_with_ellipsis(title, width - 2),
                            search_offset: None,
                        }];
                        render_row(out, &spans, &[], false, use_color)?;
                    }
                    ForwardsLine::Empty(text) => {
                        render_hint(out, text, width - 2)?;
                    }
                    ForwardsLine::Forward {
                        row_index,
                        entry_index,
                    } => {
                        let spans = format_forward_row(&view.forwards[*entry_index], width - 2);
                        render_row(out, &spans, &[], *row_index == view.selected, use_color)?;
                    }
                    ForwardsLine::Port {
                        row_index,
                        port_index,
                    } => {
                        let port = &view.ports[*port_index];
                        let forwarded = view.is_port_forwarded(port.port);
                        let spans = format_port_row(port, forwarded, width - 2);
                        render_row(out, &spans, &[], *row_index == view.selected, use_color)?;
                    }
                }
            }
        }

        if show_legend {
            queue!(out, MoveTo(0, (body_rows + 1) as u16))?;
            render_hint(out, FORWARDS_LEGEND, width - 2)?;
        }
    }

    if let Some(input) = &view.custom_input {
        let prompt = choose_prompt(
            width,
            &[
                "Forward spec (-L/-R, default -L, Esc: cancel)> ",
                "Forward spec (Esc: cancel)> ",
                "Forward> ",
            ],
        )
        .to_owned();
        let (displayed, offset) = input.visible(width.saturating_sub(prompt.width()));
        Ok((prompt, displayed, offset, Color::DarkCyan))
    } else {
        let full = format!("Forwards [{}] {}", view.server_name, view.session_label);
        let short = format!("Forwards [{}]", view.server_name);
        let prompt = choose_prompt_with_tail(width, 0, &[&full, &short, "Forwards"]).to_owned();
        Ok((prompt, String::new(), 0, Color::DarkCyan))
    }
}

fn format_forward_row(entry: &ForwardEntry, max_width: usize) -> Vec<StyledSpan> {
    let dir = if entry.ssh_agent {
        "ssh-agent"
    } else if entry.flavor.is_dial() {
        "-L"
    } else {
        "-R"
    };
    let listen = entry.listen.as_deref().unwrap_or("-");
    let connect = entry.connect.as_deref().unwrap_or("-");
    let mut parts = format!(
        "{:<8} {:<9} {} -> {} ({} {})",
        entry.state.as_str(),
        dir,
        listen,
        connect,
        entry.connections,
        if entry.connections == 1 {
            "conn"
        } else {
            "conns"
        },
    );
    if entry.owned_locally {
        parts.push_str(" [local]");
    }
    let role = match entry.state {
        ForwardState::Active => StyleRole::Label,
        ForwardState::Away => StyleRole::Status(ProgramState::Blocked),
        ForwardState::Orphaned => StyleRole::Status(ProgramState::Error),
    };
    vec![StyledSpan {
        role,
        text: truncate_with_ellipsis(&parts, max_width),
        search_offset: None,
    }]
}

fn format_port_row(port: &ListeningPort, forwarded: bool, max_width: usize) -> Vec<StyledSpan> {
    let mut text = format!(":{:<5} {}", port.port, port.address);
    if let Some(proc_label) = &port.process_label
        && !proc_label.is_empty()
    {
        text.push_str("  ");
        text.push_str(proc_label);
    }
    if forwarded {
        text.push_str(" [forwarded]");
    }
    vec![StyledSpan {
        role: StyleRole::Label,
        text: truncate_with_ellipsis(&text, max_width),
        search_offset: None,
    }]
}

struct CreatePromptCopy<'a> {
    noun: &'a str,
    prep: &'a str,
    container_noun: &'a str,
    container_display: &'a str,
}

#[allow(clippy::too_many_arguments)]
fn render_create_mode<T>(
    out: &mut impl Write,
    items: &[T],
    selected: usize,
    first: &mut usize,
    input: &TextInput,
    copy: CreatePromptCopy<'_>,
    rows: u16,
    width: usize,
    list_rows: usize,
    use_color: bool,
    style_item: impl Fn(&T, usize) -> Vec<StyledSpan>,
) -> io::Result<(String, String, usize, Color)> {
    *first = scroll_first(*first, selected, list_rows);
    if rows > 1 && width > 2 {
        if items.len() > 1 {
            for (line, item) in items.iter().skip(*first).take(list_rows).enumerate() {
                let active = *first + line == selected;
                queue!(out, MoveTo(0, (line + 1) as u16))?;
                let spans = style_item(item, width - 2);
                render_row(out, &spans, &[], active, use_color)?;
            }
        } else {
            queue!(out, MoveTo(0, 1))?;
            render_hint(
                out,
                &format!(
                    "Type a {} name, or press Enter for a default name",
                    copy.noun
                ),
                width - 2,
            )?;
        }
    }
    let prompt = create_mode_prompt(width, items.len() > 1, copy);
    let (displayed, offset) = input.visible(width.saturating_sub(prompt.width()));
    Ok((prompt, displayed, offset, Color::DarkCyan))
}

#[allow(clippy::too_many_arguments)]
fn render_new_window_mode(
    out: &mut impl Write,
    sessions: &[SessionChoice],
    selected: usize,
    first: &mut usize,
    input: &TextInput,
    session_label: &str,
    rows: u16,
    width: usize,
    list_rows: usize,
    use_color: bool,
) -> io::Result<(String, String, usize, Color)> {
    if rows > 1 && width > 2 {
        if sessions.len() > 1 {
            let tree_lines = build_session_tree_lines(sessions);
            *first = scroll_tree_rows(
                *first,
                &tree_lines,
                list_rows,
                |line| matches!(line, SessionTreeLine::Session { .. }),
                |line| matches!(line, SessionTreeLine::Session { index, .. } if *index == selected),
            );
            for (line, entry) in tree_lines.iter().skip(*first).take(list_rows).enumerate() {
                queue!(out, MoveTo(0, (line + 1) as u16))?;
                match entry {
                    SessionTreeLine::Host { name } => {
                        let spans = styled_server_row(name, width - 2);
                        render_row(out, &spans, &[], false, use_color)?;
                    }
                    SessionTreeLine::Session {
                        index,
                        name,
                        is_last,
                    } => {
                        let active = *index == selected;
                        let spans = styled_tree_session_row(name, *is_last, width - 2);
                        render_row(out, &spans, &[], active, use_color)?;
                    }
                }
            }
        } else {
            queue!(out, MoveTo(0, 1))?;
            render_hint(
                out,
                "Type a window name, or press Enter for a default name",
                width - 2,
            )?;
        }
    }
    let prompt = create_mode_prompt(
        width,
        sessions.len() > 1,
        CreatePromptCopy {
            noun: "window",
            prep: "in",
            container_noun: "session",
            container_display: session_label,
        },
    );
    let (displayed, offset) = input.visible(width.saturating_sub(prompt.width()));
    Ok((prompt, displayed, offset, Color::DarkCyan))
}

fn create_mode_prompt(width: usize, has_multiple: bool, copy: CreatePromptCopy<'_>) -> String {
    let noun = copy.noun;
    let prep = copy.prep;
    let container = copy.container_display;
    let fallback = format!("New {noun}> ");
    if has_multiple {
        let full = format!(
            "New {noun} name {prep} {container} (Tab: {}, Esc: back)> ",
            copy.container_noun
        );
        let medium = format!("New {noun} {prep} {container} (Tab)> ");
        let short = format!("New {noun} {prep} {container}> ");
        choose_prompt(width, &[&full, &medium, &short, &fallback]).to_owned()
    } else {
        let full = format!("New {noun} name {prep} {container} (Enter: default, Esc: back)> ");
        let medium = format!("New {noun} name {prep} {container}> ");
        let short = format!("New {noun} name> ");
        choose_prompt(width, &[&full, &medium, &short, &fallback]).to_owned()
    }
}

#[allow(clippy::too_many_arguments)]
fn render_manage_choices(
    out: &mut impl Write,
    choices: &[ManageChoice],
    first: &mut usize,
    selected: usize,
    list_rows: usize,
    max_width: usize,
    layout: PickerLayout,
    use_color: bool,
) -> io::Result<usize> {
    if layout == PickerLayout::Compact {
        *first = scroll_first(*first, selected, list_rows);
        let mut rendered = 0;
        for (line, choice) in choices.iter().skip(*first).take(list_rows).enumerate() {
            let active = *first + line == selected;
            queue!(out, MoveTo(0, (line + 1) as u16))?;
            let tag = format!("{:<SCOPE_COLUMN_WIDTH$}", choice.target.scope.label());
            let spans = styled_scope_row(&tag, &choice.display, &choice.detail, max_width);
            render_row(out, &spans, &[], active, use_color)?;
            rendered += 1;
        }
        return Ok(rendered);
    }

    let tree_lines = build_manage_tree_lines(choices);
    *first = scroll_tree_rows(
        *first,
        &tree_lines,
        list_rows,
        |line| matches!(line, ManageTreeLine::Choice { .. }),
        |line| matches!(line, ManageTreeLine::Choice { index, .. } if *index == selected),
    );
    let mut rendered = 0;
    for (line, entry) in tree_lines.iter().skip(*first).take(list_rows).enumerate() {
        queue!(out, MoveTo(0, (line + 1) as u16))?;
        match entry {
            ManageTreeLine::Host { name } => {
                let spans = styled_server_row(name, max_width);
                render_row(out, &spans, &[], false, use_color)?;
            }
            ManageTreeLine::Choice { index, prefix } => {
                let active = *index == selected;
                let choice = &choices[*index];
                let tag = format!("{:<SCOPE_COLUMN_WIDTH$}", choice.target.scope.label());
                let spans = styled_tree_manage_row(
                    prefix,
                    &tag,
                    &choice.leaf_label,
                    &choice.detail,
                    max_width,
                );
                render_row(out, &spans, &[], active, use_color)?;
            }
        }
        rendered += 1;
    }
    Ok(rendered)
}

fn format_loading(servers: &[String], is_refresh: bool) -> String {
    let prefix = if is_refresh {
        "Refreshing"
    } else {
        "Connecting to"
    };
    match servers {
        [] => format!("{prefix}…"),
        [one] => format!("{prefix} {one}…"),
        [first, second] => format!("{prefix} {first}, {second}…"),
        [first, second, rest @ ..] => {
            format!("{prefix} {first}, {second}, +{} more…", rest.len())
        }
    }
}

fn choose_prompt<'a>(width: usize, candidates: &[&'a str]) -> &'a str {
    choose_prompt_with_tail(width, MIN_INPUT_WIDTH, candidates)
}

fn choose_prompt_with_tail<'a>(width: usize, min_tail: usize, candidates: &[&'a str]) -> &'a str {
    for candidate in candidates {
        if width >= candidate.width() + min_tail {
            return candidate;
        }
    }
    if width > 2 { "> " } else { "" }
}

pub(super) fn is_ctrl_c(code: KeyCode, modifiers: KeyModifiers) -> bool {
    modifiers.contains(KeyModifiers::CONTROL)
        && !modifiers.contains(KeyModifiers::ALT)
        && !modifiers.contains(KeyModifiers::SUPER)
        && !modifiers.contains(KeyModifiers::SHIFT)
        && matches!(code, KeyCode::Char('c' | 'C'))
}

pub(super) fn is_detach_key(code: KeyCode, modifiers: KeyModifiers, detach_key: DetachKey) -> bool {
    if !modifiers.contains(KeyModifiers::CONTROL)
        || modifiers.contains(KeyModifiers::ALT)
        || modifiers.contains(KeyModifiers::SUPER)
    {
        return false;
    }
    let Some(ctrl_byte) = detach_key.ctrl_byte() else {
        return false;
    };
    let shift = modifiers.contains(KeyModifiers::SHIFT);
    // In raw Unix mode crossterm decodes ASCII 0x1c..=0x1f as Ctrl-4..Ctrl-7,
    // while Kitty / modifyOtherKeys sends the punctuation key directly.
    match ctrl_byte {
        0x00 => matches!(code, KeyCode::Char('@' | ' ' | '2')),
        0x01..=0x1a => {
            !shift
                && matches!(
                    code,
                    KeyCode::Char(ch) if ch.to_ascii_lowercase() as u8 == b'a' + ctrl_byte - 1
                )
        }
        0x1c => !shift && matches!(code, KeyCode::Char('\\' | '4')),
        0x1d => !shift && matches!(code, KeyCode::Char(']' | '5')),
        0x1e => matches!(code, KeyCode::Char('^' | '6')),
        0x1f => matches!(code, KeyCode::Char('_' | '7' | '/' | '-')),
        _ => false,
    }
}

pub(super) fn is_quit_key(code: KeyCode, modifiers: KeyModifiers, detach_key: DetachKey) -> bool {
    is_ctrl_c(code, modifiers) || is_detach_key(code, modifiers, detach_key)
}

/// Drains any input already queued in the terminal buffer (while raw mode is
/// active) and returns true if a quit key (`Ctrl-C` or the configured detach
/// key) was queued, enabling instant double-detach without re-entering the
/// alternate screen.
pub(super) fn take_queued_quit_key(detach_key: DetachKey) -> io::Result<bool> {
    while event::poll(Duration::ZERO)? {
        if let Event::Key(key) = event::read()?
            && key.kind != KeyEventKind::Release
            && is_quit_key(key.code, key.modifiers, detach_key)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Keeps raw mode continuously enabled across picker <-> attach transitions so
/// pressing `Ctrl-\` during detach never hits cooked-mode `SIGQUIT`.
pub(super) struct RawModeGuard;

impl RawModeGuard {
    pub(super) fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

pub(super) struct Screen {
    use_color: bool,
}

impl Screen {
    pub(super) fn enter(_raw: &RawModeGuard) -> io::Result<Self> {
        let screen = Self {
            use_color: color_enabled(),
        };
        execute!(io::stdout(), EnterAlternateScreen)?;
        Ok(screen)
    }

    fn render(&self, out: &mut impl Write, state: &mut PickerState) -> io::Result<()> {
        let (columns, rows) = terminal::size()?;
        state.render(out, columns, rows, self.use_color)
    }

    pub(super) async fn step(
        &mut self,
        state: &mut PickerState,
        has_pending_updates: bool,
        refresh_at: Option<std::time::Instant>,
    ) -> io::Result<StepEvent> {
        let mut out = io::stdout();
        self.render(&mut out, state)?;

        let mut tick = tokio::time::interval(Duration::from_millis(16));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let refresh_sleep = refresh_at.map(|deadline| {
            Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(
                deadline,
            )))
        });
        tokio::pin!(refresh_sleep);

        loop {
            if let Some(deadline) = refresh_at
                && std::time::Instant::now() >= deadline
            {
                return Ok(StepEvent::AutoRefresh);
            }
            tokio::select! {
                biased;
                _ = async {
                    if let Some(sleep) = refresh_sleep.as_mut().as_pin_mut() {
                        sleep.await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    return Ok(StepEvent::AutoRefresh);
                }
                _ = tick.tick() => {
                    let mut dirty = false;
                    while event::poll(Duration::ZERO)? {
                        let (event_dirty, step) = handle_event(state, event::read()?);
                        if let Some(step) = step {
                            return Ok(step);
                        }
                        if has_pending_updates && state.is_attach_mode() {
                            return Ok(StepEvent::FlushPending);
                        }
                        dirty |= event_dirty;
                    }
                    if dirty {
                        self.render(&mut out, state)?;
                    }
                }
            }
        }
    }

    pub(super) async fn step_until(
        &mut self,
        state: &mut PickerState,
        stream: &mut PickerDiscoveryStream<'_>,
        has_pending_updates: bool,
    ) -> io::Result<StepEvent> {
        let mut out = io::stdout();
        self.render(&mut out, state)?;

        let mut tick = tokio::time::interval(Duration::from_millis(16));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                event = stream.next() => {
                    return Ok(match event {
                        Some(update) => StepEvent::Discovery(update),
                        None => StepEvent::DiscoveryFinished,
                    });
                }
                _ = tick.tick() => {
                    let mut dirty = false;
                    while event::poll(Duration::ZERO)? {
                        let (event_dirty, step) = handle_event(state, event::read()?);
                        if let Some(step) = step {
                            return Ok(step);
                        }
                        if has_pending_updates && state.is_attach_mode() {
                            return Ok(StepEvent::FlushPending);
                        }
                        dirty |= event_dirty;
                    }
                    if dirty {
                        self.render(&mut out, state)?;
                    }
                }
            }
        }
    }

    pub(super) fn render_busy(&mut self, state: &mut PickerState, message: &str) -> io::Result<()> {
        let mut out = io::stdout();
        let (columns, rows) = terminal::size()?;
        let banner = Feedback {
            text: message.to_owned(),
            is_error: false,
        };
        state.render_with_banner(&mut out, columns, rows, self.use_color, Some(&banner))
    }

    pub(super) fn drain_input(&mut self) -> io::Result<()> {
        while event::poll(Duration::ZERO)? {
            let _ = event::read()?;
        }
        Ok(())
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            SetAttribute(Attribute::Reset),
            LeaveAlternateScreen
        );
    }
}

fn handle_event(state: &mut PickerState, ev: Event) -> (bool, Option<StepEvent>) {
    match ev {
        Event::Resize(_, _) => (true, None),
        Event::Key(key) if key.kind != KeyEventKind::Release => {
            let step = state
                .handle_key(key.code, key.modifiers)
                .map(StepEvent::from);
            (true, step)
        }
        _ => (false, None),
    }
}

fn color_enabled() -> bool {
    env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
}

fn render_prompt(
    out: &mut impl Write,
    prompt: &str,
    query: &str,
    color: Color,
    use_color: bool,
) -> io::Result<()> {
    if !prompt.is_empty() {
        if use_color {
            queue!(out, SetForegroundColor(color))?;
        }
        queue!(
            out,
            SetAttribute(Attribute::Bold),
            Print(prompt),
            SetAttribute(Attribute::Reset)
        )?;
    }
    queue!(out, Print(query))
}

fn render_banner(
    out: &mut impl Write,
    banner: &Feedback,
    max_width: usize,
    use_color: bool,
) -> io::Result<()> {
    let visible = truncate_with_ellipsis(&banner.text, max_width);
    queue!(out, Print("  "))?;
    if banner.is_error {
        if use_color {
            queue!(out, SetForegroundColor(Color::DarkRed))?;
        }
        queue!(out, SetAttribute(Attribute::Bold))?;
    } else if use_color {
        queue!(out, SetForegroundColor(Color::DarkGreen))?;
    } else {
        queue!(out, SetAttribute(Attribute::Dim))?;
    }
    queue!(out, Print(visible), SetAttribute(Attribute::Reset))
}

fn render_hint(out: &mut impl Write, text: &str, max_width: usize) -> io::Result<()> {
    let visible = truncate_with_ellipsis(text, max_width);
    queue!(
        out,
        Print("  "),
        SetAttribute(Attribute::Dim),
        Print(visible),
        SetAttribute(Attribute::Reset)
    )
}

fn render_row(
    out: &mut impl Write,
    spans: &[StyledSpan],
    match_indices: &[usize],
    active: bool,
    use_color: bool,
) -> io::Result<()> {
    if active {
        if use_color {
            queue!(out, SetForegroundColor(Color::DarkCyan))?;
        }
        queue!(
            out,
            SetAttribute(Attribute::Bold),
            Print("> "),
            SetAttribute(Attribute::Reset)
        )?;
    } else {
        queue!(out, Print("  "))?;
    }

    for span in spans {
        let mut run = String::new();
        let mut run_matched = None;
        for (char_index, ch) in span.text.chars().enumerate() {
            let matched = !match_indices.is_empty()
                && span
                    .search_offset
                    .is_some_and(|base| match_indices.binary_search(&(base + char_index)).is_ok());
            if run_matched == Some(matched) {
                run.push(ch);
            } else {
                if let Some(prev_matched) = run_matched {
                    render_run(out, &run, span.role, prev_matched, active, use_color)?;
                    run.clear();
                }
                run.push(ch);
                run_matched = Some(matched);
            }
        }
        if let Some(prev_matched) = run_matched {
            render_run(out, &run, span.role, prev_matched, active, use_color)?;
        }
    }
    queue!(out, SetAttribute(Attribute::Reset))
}

fn render_run(
    out: &mut impl Write,
    text: &str,
    role: StyleRole,
    matched: bool,
    active: bool,
    use_color: bool,
) -> io::Result<()> {
    queue!(out, SetAttribute(Attribute::Reset))?;
    if use_color && let Some(color) = foreground_color(role, matched) {
        queue!(out, SetForegroundColor(color))?;
    }
    if matched {
        queue!(
            out,
            SetAttribute(Attribute::Reverse),
            SetAttribute(Attribute::Bold)
        )?;
    } else if active {
        if matches!(
            role,
            StyleRole::Label | StyleRole::Status(ProgramState::Blocked | ProgramState::Error)
        ) {
            queue!(out, SetAttribute(Attribute::Bold))?;
        }
    } else {
        match role {
            StyleRole::Separator | StyleRole::Title | StyleRole::Status(ProgramState::Idle) => {
                queue!(out, SetAttribute(Attribute::Dim))?;
            }
            StyleRole::Status(ProgramState::Blocked | ProgramState::Error) => {
                queue!(out, SetAttribute(Attribute::Bold))?;
            }
            StyleRole::Server
            | StyleRole::Label
            | StyleRole::Status(ProgramState::Working | ProgramState::Done) => {}
        }
    }
    queue!(out, Print(text))
}

// Use the standard 8 ANSI palette colors (Dark*) so contrast adapts cleanly
// across both dark and light terminal themes.
fn foreground_color(role: StyleRole, matched: bool) -> Option<Color> {
    if matched {
        return Some(Color::DarkYellow);
    }
    match role {
        StyleRole::Server => Some(Color::DarkCyan),
        StyleRole::Label | StyleRole::Separator | StyleRole::Title => None,
        StyleRole::Status(ProgramState::Blocked) => Some(Color::DarkYellow),
        StyleRole::Status(ProgramState::Error) => Some(Color::DarkRed),
        StyleRole::Status(ProgramState::Working) => Some(Color::DarkCyan),
        StyleRole::Status(ProgramState::Done) => Some(Color::DarkGreen),
        StyleRole::Status(ProgramState::Idle) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::picker::model::test_target;
    use crate::picker::state::{AttachSelection, FocusTarget, Outcome, Selection, sample_fixture};

    #[test]
    fn render_row_applies_semantic_colors_match_highlights_and_no_color() {
        let spans = vec![
            StyledSpan {
                role: StyleRole::Server,
                text: "[local]".to_owned(),
                search_offset: Some(0),
            },
            StyledSpan {
                role: StyleRole::Label,
                text: " work".to_owned(),
                search_offset: Some(7),
            },
            StyledSpan {
                role: StyleRole::Separator,
                text: " · ".to_owned(),
                search_offset: Some(12),
            },
            StyledSpan {
                role: StyleRole::Status(ProgramState::Error),
                text: "error build".to_owned(),
                search_offset: Some(15),
            },
        ];

        let mut colored = Vec::new();
        render_row(&mut colored, &spans, &[8, 9], false, true).unwrap();
        let colored = String::from_utf8(colored).unwrap();
        // Server cyan (ANSI 6), matched "wo" reverse+bold+yellow (ANSI 3), error red (ANSI 1).
        assert!(colored.contains("\x1b[38;5;6m") || colored.contains("\x1b[36m"));
        assert!(colored.contains("\x1b[38;5;3m") || colored.contains("\x1b[33m"));
        assert!(colored.contains("\x1b[38;5;1m") || colored.contains("\x1b[31m"));
        assert!(colored.contains("\x1b[7m"));
        assert!(colored.contains("wo"));
        assert!(colored.contains("rk"));
        assert!(colored.ends_with("\x1b[0m"));

        let mut active_unmatched = Vec::new();
        render_row(&mut active_unmatched, &spans, &[], true, true).unwrap();
        let active_unmatched = String::from_utf8(active_unmatched).unwrap();
        // Active row without matches shows the "> " indicator without a row-wide background.
        assert!(active_unmatched.contains("> "));
        assert!(!active_unmatched.contains("\x1b[7m"));

        let mut active_plain = Vec::new();
        render_row(&mut active_plain, &spans, &[8, 9], true, false).unwrap();
        let active_plain = String::from_utf8(active_plain).unwrap();
        // NO_COLOR mode emits no foreground color escapes, but keeps reverse and bold on matches.
        assert!(!active_plain.contains("\x1b[38;"));
        assert!(!active_plain.contains("\x1b[31m"));
        assert!(!active_plain.contains("\x1b[33m"));
        assert!(!active_plain.contains("\x1b[36m"));
        assert!(active_plain.contains("\x1b[7m"));
        assert!(active_plain.contains("> "));
    }

    #[test]
    fn renders_multi_server_and_multi_session_prompts_including_narrow_and_unicode() {
        let servers = vec!["local".to_owned(), "日本語サーバー".to_owned()];
        let sessions = vec![
            SessionChoice {
                server_index: 0,
                server_name: "local".to_owned(),
                session_id: "session:1".to_owned(),
                label: "work".to_owned(),
            },
            SessionChoice {
                server_index: 1,
                server_name: "日本語サーバー".to_owned(),
                session_id: "session:2".to_owned(),
                label: "開発セッション".to_owned(),
            },
        ];
        let targets = vec![
            test_target(0, 0, "[local] work / 1 zsh", "session:1", "block:1"),
            test_target(
                1,
                1,
                "[日本語サーバー] 開発セッション / 1 zsh",
                "session:2",
                "block:2",
            ),
        ];
        let mut state = PickerState::new(targets, sessions, servers);

        assert_eq!(
            state.handle_key(KeyCode::Char('n'), KeyModifiers::CONTROL),
            None
        );
        for (cols, rows) in [(100, 10), (40, 5), (10, 3), (3, 2), (1, 1)] {
            let mut buf = Vec::new();
            state.render(&mut buf, cols, rows, true).unwrap();
            let output = String::from_utf8(buf).unwrap();
            if cols >= 100 {
                assert!(output.contains("[local]"));
                assert!(output.contains("[日本語サーバー]"));
            }
        }

        assert_eq!(
            state.handle_key(KeyCode::Char('t'), KeyModifiers::CONTROL),
            None
        );
        for (cols, rows) in [(100, 10), (40, 5), (10, 3), (3, 2), (1, 1)] {
            let mut buf = Vec::new();
            state.render(&mut buf, cols, rows, false).unwrap();
            let output = String::from_utf8(buf).unwrap();
            if cols >= 100 {
                assert!(output.contains("[local]"));
                assert!(output.contains("開発セッション"));
            }
        }

        // Also render Rename and Kill modes across narrow and Unicode sizes.
        assert_eq!(state.handle_key(KeyCode::Esc, KeyModifiers::NONE), None);
        assert_eq!(state.handle_key(KeyCode::Down, KeyModifiers::NONE), None);
        assert_eq!(
            state.handle_key(KeyCode::Char('r'), KeyModifiers::CONTROL),
            None
        );
        for (cols, rows) in [(100, 10), (40, 5), (10, 3), (3, 2), (1, 1)] {
            let mut buf = Vec::new();
            state.render(&mut buf, cols, rows, true).unwrap();
        }
        assert_eq!(state.handle_key(KeyCode::Esc, KeyModifiers::NONE), None);
        assert_eq!(
            state.handle_key(KeyCode::Char('k'), KeyModifiers::CONTROL),
            None
        );
        for (cols, rows) in [(100, 10), (40, 5), (10, 3), (3, 2), (1, 1)] {
            let mut buf = Vec::new();
            state.render(&mut buf, cols, rows, true).unwrap();
        }
    }

    #[test]
    fn initial_feedback_renders_in_banner_until_next_key() {
        let (targets, sessions, servers) = sample_fixture();
        let mut state = PickerState::new(targets, sessions, servers);
        state.set_feedback(Feedback {
            text: "office: connection refused".to_owned(),
            is_error: true,
        });

        let mut buf = Vec::new();
        state.render(&mut buf, 80, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(screen.contains("office: connection refused"));

        assert_eq!(state.handle_key(KeyCode::Down, KeyModifiers::NONE), None);
        assert!(state.feedback.is_none());

        let mut buf = Vec::new();
        state.render(&mut buf, 80, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(!screen.contains("office: connection refused"));
    }

    #[test]
    fn explicit_post_attach_feedback_takes_precedence_over_refreshing_banner() {
        let (targets, sessions, servers) = sample_fixture();
        let mut state = PickerState::new(targets.clone(), sessions.clone(), servers.clone());

        state.reset_after_attach(
            None,
            Some(Feedback {
                text: "The block closed".to_owned(),
                is_error: false,
            }),
        );
        let mut buf = Vec::new();
        state.render(&mut buf, 80, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(screen.contains("The block closed"));
        assert!(!screen.contains("Refreshing…"));

        // Completing discovery preserves the explicit message until the next key.
        state.apply_discovery(targets, sessions, servers, None);
        let mut buf = Vec::new();
        state.render(&mut buf, 80, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(screen.contains("The block closed"));
    }

    #[test]
    fn picker_quit_key_respects_configured_detach_key() {
        assert!(is_quit_key(
            KeyCode::Char('\\'),
            KeyModifiers::CONTROL,
            DetachKey::default()
        ));
        assert!(is_quit_key(
            KeyCode::Char('4'),
            KeyModifiers::CONTROL,
            DetachKey::default()
        ));
        assert!(!is_quit_key(
            KeyCode::Char('\\'),
            KeyModifiers::CONTROL | KeyModifiers::ALT,
            DetachKey::default()
        ));
        assert!(is_quit_key(
            KeyCode::Char(']'),
            KeyModifiers::CONTROL,
            DetachKey::Ctrl(0x1d)
        ));
        assert!(is_quit_key(
            KeyCode::Char('5'),
            KeyModifiers::CONTROL,
            DetachKey::Ctrl(0x1d)
        ));
        assert!(!is_quit_key(
            KeyCode::Char('\\'),
            KeyModifiers::CONTROL,
            DetachKey::Ctrl(0x1d)
        ));
        assert!(!is_quit_key(
            KeyCode::Char('\\'),
            KeyModifiers::CONTROL,
            DetachKey::None
        ));
        assert!(is_quit_key(
            KeyCode::Char('c'),
            KeyModifiers::CONTROL,
            DetachKey::None
        ));

        let (targets, sessions, servers) = sample_fixture();
        let mut state = PickerState::new(targets, sessions, servers);
        state.set_detach_key(DetachKey::Ctrl(0x1d));
        assert_eq!(
            state.handle_key(KeyCode::Char('\\'), KeyModifiers::CONTROL),
            None
        );
        assert_eq!(
            state.handle_key(KeyCode::Char(']'), KeyModifiers::CONTROL),
            Some(Outcome::Cancel)
        );
    }

    #[test]
    fn progressive_loading_renders_connecting_updates_and_timeout_warnings_and_preserves_focus() {
        // 1. Instant startup with empty list shows "Connecting to ..." instead of "No sessions yet".
        let mut state = PickerState::new(Vec::new(), Vec::new(), Vec::new());
        state.set_loading(
            vec!["local".to_owned(), "office".to_owned(), "lab".to_owned()],
            false,
        );
        let mut buf = Vec::new();
        state.render(&mut buf, 100, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(screen.contains("Connecting to local, office, +1 more…"));
        assert!(!screen.contains("No sessions yet"));

        // 2. Fast local server connects: its target appears immediately while remote servers still load.
        let local_target = test_target(0, 0, "[local] work / 1 zsh", "session:1", "block:1");
        let local_session = SessionChoice {
            server_index: 0,
            server_name: "local".to_owned(),
            session_id: "session:1".to_owned(),
            label: "work".to_owned(),
        };
        state.set_loading(vec!["office".to_owned(), "lab".to_owned()], false);
        state.apply_server_update(
            vec![local_target.clone()],
            vec![local_session.clone()],
            vec!["local".to_owned()],
            None,
            true,
        );
        let mut buf = Vec::new();
        state.render(&mut buf, 100, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(screen.contains("[local]") && screen.contains("work") && screen.contains("1 zsh"));
        assert!(screen.contains("Connecting to office, lab…"));

        // 3. One remote server times out while the other is still connecting: banner notifies immediately.
        state.set_loading(vec!["office".to_owned()], false);
        state.apply_server_update(
            vec![local_target.clone()],
            vec![local_session.clone()],
            vec!["local".to_owned()],
            Some("lab: discovery timed out".to_owned()),
            true,
        );
        let mut buf = Vec::new();
        state.render(&mut buf, 100, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(screen.contains("lab: discovery timed out"));
        assert!(screen.contains("Connecting to office…"));

        // 4. Remaining remote server connects: banner settles to just the timeout warning.
        let office_target = test_target(1, 1, "[office] api / 1 cargo", "session:2", "block:2");
        let office_session = SessionChoice {
            server_index: 1,
            server_name: "office".to_owned(),
            session_id: "session:2".to_owned(),
            label: "api".to_owned(),
        };
        state.set_loading(Vec::new(), false);
        state.apply_server_update(
            vec![local_target.clone(), office_target.clone()],
            vec![local_session.clone(), office_session.clone()],
            vec!["local".to_owned(), "office".to_owned()],
            None,
            false,
        );
        state.finish_loading();
        let mut buf = Vec::new();
        state.render(&mut buf, 100, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(
            screen.contains("[office]") && screen.contains("api") && screen.contains("1 cargo")
        );
        assert!(screen.contains("lab: discovery timed out"));
        assert!(!screen.contains("Connecting to"));

        // 5. Pending focus survives fast server arriving before the detached target's server.
        state.reset_after_attach(
            Some(FocusTarget {
                server_name: "office".to_owned(),
                session_id: "session:new".to_owned(),
                block_id: "block:new".to_owned(),
            }),
            None,
        );
        state.set_loading(vec!["office".to_owned()], true);
        // local refreshes first — pending_focus for office must stay armed.
        state.apply_server_update(
            vec![local_target.clone()],
            vec![local_session.clone()],
            vec!["local".to_owned()],
            None,
            true,
        );
        // office arrives next with the newly created block — it is focused automatically!
        let new_office_target =
            test_target(1, 1, "[office] fresh / 1 zsh", "session:new", "block:new");
        let new_office_session = SessionChoice {
            server_index: 1,
            server_name: "office".to_owned(),
            session_id: "session:new".to_owned(),
            label: "fresh".to_owned(),
        };
        state.set_loading(Vec::new(), true);
        state.apply_server_update(
            vec![local_target, new_office_target],
            vec![local_session, new_office_session],
            vec!["local".to_owned(), "office".to_owned()],
            None,
            false,
        );
        assert_eq!(
            state.handle_key(KeyCode::Enter, KeyModifiers::NONE),
            Some(Outcome::Selected(Selection::Attach(
                AttachSelection::Existing(1)
            )))
        );

        // 6. When all servers fail on startup, body shows "No reachable servers" instead of Ctrl-N hint.
        let mut empty = PickerState::new(Vec::new(), Vec::new(), Vec::new());
        empty.apply_server_update(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Some("remote: discovery timed out".to_owned()),
            false,
        );
        empty.finish_loading();
        let mut buf = Vec::new();
        empty.render(&mut buf, 100, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(screen.contains("No reachable servers"));
        assert!(screen.contains("remote: discovery timed out"));
    }

    #[test]
    fn picker_header_shows_active_forward_count() {
        let (targets, sessions, servers) = sample_fixture();
        let mut state = PickerState::new(targets, sessions, servers);

        state.set_active_forwards_count(1);
        let mut buf = Vec::new();
        state.render(&mut buf, 100, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(screen.contains("1 forward active"));

        state.set_active_forwards_count(2);
        let mut buf = Vec::new();
        state.render(&mut buf, 100, 10, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(screen.contains("2 forwards active"));

        // Also render Mode::Forwards with active forwards and listening ports.
        let mut view = ForwardsView::new(
            0,
            "local".to_owned(),
            "session:1".to_owned(),
            "work".to_owned(),
            Some("block:1".to_owned()),
        );
        view.apply_loaded(
            vec![ForwardEntry {
                server: Some("local".to_owned()),
                session_id: "session:1".to_owned(),
                session_label: "work".to_owned(),
                block_id: "block:fwd1".to_owned(),
                state: ForwardState::Active,
                flavor: crate::session::TunnelFlavor::Dial,
                ssh_agent: false,
                client: Some("host".to_owned()),
                listen: Some("127.0.0.1:8080".to_owned()),
                connect: Some("127.0.0.1:3000".to_owned()),
                connections: 1,
                owned_locally: true,
            }],
            vec![ListeningPort {
                port: 3000,
                address: "127.0.0.1".to_owned(),
                protocol: "tcp".to_owned(),
                pid: Some(10),
                process_label: Some("node".to_owned()),
            }],
            None,
        );
        state.mode = Mode::Forwards(Box::new(view));
        let mut buf = Vec::new();
        state.render(&mut buf, 100, 12, false).unwrap();
        let screen = String::from_utf8(buf).unwrap();
        assert!(screen.contains("Active Forwards"));
        assert!(screen.contains("[local]"));
        assert!(screen.contains("Listening Ports"));
        assert!(screen.contains("[forwarded]"));
        assert!(screen.contains("Enter forward"));
    }
}
