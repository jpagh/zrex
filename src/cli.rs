use std::path::PathBuf;

use anyhow::Result;

use crate::completion::{CompletionMode, Shell};
use crate::config::ServerConfig;

pub(crate) const USAGE: &str = "\
zrex: use a session on a Rex server from a terminal

Usage:
  zrex [--server SERVER] ls
  zrex [--server SERVER] [--detach-key KEY] p|pick
  zrex [--server SERVER] [--detach-key KEY] a|attach [SESSION] [--window SELECTOR] [--block SELECTOR]
  zrex [--server SERVER] kill SESSION
  zrex completion zsh|bash|fish [--install [--dir DIR]]
  zrex --help | --version

Commands:
  ls                   List sessions, windows, splits (1.1, 1.2, ...), active (*)
                       markers, and live terminal titles or foreground processes.
                       Without --server or REX_SERVER, queries a running local
                       server and saved servers from config.toml (skipping an
                       absent local server when saved servers exist).
  p, pick              Fuzzy-search sessions, windows, and splits across a
                       running local server (or REX_SERVER) and saved servers.
                       With --server, searches only that server.
  a, attach [SESSION]  Attach to a session block. Creates a new session if no
                       match exists, or uses the first session when SESSION is
                       omitted. Without --window, attaches to the session's
                       active window without changing what Rex.app shows.
  kill SESSION         Destroy the matching session on the target server.
  completion SHELL     Print a completion script for zsh, bash, or fish that
                       completes servers, sessions, windows, and blocks.

Arguments:
  SESSION              Matches a session label, full ID, or the last 4+
                       characters of an ID.

Options:
  -S, --server SERVER     Target server: saved alias from config.toml, `local`
                          (reserved), HTTP(S)/WS(S) URL, bare host:port,
                          unix:// socket URL (for example
                          unix:///path/to/server.sock), or ssh:// URL
                          (ssh://[USER@]HOST[:PORT][/SOCKET]). Overrides
                          REX_SERVER. Default: local Unix socket if running,
                          otherwise http://127.0.0.1:7297.
  -w, --window SELECTOR   Window for attach: 1-based number, label, window.block
                          (such as 1.2), or `-` for a new window with a server
                          label. An unmatched label creates a new window with
                          one shell block.
  -b, --block SELECTOR    Block inside the window for attach: 1-based number,
                          label, full ID, or 4+ character ID suffix.
  -d, --detach-key KEY    Detach key for attach and pick (default: ctrl-\\).
                          Accepts ctrl-a..ctrl-z, ctrl-\\, ctrl-], ctrl-^,
                          ctrl-_, ctrl-@, or none (off, disabled). Overrides
                          ZREX_DETACH_KEY and config.toml.
      --install           Write the completion script to the shell's user
                          completion directory (bash, fish, or zsh).
      --dir DIR           Target directory for `completion --install`.
  -h, --help              Print this help text and exit.
  -V, --version           Print version and exit.

Picker Controls (zrex pick):
  Type to filter by server, session, window/block, process, terminal title,
  or OSC 7501 program status.

  Up/Down, Tab/Shift-Tab  Move selection
  Enter                   Attach to the selected target
  Ctrl-G                  Toggle Agents view (sorted by attention priority)
  Ctrl-V                  Toggle compact / tree layout
  Ctrl-N                  Create a new session
  Ctrl-T                  Create a new window in a session
  Ctrl-R                  Rename session, window, or block (Ctrl-U resets)
  Ctrl-K                  Kill session, window, or block (s/w/b picks scope)
  Ctrl-U                  Clear the current input
  Ctrl-A / Ctrl-E         Move cursor to start or end of input (or Home/End)
  Alt-Left / Alt-Right    Move by word (also Ctrl-Left/Right, Alt-B/F)
  Esc                     Leave prompt or Agents view, or quit
  Ctrl-C, Ctrl-\\          Quit immediately (uses configured detach key)

While Attached:
  Ctrl-\\                  Detach and leave the session running. Returns to the
                          picker if launched from it (press twice to exit to
                          your shell).
  Alt-Ctrl-\\              Send a literal Ctrl-\\ to the remote block for nested
                          zrex (uses Alt with your configured detach key).

  Terminal output streams directly to your terminal, so native scrollback,
  mouse selection, clipboard, and OSC sequences work normally. zrex reconnects
  automatically when the connection drops.

Configuration & Environment:
  ~/.config/zrex/config.toml (or $XDG_CONFIG_HOME/zrex/config.toml)
    detach_key = \"ctrl-]\"   Default detach key
    picker_layout = \"tree\"  Default picker layout (compact or tree)
    [servers]               Saved server aliases (name = \"https://...\").
                            The name `local` is reserved.

  REX_SERVER                Default server (overridden by --server)
  ZREX_DETACH_KEY           Default detach key (overridden by --detach-key)
  ZREX_PICKER_LAYOUT        Default picker layout (compact or tree)
  XDG_CONFIG_HOME           Overrides ~/.config for config.toml and fish
  XDG_DATA_HOME             Overrides ~/.local/share for bash and zsh

Examples:
  zrex pick                      Open the interactive fuzzy picker
  zrex ls                        List sessions on local and saved servers
  zrex -S office a work          Attach to or create session `work` on `office`
  zrex a work -w 1.2             Attach to window 1, split block 2
  zrex a work -w -               Create a new window in `work` and attach
  zrex -d ctrl-] a work          Attach using Ctrl-] as the detach key
  zrex completion zsh --install  Install zsh tab completions";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Help,
    Version,
    List,
    Pick {
        detach_key: Option<String>,
    },
    Attach {
        target: Option<String>,
        window: Option<String>,
        block: Option<String>,
        detach_key: Option<String>,
    },
    Kill {
        target: String,
    },
    Completion {
        shell: Shell,
        mode: CompletionMode,
    },
    Unknown(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Subcommand {
    List,
    Pick,
    Attach,
    Kill,
    Completion,
}

impl Subcommand {
    pub(crate) const COMPLETION_NAMES: [&str; 7] =
        ["a", "attach", "kill", "ls", "p", "pick", "completion"];

    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "ls" => Some(Self::List),
            "p" | "pick" => Some(Self::Pick),
            "a" | "attach" => Some(Self::Attach),
            "kill" => Some(Self::Kill),
            "completion" => Some(Self::Completion),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ValueOption {
    Server,
    Window,
    Block,
    DetachKey,
    Dir,
}

#[derive(Default)]
pub(crate) struct Arguments {
    pub(crate) server: Option<String>,
    pub(crate) command: Option<String>,
    pub(crate) target: Option<String>,
    pub(crate) window: Option<String>,
    block: Option<String>,
    detach_key: Option<String>,
    install: bool,
    dir: Option<String>,
    pub(crate) pending: Option<ValueOption>,
    pub(crate) early_command: Option<Command>,
}

impl Arguments {
    /// A value flag at the end is an error for execution, but completion
    /// uses it to decide what kind of value to suggest.
    pub(crate) fn scan(args: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut parsed = Self::default();
        for arg in args {
            if let Some(option) = parsed.pending.take() {
                let slot = match option {
                    ValueOption::Server => &mut parsed.server,
                    ValueOption::Window => &mut parsed.window,
                    ValueOption::Block => &mut parsed.block,
                    ValueOption::DetachKey => &mut parsed.detach_key,
                    ValueOption::Dir => &mut parsed.dir,
                };
                *slot = Some(arg);
                continue;
            }
            match arg.as_str() {
                "-h" | "--help" => parsed.early_command = Some(Command::Help),
                "-V" | "--version" => parsed.early_command = Some(Command::Version),
                "-S" | "--server" => parsed.pending = Some(ValueOption::Server),
                "-w" | "--window" => parsed.pending = Some(ValueOption::Window),
                "-b" | "--block" => parsed.pending = Some(ValueOption::Block),
                "-d" | "--detach-key" => parsed.pending = Some(ValueOption::DetachKey),
                "--install" => parsed.install = true,
                "--dir" => parsed.pending = Some(ValueOption::Dir),
                _ if parsed.command.is_none() => parsed.command = Some(arg),
                _ if parsed.target.is_none() => parsed.target = Some(arg),
                _ => anyhow::bail!("unexpected argument {arg}"),
            }
            if parsed.early_command.is_some() {
                break;
            }
        }
        Ok(parsed)
    }
}

pub(crate) fn parse_args(
    args: impl IntoIterator<Item = String>,
    env_server: Option<String>,
) -> Result<(ServerConfig, Command)> {
    let Arguments {
        server,
        command,
        target,
        window,
        block,
        detach_key,
        install,
        dir,
        pending,
        early_command,
    } = Arguments::scan(args)?;
    let server = ServerConfig::from_sources(server, env_server);
    if let Some(command) = early_command {
        return Ok((server, command));
    }
    match pending {
        Some(ValueOption::Server) => anyhow::bail!("--server needs a server name or address"),
        Some(ValueOption::Window) => anyhow::bail!("--window needs a window number, a label, or -"),
        Some(ValueOption::Block) => {
            anyhow::bail!("--block needs a block number, a label, or an ID")
        }
        Some(ValueOption::DetachKey) => {
            anyhow::bail!("--detach-key needs a key such as ctrl-\\, ctrl-], or none")
        }
        Some(ValueOption::Dir) => anyhow::bail!("--dir needs a directory path"),
        None => {}
    }
    let cmd = match command.as_deref() {
        Some(name) => match Subcommand::parse(name) {
            Some(Subcommand::List) => {
                if target.is_some()
                    || window.is_some()
                    || block.is_some()
                    || detach_key.is_some()
                    || install
                    || dir.is_some()
                {
                    anyhow::bail!("usage: zrex [--server SERVER] ls");
                }
                Command::List
            }
            Some(Subcommand::Pick) => {
                if target.is_some()
                    || window.is_some()
                    || block.is_some()
                    || install
                    || dir.is_some()
                {
                    anyhow::bail!("usage: zrex [--server SERVER] [--detach-key KEY] p|pick");
                }
                Command::Pick { detach_key }
            }
            Some(Subcommand::Attach) => {
                if install || dir.is_some() {
                    anyhow::bail!(
                        "usage: zrex [--server SERVER] [--detach-key KEY] a|attach [SESSION] [--window SELECTOR] [--block SELECTOR]"
                    );
                }
                Command::Attach {
                    target,
                    window,
                    block,
                    detach_key,
                }
            }
            Some(Subcommand::Kill) => {
                if window.is_some()
                    || block.is_some()
                    || detach_key.is_some()
                    || install
                    || dir.is_some()
                {
                    anyhow::bail!("usage: zrex [--server SERVER] kill SESSION");
                }
                match target {
                    Some(target) => Command::Kill { target },
                    None => anyhow::bail!("kill needs a session"),
                }
            }
            Some(Subcommand::Completion) => {
                if window.is_some()
                    || block.is_some()
                    || detach_key.is_some()
                    || (dir.is_some() && !install)
                {
                    anyhow::bail!("usage: zrex completion zsh|bash|fish [--install [--dir DIR]]");
                }
                if dir.as_deref() == Some("") {
                    anyhow::bail!("--dir needs a directory path");
                }
                let shell = match target.as_deref() {
                    Some(other) => match Shell::parse(other) {
                        Some(shell) => shell,
                        None => {
                            anyhow::bail!(
                                "no completion script for {other}; use zsh, bash, or fish"
                            )
                        }
                    },
                    None => anyhow::bail!("completion needs zsh, bash, or fish"),
                };
                let mode = if install {
                    CompletionMode::Install {
                        dir: dir.map(PathBuf::from),
                    }
                } else {
                    CompletionMode::Print
                };
                Command::Completion { shell, mode }
            }
            None => Command::Unknown(name.to_owned()),
        },
        None => Command::Help,
    };
    Ok((server, cmd))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn pick_distinguishes_a_server_override_from_the_environment_default() {
        let env = Some("https://default.example".to_owned());
        for subcommand in ["pick", "p"] {
            assert_eq!(
                parse_args(args(&[subcommand]), env.clone()).unwrap(),
                (
                    ServerConfig::Env("https://default.example".to_owned()),
                    Command::Pick { detach_key: None }
                )
            );
            assert_eq!(
                parse_args(
                    args(&[subcommand, "-S", "https://only.example", "-d", "ctrl-]"]),
                    env.clone()
                )
                .unwrap(),
                (
                    ServerConfig::Explicit("https://only.example".to_owned()),
                    Command::Pick {
                        detach_key: Some("ctrl-]".to_owned())
                    }
                )
            );
            assert!(parse_args(args(&[subcommand, "--window", "1"]), None).is_err());
            assert!(parse_args(args(&[subcommand, "extra"]), None).is_err());
        }
    }

    #[test]
    fn bare_command_shows_help() {
        assert_eq!(
            parse_args(args(&[]), None).unwrap(),
            (ServerConfig::Default, Command::Help)
        );
        assert_eq!(
            parse_args(args(&["-S", "office"]), None).unwrap(),
            (ServerConfig::Explicit("office".to_owned()), Command::Help)
        );

        assert_eq!(parse_args(args(&["-h"]), None).unwrap().1, Command::Help);
        assert_eq!(
            parse_args(args(&["--help"]), None).unwrap().1,
            Command::Help
        );
        assert_eq!(
            parse_args(args(&["--version"]), None).unwrap().1,
            Command::Version
        );
        assert_eq!(
            parse_args(args(&["bogus"]), None).unwrap().1,
            Command::Unknown("bogus".to_owned())
        );
    }

    #[test]
    fn parses_cli_flags_and_commands() {
        let (server, cmd) = parse_args(args(&["ls"]), None).unwrap();
        assert_eq!(server, ServerConfig::Default);
        assert_eq!(cmd, Command::List);
        assert_eq!(
            parse_args(args(&["ls"]), Some(String::new())).unwrap().0,
            ServerConfig::Default
        );

        let (server, cmd) = parse_args(
            args(&["-S", "https://example.com", "a", "work", "-w", "1.2"]),
            Some("http://env:7297".to_owned()),
        )
        .unwrap();
        assert_eq!(
            server,
            ServerConfig::Explicit("https://example.com".to_owned())
        );
        assert_eq!(
            cmd,
            Command::Attach {
                target: Some("work".to_owned()),
                window: Some("1.2".to_owned()),
                block: None,
                detach_key: None,
            }
        );

        let (_, cmd) = parse_args(
            args(&[
                "attach",
                "work",
                "--window",
                "1",
                "--block",
                "2",
                "--detach-key",
                "none",
            ]),
            None,
        )
        .unwrap();
        assert_eq!(
            cmd,
            Command::Attach {
                target: Some("work".to_owned()),
                window: Some("1".to_owned()),
                block: Some("2".to_owned()),
                detach_key: Some("none".to_owned()),
            }
        );

        let (server, cmd) =
            parse_args(args(&["kill", "work"]), Some("http://env:7297".to_owned())).unwrap();
        assert_eq!(server, ServerConfig::Env("http://env:7297".to_owned()));
        assert_eq!(
            cmd,
            Command::Kill {
                target: "work".to_owned()
            }
        );

        assert!(parse_args(args(&["kill"]), None).is_err());
        assert!(parse_args(args(&["kill", "work", "--detach-key", "ctrl-]"]), None).is_err());
        assert!(parse_args(args(&["ls", "-d", "ctrl-]"]), None).is_err());
        assert!(parse_args(args(&["-S"]), None).is_err());
        assert!(parse_args(args(&["-d"]), None).is_err());
        assert!(parse_args(args(&["-w"]), None).is_err());
        assert!(parse_args(args(&["-b"]), None).is_err());
        assert!(parse_args(args(&["a", "one", "two"]), None).is_err());

        assert_eq!(
            parse_args(args(&["completion", "zsh"]), None).unwrap().1,
            Command::Completion {
                shell: Shell::Zsh,
                mode: CompletionMode::Print,
            }
        );
        assert_eq!(
            parse_args(args(&["completion", "bash", "--install"]), None)
                .unwrap()
                .1,
            Command::Completion {
                shell: Shell::Bash,
                mode: CompletionMode::Install { dir: None },
            }
        );
        assert_eq!(
            parse_args(args(&["completion", "--install", "zsh"]), None)
                .unwrap()
                .1,
            Command::Completion {
                shell: Shell::Zsh,
                mode: CompletionMode::Install { dir: None },
            }
        );
        assert_eq!(
            parse_args(
                args(&["completion", "zsh", "--install", "--dir", "/tmp/zfunc"]),
                None
            )
            .unwrap()
            .1,
            Command::Completion {
                shell: Shell::Zsh,
                mode: CompletionMode::Install {
                    dir: Some(PathBuf::from("/tmp/zfunc")),
                },
            }
        );
        assert_eq!(
            parse_args(
                args(&["completion", "--install", "--dir", "/tmp/fish", "fish"]),
                None
            )
            .unwrap()
            .1,
            Command::Completion {
                shell: Shell::Fish,
                mode: CompletionMode::Install {
                    dir: Some(PathBuf::from("/tmp/fish")),
                },
            }
        );
        assert!(parse_args(args(&["completion", "powershell"]), None).is_err());
        assert!(parse_args(args(&["completion"]), None).is_err());
        assert!(parse_args(args(&["completion", "--install"]), None).is_err());
        assert!(parse_args(args(&["completion", "zsh", "--dir", "/tmp/zfunc"]), None).is_err());
        assert!(parse_args(args(&["completion", "zsh", "--install", "--dir"]), None).is_err());
        assert!(parse_args(args(&["completion", "zsh", "--install", "--dir", ""]), None).is_err());
    }

    #[test]
    fn parse_args_rejects_unused_flags_and_positional_targets() {
        for bad_ls in [
            args(&["ls", "work"]),
            args(&["ls", "--window", "1"]),
            args(&["ls", "-w", "1"]),
            args(&["ls", "--block", "1"]),
            args(&["ls", "-b", "1"]),
            args(&["ls", "--install"]),
            args(&["ls", "--dir", "/tmp"]),
        ] {
            let err = parse_args(bad_ls, None).unwrap_err();
            assert_eq!(err.to_string(), "usage: zrex [--server SERVER] ls");
        }

        for bad_pick in [args(&["pick", "--install"]), args(&["p", "--dir", "/tmp"])] {
            let err = parse_args(bad_pick, None).unwrap_err();
            assert_eq!(
                err.to_string(),
                "usage: zrex [--server SERVER] [--detach-key KEY] p|pick"
            );
        }

        for bad_attach in [
            args(&["a", "work", "--install"]),
            args(&["attach", "--dir", "/tmp"]),
        ] {
            let err = parse_args(bad_attach, None).unwrap_err();
            assert_eq!(
                err.to_string(),
                "usage: zrex [--server SERVER] [--detach-key KEY] a|attach [SESSION] [--window SELECTOR] [--block SELECTOR]"
            );
        }

        for bad_kill in [
            args(&["kill", "work", "--window", "1"]),
            args(&["kill", "work", "-w", "1"]),
            args(&["kill", "work", "--block", "1"]),
            args(&["kill", "work", "-b", "1"]),
            args(&["kill", "--window", "1"]),
            args(&["kill", "work", "--install"]),
            args(&["kill", "work", "--dir", "/tmp"]),
        ] {
            let err = parse_args(bad_kill, None).unwrap_err();
            assert_eq!(
                err.to_string(),
                "usage: zrex [--server SERVER] kill SESSION"
            );
        }

        for bad_completion in [
            args(&["completion", "zsh", "--window", "1"]),
            args(&["completion", "zsh", "-w", "1"]),
            args(&["completion", "bash", "--block", "1"]),
            args(&["completion", "fish", "-b", "1"]),
            args(&["completion", "--window", "1"]),
            args(&["completion", "zsh", "--dir", "/tmp/zfunc"]),
            args(&["completion", "--dir", "/tmp/zfunc"]),
        ] {
            let err = parse_args(bad_completion, None).unwrap_err();
            assert_eq!(
                err.to_string(),
                "usage: zrex completion zsh|bash|fish [--install [--dir DIR]]"
            );
        }
    }
}
