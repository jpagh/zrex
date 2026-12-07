use std::process::{Command, Stdio};

use anyhow::{Result, bail};

pub fn open_url(url: &str, browser_env: Option<&str>) -> Result<()> {
    validate_browser_url(url)?;
    let candidates = build_browser_commands(url, browser_env);
    let mut last_error = None;
    for (program, args) in candidates {
        match Command::new(&program)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(_child) => return Ok(()),
            Err(err) => {
                last_error = Some(format!("{program}: {err}"));
            }
        }
    }

    match last_error {
        Some(err) => bail!("failed to open `{url}` in browser ({err})"),
        None => bail!("no browser command available to open `{url}`"),
    }
}

fn validate_browser_url(url: &str) -> Result<()> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        bail!("refusing to open non-HTTP URL `{url}`");
    }
    if url.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        bail!("refusing to open malformed URL `{url}`");
    }
    #[cfg(target_os = "windows")]
    if url
        .chars()
        .any(|ch| matches!(ch, '&' | '|' | '^' | '%' | '<' | '>' | '"' | ';' | '`'))
    {
        bail!("refusing to open URL with unsafe shell characters `{url}`");
    }
    Ok(())
}

fn build_browser_commands(url: &str, browser_env: Option<&str>) -> Vec<(String, Vec<String>)> {
    let mut commands = Vec::new();
    if let Some(raw) = browser_env {
        for entry in raw.split(':') {
            if let Some(cmd) = parse_browser_entry(entry, url) {
                commands.push(cmd);
            }
        }
    }
    if commands.is_empty() {
        commands.push(default_os_opener(url));
    }
    commands
}

fn parse_browser_entry(entry: &str, url: &str) -> Option<(String, Vec<String>)> {
    let mut parts = entry.split_whitespace();
    let program = parts.next()?.to_owned();
    let mut substituted = false;
    let mut args = Vec::new();
    for part in parts {
        if part.contains("%s") {
            args.push(part.replace("%s", url));
            substituted = true;
        } else {
            args.push(part.to_owned());
        }
    }
    if !substituted {
        args.push(url.to_owned());
    }
    Some((program, args))
}

fn default_os_opener(url: &str) -> (String, Vec<String>) {
    #[cfg(target_os = "macos")]
    {
        ("open".to_owned(), vec![url.to_owned()])
    }
    #[cfg(target_os = "windows")]
    {
        (
            "cmd".to_owned(),
            vec![
                "/C".to_owned(),
                "start".to_owned(),
                String::new(),
                url.to_owned(),
            ],
        )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        ("xdg-open".to_owned(), vec![url.to_owned()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_command_parsing() {
        let cmds = build_browser_commands(
            "http://127.0.0.1:8080/app",
            Some("firefox --new-tab %s:chromium --app=%s:google-chrome"),
        );
        assert_eq!(
            cmds,
            vec![
                (
                    "firefox".to_owned(),
                    vec![
                        "--new-tab".to_owned(),
                        "http://127.0.0.1:8080/app".to_owned(),
                    ],
                ),
                (
                    "chromium".to_owned(),
                    vec!["--app=http://127.0.0.1:8080/app".to_owned()],
                ),
                (
                    "google-chrome".to_owned(),
                    vec!["http://127.0.0.1:8080/app".to_owned()],
                ),
            ]
        );
    }

    #[test]
    fn browser_command_skips_empty_entries_and_falls_back_to_os_opener() {
        let cmds = build_browser_commands("http://127.0.0.1:3000", Some(":  :firefox:"));
        assert_eq!(
            cmds,
            vec![(
                "firefox".to_owned(),
                vec!["http://127.0.0.1:3000".to_owned()]
            )]
        );

        let fallback = build_browser_commands("http://127.0.0.1:3000", Some(" : "));
        assert_eq!(fallback, vec![default_os_opener("http://127.0.0.1:3000")]);

        let none = build_browser_commands("http://127.0.0.1:3000", None);
        assert_eq!(none, vec![default_os_opener("http://127.0.0.1:3000")]);
    }
}
