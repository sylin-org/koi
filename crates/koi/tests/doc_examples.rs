//! Executable Markdown documentation test: parses every fenced `koi ...` CLI
//! command across active top-level guides and validates it through Clap's
//! `Cli::try_parse_from` so CLI flags and subcommands in prose never drift.

#![allow(clippy::unwrap_used)]

use clap::Parser;
use koi::surfaces::cli::Cli;
use std::fs;
use std::path::{Path, PathBuf};

const DOC_FILES: &[&str] = &[
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "docs/API.md",
    "docs/ARCHITECTURE.md",
    "docs/GETTING-STARTED.md",
    "docs/GUIDE.md",
    "docs/HOMELAB.md",
    "docs/LOCAL-DEV.md",
    "docs/MCP.md",
    "docs/MIGRATION.md",
    "docs/OPERATIONS.md",
    "docs/SECURITY-FEATURES.md",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn split_shell_words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None if c == '#' && cur.is_empty() => break,
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn substitute_placeholder(arg: &str, prev_flag: Option<&str>) -> String {
    if !arg.contains('<') && !arg.starts_with('$') && !arg.starts_with('%') {
        return arg.to_owned();
    }
    match prev_flag {
        Some(
            "--bind" | "--pond-bind" | "--tls-bind" | "--dns-bind" | "--peer-bind"
            | "--workload-bind",
        ) => "127.0.0.1:5641".into(),
        Some("--url") => "http://127.0.0.1:5641".into(),
        Some("--data-dir") => "/tmp/koi-doc-check".into(),
        Some("--suffix" | "--dns-zone") => "internal".into(),
        Some("--lan-interface") => "eth0".into(),
        Some("--onboarding") => "ask".into(),
        Some("--log-format") => "json".into(),
        Some("--output") => "rows".into(),
        _ => {
            let lower = arg.to_ascii_lowercase();
            if lower.contains("port") {
                "8080".into()
            } else if lower.contains("url") {
                "http://127.0.0.1:5641".into()
            } else if lower.contains("ip") || lower.contains("addr") {
                "127.0.0.1:8080".into()
            } else if lower.contains("source") {
                "services".into()
            } else if lower.contains("fqdn") || lower.contains("host") || lower.contains("name") {
                "demo.box.internal".into()
            } else {
                "sample".into()
            }
        }
    }
}

fn extract_koi_commands(md: &str) -> Vec<(usize, Vec<String>)> {
    let mut commands = Vec::new();
    let mut in_fence = false;
    let mut fence_is_shell = false;
    let mut continued = String::new();
    let mut start_line = 0usize;

    for (idx, raw) in md.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("```") {
            if in_fence {
                in_fence = false;
                fence_is_shell = false;
                continued.clear();
            } else {
                in_fence = true;
                let lang = rest.trim().to_ascii_lowercase();
                fence_is_shell = matches!(
                    lang.as_str(),
                    "" | "sh" | "bash" | "shell" | "zsh" | "console" | "powershell" | "ps1" | "cmd"
                );
            }
            continue;
        }
        if !in_fence || !fence_is_shell {
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(prefix) = trimmed.strip_suffix('\\') {
            if continued.is_empty() {
                start_line = lineno;
            }
            continued.push_str(prefix);
            continued.push(' ');
            continue;
        }
        let full = if continued.is_empty() {
            start_line = lineno;
            trimmed.to_owned()
        } else {
            let mut s = std::mem::take(&mut continued);
            s.push_str(trimmed);
            s
        };

        // Split chained commands on `&&`, `;`, `|` (outside quotes roughly via token split).
        for segment in full.split("&&") {
            let seg = segment.split('|').next().unwrap_or("").trim();
            let seg = seg.strip_prefix("$ ").unwrap_or(seg).trim();
            let seg = seg.strip_prefix("PS> ").unwrap_or(seg).trim();
            let seg = seg.strip_prefix("sudo ").unwrap_or(seg).trim();
            let mut words = split_shell_words(seg);
            // Skip leading VAR=val env assignments
            while words
                .first()
                .is_some_and(|w| w.contains('=') && !w.starts_with('-'))
            {
                words.remove(0);
            }
            let Some(first) = words.first() else {
                continue;
            };
            let is_koi = first == "koi"
                || first == "./koi"
                || first == "koi.exe"
                || first.ends_with("/koi")
                || first.ends_with("\\koi.exe");
            if !is_koi {
                continue;
            }
            // Strip shell redirections (`>`, `2>&1`, `<`)
            if let Some(pos) = words
                .iter()
                .position(|w| w.starts_with('>') || w.starts_with('<') || w == "2>&1")
            {
                words.truncate(pos);
            }
            words[0] = "koi".into();
            // Skip meta-placeholders like `koi <subcommand>` or `koi --help` / `koi --version`
            if words.len() == 2
                && (words[1] == "--help"
                    || words[1] == "--version"
                    || words[1] == "-h"
                    || words[1] == "-V")
            {
                continue;
            }
            if words
                .get(1)
                .is_some_and(|w| w.starts_with('<') || w.contains('|'))
            {
                continue;
            }
            let mut normalized = Vec::with_capacity(words.len());
            for (i, w) in words.iter().enumerate() {
                if i == 0 {
                    normalized.push(w.clone());
                } else {
                    let prev = normalized.last().map(String::as_str);
                    normalized.push(substitute_placeholder(w, prev));
                }
            }
            commands.push((start_line, normalized));
        }
    }
    commands
}

#[test]
fn documented_cli_commands_parse_against_live_clap_definition() {
    let root = repo_root();
    let mut total_checked = 0usize;
    let mut failures = Vec::new();

    for rel in DOC_FILES {
        let path = root.join(rel);
        let content = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (line, argv) in extract_koi_commands(&content) {
            total_checked += 1;
            if let Err(err) = Cli::try_parse_from(&argv) {
                failures.push(format!("{rel}:{line}: `{}` -> {err}", argv.join(" ")));
            }
        }
    }

    assert!(
        total_checked >= 40,
        "expected to verify at least 40 documented CLI commands, found {total_checked}"
    );
    assert!(
        failures.is_empty(),
        "Found {} stale/invalid documented CLI commands:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
