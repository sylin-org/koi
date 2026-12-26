use clap::{CommandFactory, Parser};
use koi::surfaces::cli::{Cli, Command};

#[test]
fn help_groups_all_visible_commands_by_intent() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_koi"))
        .arg("--help")
        .output()
        .expect("help");
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).expect("utf8");
    let mut groups = help.lines().filter(|line| !line.is_empty());
    for heading in [
        "Expose & Run",
        "Find & Connect",
        "Diagnose",
        "Trust, Credentials & Service",
    ] {
        assert!(groups.any(|line| line.starts_with(heading)), "{help}");
    }
    for term in [
        "ADR-049",
        "SNI",
        "Night-Garden",
        "occurrence stream",
        "member IPC",
    ] {
        assert!(!help.contains(term), "{term}");
    }
    let cli = Cli::command();
    for cmd in cli.get_subcommands() {
        let name = cmd.get_name();
        assert_eq!(
            help.split_whitespace().any(|word| word == name),
            !cmd.is_hide_set(),
            "{name}"
        );
    }
}

fn action(input: &str) -> String {
    let cli = Cli::try_parse_from(std::iter::once("koi").chain(input.split_whitespace()))
        .expect("valid command");
    let family = match cli.command.expect("command") {
        Command::Family(f) => f,
        Command::Legacy(l) => l.into(),
        _ => panic!("expected a command family"),
    };
    format!("{family:?}")
}

#[test]
fn legacy_commands_preserve_every_argument_and_default() {
    for (old, new, args) in [
        ("trust-web-root", "trust install", "--user"),
        ("ca bundle", "trust bundle", "--out ca.pem"),
        ("posture", "cert posture", "--cbom"),
        ("ssh-config", "ssh config", "--user demo --known-hosts-ca"),
        ("token mint", "auth mint", "svc --aud api --ttl 120 --json"),
        (
            "token create-workload",
            "auth token create",
            "web --network-scope lan --ttl 30",
        ),
        (
            "token create-workload",
            "auth token create",
            "--owner worker --expires-at-ms 12000",
        ),
        ("token revoke-workload", "auth token revoke", "abc"),
        ("token list-workloads", "auth token list", ""),
        ("totp", "auth totp", "status"),
        ("totp", "auth totp", "approve proposal.json"),
        ("mcp-serve", "mcp serve", "--scope lan"),
        ("mcp-config", "mcp config", "--client generic --http"),
        ("dns-put", "dns set", "demo A 127.0.0.1 --ttl 90"),
        (
            "listen-udp",
            "udp listen",
            "5000 --bind 127.0.0.1 --from 127.0.0.1",
        ),
        ("dns-put", "dns set", "demo A 127.0.0.1"),
        ("listen-udp", "udp listen", "5000"),
        ("mcp-config", "mcp config", ""),
    ] {
        assert_eq!(
            action(&format!("{old} {args}")),
            action(&format!("{new} {args}")),
            "{old}"
        );
    }
    action("cert issue web --out certs --short-lived");
    action("ssh cert --user demo");
}
