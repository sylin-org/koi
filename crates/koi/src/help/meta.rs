//! The `CommandMeta` map — the augmentation clap cannot express.
//!
//! Clap (`crate::cli`) is the single source of truth for the *command tree*:
//! which leaf commands exist, their args, and their flags. This module carries the
//! presentation/semantic metadata that clap does not model — glyphs, categories,
//! long descriptions, curated examples, HTTP-API equivalents, and confirmation
//! gates — keyed by the **clap moniker path** (e.g. `"mdns admin drain"`).
//!
//! Drift between the two is a **test failure**: see the conformance tests in
//! `super` (`meta_covers_every_clap_leaf` and `every_example_parses`). Migrated
//! from the former `command-surface` crate's `build_manifest()` (P09).

use std::collections::HashMap;
use std::sync::LazyLock;

use super::glyph::{Color, Glyph, Presentation};

#[derive(Clone, Copy, Debug)]
pub struct Example {
    pub command: &'static str,
    pub description: &'static str,
}

/// An HTTP API endpoint reference for CLI help display.
///
/// Shows the HTTP equivalent of a CLI command (e.g. `GET /v1/mdns/discover`).
/// Full OpenAPI metadata is owned by the domain crates via `#[utoipa::path]`.
#[derive(Clone, Copy, Debug)]
pub struct ApiEndpoint {
    pub method: &'static str,
    pub path: &'static str,
}

/// Pre-invocation confirmation gate metadata.
///
/// Checked by the CLI dispatch layer before the handler runs, via
/// [`super::confirm::gate_meta`]. Has no effect on HTTP endpoints — the API is
/// not interactive. The token + message here are the single source of truth
/// for a command's confirmation prompt (no hardcoded tokens at the call site).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmation {
    /// Prompt the user to type an exact token (e.g. `"RESET"`).
    TypeToken {
        message: &'static str,
        token: &'static str,
    },
}

/// Presentation + semantic metadata for one clap leaf command.
///
/// Everything here is what clap *cannot* express; the command tree itself
/// (existence, args, flags) is owned by `crate::cli`.
#[derive(Clone, Copy, Debug)]
pub struct CommandMeta {
    /// The clap moniker path, e.g. `"mdns admin drain"` (the map key too).
    pub name: &'static str,
    pub summary: &'static str,
    pub category: KoiCategory,
    pub tags: &'static [KoiTag],
    pub scope: KoiScope,
    pub examples: &'static [Example],
    pub see_also: &'static [&'static str],
    /// Multi-paragraph explanation shown by the `?` detail view.
    pub long_description: &'static str,
    /// HTTP API equivalents. Empty slice means CLI-only.
    pub api: &'static [ApiEndpoint],
    /// Optional pre-invocation confirmation gate (CLI-only). Consulted by
    /// dispatch via [`super::confirm::gate_meta`] before the handler runs.
    pub confirmation: Option<Confirmation>,
}

// ── Classification axes (concrete; no generic traits) ────────────────

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum KoiCategory {
    Core,
    Discovery,
    /// OS trust-store management (`koi trust`). Installs arbitrary roots.
    TrustStore,
    Dns,
    Health,
    Proxy,
    Udp,
    Mcp,
}

impl KoiCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Core => "Core",
            Self::Discovery => "Discovery (mDNS)",
            Self::TrustStore => "Trust store",
            Self::Dns => "DNS",
            Self::Health => "Health",
            Self::Proxy => "Proxy",
            Self::Udp => "UDP",
            Self::Mcp => "MCP",
        }
    }

    pub fn order(&self) -> u8 {
        match self {
            Self::Core => 0,
            Self::Discovery => 1,
            Self::TrustStore => 3,
            Self::Dns => 4,
            Self::Health => 5,
            Self::Proxy => 6,
            Self::Udp => 7,
            Self::Mcp => 8,
        }
    }

    pub fn cli_prefix(&self) -> &'static str {
        match self {
            Self::Core => "",
            Self::Discovery => "mdns ",
            Self::TrustStore => "trust ",
            Self::Dns => "dns ",
            Self::Health => "health ",
            Self::Proxy => "proxy ",
            Self::Udp => "udp ",
            Self::Mcp => "mcp ",
        }
    }

    pub fn cli_name(&self) -> &'static str {
        match self {
            Self::Core => "status",
            Self::Discovery => "mdns",
            Self::TrustStore => "trust",
            Self::Dns => "dns",
            Self::Health => "health",
            Self::Proxy => "proxy",
            Self::Udp => "udp",
            Self::Mcp => "mcp",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Self::Core => "Service lifecycle and system info",
            Self::Discovery => "Discover and announce services on the local network",
            Self::TrustStore => "Install CA roots in the OS trust store",
            Self::Dns => "Local DNS resolver with static records",
            Self::Health => "Service health checks and monitoring",
            Self::Proxy => "TLS-terminating reverse proxy",
            Self::Udp => "UDP datagram bridging for containers",
            Self::Mcp => "Expose the LAN to AI agents over MCP",
        }
    }
}

impl Glyph for KoiCategory {
    fn presentations(&self) -> &'static [Presentation] {
        match self {
            Self::Core => &[Presentation::Emoji("⚙"), Presentation::Ascii("[core]")],
            Self::Discovery => &[Presentation::Emoji("🐠"), Presentation::Ascii("[koi]")],
            Self::TrustStore => &[Presentation::Emoji("🪪"), Presentation::Ascii("[root]")],
            Self::Dns => &[Presentation::Emoji("🌐"), Presentation::Ascii("[dns]")],
            Self::Health => &[Presentation::Emoji("💓"), Presentation::Ascii("[health]")],
            Self::Proxy => &[Presentation::Emoji("🔀"), Presentation::Ascii("[proxy]")],
            Self::Udp => &[Presentation::Emoji("📡"), Presentation::Ascii("[udp]")],
            Self::Mcp => &[Presentation::Emoji("🤖"), Presentation::Ascii("[mcp]")],
        }
    }

    fn color(&self) -> Option<Color> {
        Some(Color::Accent)
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum KoiTag {
    Streaming,
    Destructive,
    Mutating,
    ReadOnly,
    Elevated,
    Admin,
    CliOnly,
}

impl KoiTag {
    /// Whether this tag conveys *actionable* information worth showing
    /// prominently. Non-highlight tags are hidden in highlight-only modes.
    pub fn highlight(&self) -> bool {
        matches!(
            self,
            Self::Destructive | Self::Elevated | Self::Streaming | Self::CliOnly
        )
    }
}

impl Glyph for KoiTag {
    fn presentations(&self) -> &'static [Presentation] {
        match self {
            Self::Streaming => &[Presentation::Emoji("⇶"), Presentation::Ascii(">>")],
            Self::Destructive => &[Presentation::Emoji("⚠"), Presentation::Ascii("!!")],
            Self::Elevated => &[Presentation::Emoji("🔒"), Presentation::Ascii("^^")],
            Self::CliOnly => &[Presentation::Emoji("⌨"), Presentation::Ascii("[cli]")],
            _ => &[],
        }
    }

    fn color(&self) -> Option<Color> {
        match self {
            Self::Destructive => Some(Color::Danger),
            Self::Elevated => Some(Color::Warning),
            Self::Streaming => Some(Color::Info),
            Self::Admin => Some(Color::Warning),
            Self::CliOnly => Some(Color::Muted),
            _ => None,
        }
    }

    fn badge(&self) -> Option<&'static str> {
        match self {
            Self::Streaming => Some("streaming"),
            Self::Destructive => Some("!destructive"),
            Self::Mutating => Some("mutating"),
            Self::ReadOnly => Some("read-only"),
            Self::Elevated => Some("elevated"),
            Self::Admin => Some("admin"),
            Self::CliOnly => Some("cli-only"),
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum KoiScope {
    Public,
    Admin,
}

impl Glyph for KoiScope {
    fn badge(&self) -> Option<&'static str> {
        match self {
            Self::Admin => Some("admin"),
            _ => None,
        }
    }

    fn color(&self) -> Option<Color> {
        None
    }
}

// ── Lookup ───────────────────────────────────────────────────────────

/// All command metadata, keyed by the clap moniker path.
pub static META: LazyLock<HashMap<&'static str, CommandMeta>> = LazyLock::new(build_meta);

/// Look up a command by its space-joined clap moniker (e.g. `"dns lookup"`).
pub fn get(name: &str) -> Option<&'static CommandMeta> {
    META.get(name)
}

/// All commands in a category, sorted by name (catalog order).
pub fn by_category(cat: KoiCategory) -> Vec<&'static CommandMeta> {
    let mut items: Vec<_> = META.values().filter(|m| m.category == cat).collect();
    items.sort_by_key(|m| m.name);
    items
}

/// Categories that appear in the map, in display order.
pub fn categories_in_order() -> Vec<KoiCategory> {
    let mut categories: Vec<KoiCategory> = Vec::new();
    for m in META.values() {
        if !categories.contains(&m.category) {
            categories.push(m.category);
        }
    }
    categories.sort_by_key(|c| c.order());
    categories
}

/// Curated getting-started examples per category (3-5 each).
/// These tell a workflow story, not an exhaustive command reference.
pub fn curated_examples(category: KoiCategory) -> &'static [Example] {
    match category {
        KoiCategory::Core => &[
            Example {
                command: "koi launch",
                description: "Open Koi's interface",
            },
            Example {
                command: "koi status",
                description: "Quick look at all capabilities",
            },
            Example {
                command: "koi install",
                description: "Install as a system service",
            },
        ],
        KoiCategory::Discovery => &[
            Example {
                command: "koi mdns announce \"My API\" _http._tcp 8080",
                description: "Publish a service",
            },
            Example {
                command: "koi mdns discover",
                description: "Find services on the network",
            },
            Example {
                command: "koi mdns subscribe _http._tcp",
                description: "Watch for service changes",
            },
            Example {
                command: "koi mdns admin ls",
                description: "List all daemon registrations",
            },
        ],
        KoiCategory::Dns => &[
            Example {
                command: "koi dns add app.internal 10.0.0.5",
                description: "Create a static record",
            },
            Example {
                command: "koi dns lookup app.internal",
                description: "Test name resolution",
            },
            Example {
                command: "koi dns serve",
                description: "Start the resolver",
            },
        ],
        KoiCategory::Health => &[
            Example {
                command: "koi health add api --http https://app/health",
                description: "Register an HTTP check",
            },
            Example {
                command: "koi health status",
                description: "Snapshot of all checks",
            },
            Example {
                command: "koi health watch --interval 5",
                description: "Live dashboard",
            },
        ],
        KoiCategory::Proxy => &[
            Example {
                command: "koi proxy add web --listen 8443 --backend 127.0.0.1:8080",
                description: "TLS-terminate in front of a TCP backend",
            },
            Example {
                command: "koi proxy status",
                description: "Show listeners and their real state",
            },
            Example {
                command: "koi proxy list",
                description: "List all proxy entries",
            },
        ],
        KoiCategory::Udp => &[
            Example {
                command: "koi udp bind --port 5353",
                description: "Bind a host UDP port",
            },
            Example {
                command: "koi udp status",
                description: "Show active bindings",
            },
            Example {
                command: "koi udp send <id> --dest 10.0.0.5:5353 'hello'",
                description: "Send a datagram",
            },
        ],
        KoiCategory::Mcp => &[Example {
            command: "koi mcp serve",
            description: "Serve MCP over stdio for an AI agent host",
        }],
        KoiCategory::TrustStore => &[
            Example {
                command: "koi trust install ./step-ca-root.pem",
                description: "Trust a step-ca root system-wide",
            },
            Example {
                command: "koi trust list",
                description: "Show the roots Koi installed",
            },
        ],
    }
}

/// Quick-start examples shown on the top-level catalog.
pub fn quick_start_examples() -> &'static [Example] {
    &[
        Example {
            command: "koi mdns discover",
            description: "Find services on the network",
        },
        Example {
            command: "koi health watch",
            description: "Live health dashboard",
        },
    ]
}

fn build_meta() -> HashMap<&'static str, CommandMeta> {
    let entries: &[CommandMeta] = COMMANDS;
    let mut map = HashMap::with_capacity(entries.len());
    for meta in entries {
        let previous = map.insert(meta.name, *meta);
        debug_assert!(previous.is_none(), "duplicate command meta: {}", meta.name);
    }
    map
}

/// The command metadata table. One entry per clap leaf command.
static COMMANDS: &[CommandMeta] = &[
    // ── Core ─────────────────────────────────────────────────────────
    CommandMeta {
        name: "install",
        summary: "Install Koi as a service (--user for per-user)",
        long_description: "\
Registers Koi as a service so it starts automatically on boot (ADR-036).

The init system is detected by capability: Windows uses the Service Control
Manager; Linux uses systemd where present, OpenRC where rc-update is present,
and otherwise stages the binary, prints how to run it, and exits non-zero;
macOS uses a launchd plist. With --user, a per-user systemd service is
installed instead (no sudo needed; linger is enabled) where one is possible.

The standard port run (5641/5642/5643, plus derived Pond port 5644) is probed
first; when occupied, a free run is chosen and the three configurable ports are
recorded in the config file the service reads. Port decisions already declared
in a config file or systemd drop-in are honored.

Requires elevated privileges (Administrator / sudo) for system installs.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Elevated, KoiTag::Mutating, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi install",
            description: "Install the system service",
        }],
        see_also: &["uninstall"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "uninstall",
        summary: "Uninstall the Koi system service",
        long_description: "\
Removes the Koi system service registration. The daemon will be stopped
if it is currently running, and the service entry will be deleted.

State and configuration files are NOT removed - only the service
registration itself. You can re-install later with 'koi install'.

Requires elevated privileges (Administrator / sudo).",
        category: KoiCategory::Core,
        tags: &[
            KoiTag::Elevated,
            KoiTag::Destructive,
            KoiTag::Mutating,
            KoiTag::CliOnly,
        ],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi uninstall",
            description: "Remove the system service",
        }],
        see_also: &["install", "factory-reset"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "config init",
        summary: "Write the documented default config file",
        long_description: "\
Writes a fully commented TOML config to the platform location (or --config path).
Precedence: CLI flag > environment variable > config file > built-in default.
Refuses to overwrite an existing file unless --force is passed.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi config init",
            description: "Create the default config",
        }],
        see_also: &["config show", "config path"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "config show",
        summary: "Print the config file in effect",
        long_description: "\
Prints the resolved config file with its location, or \"none\" when this
installation runs on built-in defaults. Without --config, an authenticated
local daemon's launch path wins over the invoking user's default path.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi config show",
            description: "Show the active config",
        }],
        see_also: &["config init", "config path"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "config path",
        summary: "Print the config file path",
        long_description: "\
Prints the explicit --config path, otherwise the authenticated local daemon's
launch path when available, otherwise this invocation's platform default.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi config path",
            description: "Show the config path",
        }],
        see_also: &["config show"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "version",
        summary: "Show version information",
        long_description: "\
Prints the Koi version and build platform. Use --json for machine-readable
output.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi version",
                description: "Show version and platform",
            },
            Example {
                command: "koi version --json",
                description: "JSON output",
            },
        ],
        see_also: &["status"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_serve::http::paths::UNIFIED_STATUS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "launch",
        summary: "Open Koi's interface in a web browser",
        long_description: "\
Opens Koi's unified interface in the default web browser. Services, Certmesh,
installation settings and product information use the same destinations as the
desktop app.

By default opens http://localhost:5641/ui. If you are using a custom port
(--port or KOI_PORT), that port is used instead.

The daemon must be running for the interface to load.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly, KoiTag::CliOnly],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi launch",
                description: "Open Koi in the default browser",
            },
            Example {
                command: "koi --port 8080 launch",
                description: "Open Koi on a custom port",
            },
        ],
        see_also: &["status"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "status",
        summary: "Show status of all capabilities",
        long_description: "\
Displays the canonical Koi capability ladder: mDNS, certmesh, trust,
DNS, health, proxy, UDP, runtime, IPC, and Pond. Shows whether each
subsystem is running, along with key metrics.

Live status comes from the running daemon's composed status boundary.
Without a reachable daemon, every row is marked not observed; the CLI
does not infer domain truth from configuration or private state files.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi status",
                description: "Show capability status",
            },
            Example {
                command: "koi status --json",
                description: "JSON output for scripting",
            },
        ],
        see_also: &["version"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_serve::http::paths::UNIFIED_STATUS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "pond status",
        summary: "Show Pond sharing state and its exact LAN URL",
        long_description: "\
Reads Pond's desired and observed state through authenticated local control.
The result includes the actual listener URL selected by Koi, the firewall
assessment, and an actionable reason when sharing is unavailable.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Admin,
        examples: &[
            Example {
                command: "koi pond status",
                description: "Show Pond state and firewall truth",
            },
            Example {
                command: "koi pond status --json",
                description: "Machine-readable Pond state",
            },
        ],
        see_also: &["pond start", "pond stop", "status"],
        api: &[ApiEndpoint {
            method: "GET",
            path: "/v1/pond",
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "pond start",
        summary: "Start the read-only Pond LAN surface",
        long_description: "\
Persists Pond sharing desire, waits for Koi's listener reconciliation, and
prints the exact socket-backed URL returned by the daemon. If Koi cannot
share, the command exits non-zero with the daemon's recovery explanation.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi pond start",
            description: "Start sharing and print the exact URL",
        }],
        see_also: &["pond status", "pond stop"],
        api: &[ApiEndpoint {
            method: "PUT",
            path: "/v1/pond",
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "pond stop",
        summary: "Stop Pond sharing and close its listener",
        long_description: "\
Clears Pond sharing desire and closes the read-only LAN listener. The local
operator API remains loopback-only and unaffected.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi pond stop",
            description: "Stop sharing Pond",
        }],
        see_also: &["pond status", "pond start"],
        api: &[ApiEndpoint {
            method: "DELETE",
            path: "/v1/pond",
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "token show",
        summary: "Print the daemon access token",
        long_description: "\
Prints the current daemon access token (DAT) — the secret that authorizes
mutating HTTP requests (anything that is not a GET). The token is read from
the breadcrumb file the daemon writes on startup.

For safety it refuses to print to a non-tty (where it could be captured in
logs or scrollback) unless you pass --force. To hand the token to a
container, prefer `koi token write`.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[
            Example {
                command: "koi token show",
                description: "Print the token (tty only)",
            },
            Example {
                command: "koi token show --json",
                description: "Emit {\"token\": \"...\"} for scripting",
            },
        ],
        see_also: &["token write"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "token write",
        summary: "Write the daemon token to a 0600 file",
        long_description: "\
Writes the current daemon access token to a file with owner-only
permissions (0600 on Unix; ACL-restricted on Windows), ready to mount into
a container as a secret. Pair with `--http-bind` to expose the daemon and
let containers authenticate their requests.",
        category: KoiCategory::Core,
        tags: &[KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi token write /run/koi/token",
            description: "Write the token for mounting into a container",
        }],
        see_also: &["token show"],
        api: &[],
        confirmation: None,
    },
    // ── Certmesh (provisional) ───────────────────────────────────────
    CommandMeta {
        name: "certmesh found",
        summary: "Found a mesh on this computer (provisional)",
        long_description: "\
Makes the operator key in the Koi service, prints the recovery sheet once
(the pin and 24 words) and asks for three of the words. Only then is the
first roster signed. The words never reach the service. Runs as an
administrator: it talks to the service's local authority, which no token
reaches.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh found --manual",
            description: "Found a mesh in manual mode",
        }],
        see_also: &["certmesh check-sheet", "certmesh status"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh check-sheet",
        summary: "Check a recovery sheet against this mesh",
        long_description: "\
Asks for a sheet's pin and words and says whether they belong to this
mesh. Signs nothing.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh check-sheet",
            description: "Check the sheet in the drawer",
        }],
        see_also: &["certmesh found"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh status",
        summary: "What protects this mesh, and who runs Koi",
        long_description: "\
This computer's Certmesh state from the local authority, with the account
Koi runs as and, in plain words, what protects the mesh and what can take
it over.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh status",
            description: "Show the mesh and its protection",
        }],
        see_also: &["certmesh change"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh change",
        summary: "Change the roster: preview, confirm, sign, deliver",
        long_description: "\
Prepares the change, shows it, asks for yes, asks for a code or the
security key when the mesh requires one, signs with the operator key and
reports which members hold the new roster. Who may approve cannot change
here: that needs the recovery words.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh change --admit nas=KEY-ID",
            description: "Admit a machine whose key id was compared with it",
        }],
        see_also: &["certmesh approve", "certmesh status"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh approve",
        summary: "Approve a change prepared earlier",
        long_description: "\
Shows a change an agent or the operator prepared (POST
/v1/certmesh/prepare or MCP certmesh_prepare), asks for yes and the
confirmations the mesh requires, then signs it.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh approve 0123abcd",
            description: "Approve a prepared change",
        }],
        see_also: &["certmesh change"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh code enable",
        summary: "Require an authenticator code for approvals",
        long_description: "\
Makes a code secret, seals it beside the operator key and shows its
enrollment once. From then on, an approval needs a code, which opens a
session for one batch of changes.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh code enable",
            description: "Enroll an authenticator app",
        }],
        see_also: &["certmesh code end"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh code end",
        summary: "End the approval session a code opened",
        long_description: "\
Ends the session at once instead of after its batch or ten minutes.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh code end",
            description: "End the session",
        }],
        see_also: &["certmesh code enable"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh install-web-root",
        summary: "Install the web root the pinned mesh names (root step)",
        long_description: "\
Linux, root only, run by a root-owned path unit: installs into the system
trust store the web root a staged proof carries, only if the proof verifies
from the pin root recorded at founding and is no older than the last one;
with nothing staged, removes it. Anything else is refused and nothing
changes. On Windows the Local System service koi-system does the same.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh install-web-root",
            description: "Install, replace or remove the web root (as root)",
        }],
        see_also: &["certmesh status"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh join",
        summary: "Join a mesh with the join string an operator gave",
        long_description: "\
Reads the join string (pin, optional invite and addresses) from its argument
or, better, from standard input, so an invite never shows in the process
list. Asks the keepers to list this machine and prints the phrase and
fingerprint the operator can check. `koi install --join -` does the same
while installing for the whole machine.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh join --name kitchen",
            description: "Join, reading the string from standard input",
        }],
        see_also: &["certmesh status"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh window open",
        summary: "Open a join window for new machines",
        long_description: "\
Prepares a roster that lets keepers hold join requests until a deadline,
up to a cap, and asks you to confirm before signing. Admission on name and
address is off by default and refused in manual mode.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh window open --hours 24",
            description: "Open a window for a day",
        }],
        see_also: &["certmesh admit", "certmesh window close"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh window close",
        summary: "Close the join window",
        long_description: "\
Prepares a roster with no join window; keepers drop what they held.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh window close",
            description: "Close the window",
        }],
        see_also: &["certmesh window open"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh invite",
        summary: "Issue a join string with a one-use invite for a named machine",
        long_description: "\
Needs an open window and the operator key. The invite admits one request
with that name, once, inside this window. `invite all` opens a
name-and-address window instead, after a confirm, and prints one join
string for every machine; give --security-key when the mesh requires a
co-signature.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh invite kitchen",
            description: "Invite the machine kitchen",
        }],
        see_also: &["certmesh admit"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh join-string",
        summary: "Print the join string without an invite",
        long_description: "\
The pin, the checkpoint and this machine's address. A request that uses
it is admitted on its fingerprint or phrase.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh join-string",
            description: "Print the bare join string",
        }],
        see_also: &["certmesh admit"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh admit",
        summary: "Admit the waiting requests in one approval",
        long_description: "\
Reviews the keepers' waiting list: invites, given fingerprints, phrases
(NAME=WORDS) and expected names and addresses. Shows each request with its
evidence, holds back duplicates and unexpected names, and signs one roster
after you confirm.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh admit --fingerprint",
            description: "Type the fingerprints the joining machines show, then confirm",
        }],
        see_also: &["certmesh window open"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh remove",
        summary: "Remove members after a preview",
        long_description: "\
Shows which members take the removal at once (those connected to this
computer, within a second) and when the rest stop accepting the removed
machine: the end of the window they hold. After you confirm, signs one
roster and reports which members hold it.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh remove nas --preview",
            description: "Preview removing a member",
        }],
        see_also: &["certmesh change", "certmesh status"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh duty suggest",
        summary: "Suggest keepers from observed uptime",
        long_description: "\
Lists the keepers and ranks the other members by how long their links
have stayed connected to this machine. Signs nothing: a duty changes only
with an approved roster.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh duty suggest",
            description: "Rank members for the keeper duty",
        }],
        see_also: &["certmesh duty assign"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_certmesh::http::paths::DUTIES,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh duty assign",
        summary: "Give a member the keeper duty",
        long_description: "\
Prepares a roster that gives the member the keeper duty, shows how long
its link has stayed connected here, and signs it after you confirm.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh duty assign nas",
            description: "Make a member a keeper",
        }],
        see_also: &["certmesh duty suggest", "certmesh duty move"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh duty release",
        summary: "Take the keeper duty from a member",
        long_description: "\
Prepares a roster without the member's keeper duty. The preview warns
when one keeper or none would be left.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh duty release nas",
            description: "Release a keeper",
        }],
        see_also: &["certmesh duty move"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh duty move",
        summary: "Move the keeper duty in one approval",
        long_description: "\
Gives the duty to one member and takes it from another in one roster:
how a lost keeper is replaced.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh duty move old-nas new-nas",
            description: "Replace a keeper",
        }],
        see_also: &["certmesh duty suggest", "certmesh attention"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh grant add",
        summary: "Let a member ask this machine for an operation",
        long_description: "\
Records, on this machine, that the member may ask it for the operation,
against the member's machine key. Nothing is sent to the member and no
token is made: the member's own link carries each call.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh grant add laptop status",
            description: "Let laptop read this machine's status",
        }],
        see_also: &["certmesh grant remove", "certmesh ask"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh grant remove",
        summary: "Take a grant back",
        long_description: "\
Takes the named operations, or every one, from the member. Its next
call is refused.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh grant remove laptop",
            description: "Take every grant from laptop",
        }],
        see_also: &["certmesh grant list"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh grant list",
        summary: "The grants this machine made",
        long_description: "\
Each member this machine granted an operation, by name and key, and the
operations a machine can grant.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh grant list",
            description: "List grants",
        }],
        see_also: &["certmesh grant add"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_certmesh::http::paths::GRANTS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh ask",
        summary: "Ask a member for an operation",
        long_description: "\
Calls the member over this machine's own link. The member answers only
if it granted this machine's key the operation.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh ask nas status",
            description: "Read nas's Certmesh status",
        }],
        see_also: &["certmesh grant add"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh attention",
        summary: "What wants a decision on this machine",
        long_description: "\
Waiting requests, a mesh with one keeper or none, a keeper that went
quiet, a stale roster, a refused listed machine, the weakest evidence, a
link that does not hold, a member that cannot be called, a protocol
version mismatch. Empty means healthy.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh attention",
            description: "Show the attention list",
        }],
        see_also: &["certmesh status"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_certmesh::http::paths::ATTENTION,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh recover",
        summary: "Take the mesh back with the recovery words",
        long_description: "\
Type the 24 words on this computer or a fresh one. Koi finds the members
over the network, trusts only a chain that holds a roster those words
signed, and warns when fewer than half of the listed members answer. With
--since it shows what changed since that day and offers the machines
removed since; --restore names the ones to list again. It signs the roster
that starts the next epoch, makes this computer the operator computer and
retires the old operator keys, and reports which members hold it and
which still refuse a listed machine. With the words, each restored machine
makes a new web key, which a keeper or the next approval signs, and retiring
the operator computers replaces the web root, which members install by
themselves. The words never reach the
service and never leave this computer.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh recover --since 2026-12-01 --restore nas",
            description: "Recover after a theft and list nas again",
        }],
        see_also: &["certmesh replace-words", "certmesh status"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_certmesh::http::paths::RECOVERY,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh replace-words",
        summary: "Replace the recovery words",
        long_description: "\
Type the old words; a new sheet is printed and three of its words are
typed back. The old and new words both sign the roster that names the new
key, every member keeps it as its checkpoint and refuses the old words from
then on, and the report names each member that does not hold it yet. The
web root is replaced too, since the words derive its key; members install
it by themselves. The pin does not change. Join strings made afterwards
carry the checkpoint.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh replace-words",
            description: "Replace words that may have been seen",
        }],
        see_also: &["certmesh recover", "certmesh check-sheet"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh operator add",
        summary: "Make this computer an operator computer",
        long_description: "\
With the recovery words, adds the operator key the service makes here to
the roster. An operator key alone cannot do this.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh operator add --name desk",
            description: "Approve from the desktop too",
        }],
        see_also: &["certmesh operator retire"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh operator retire",
        summary: "Retire an operator computer",
        long_description: "\
With the recovery words, removes an operator computer's key from the
roster; members refuse its signature from then on. An operator key alone
cannot do this.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh operator retire old-laptop",
            description: "Retire a computer no longer used",
        }],
        see_also: &["certmesh operator add"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh standby enable",
        summary: "Make this machine the standby holder",
        long_description: "\
Off by default, and refused in manual mode. With the recovery words, adds
a second recovery-level key made here, kept by the service encrypted under
a passphrase typed here. It can recover the mesh with
`koi certmesh recover --standby` and can never add, replace or retire a
recovery-level key. This machine becomes a second place from which the
mesh can be taken.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh standby enable",
            description: "Keep a standby on the always-on server",
        }],
        see_also: &["certmesh standby retire", "certmesh recover"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh standby retire",
        summary: "Retire the standby holder",
        long_description: "\
With the recovery words, signs a roster without the standby key. Every
member keeps it as its checkpoint and refuses the standby from then on.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh standby retire",
            description: "Retire the standby",
        }],
        see_also: &["certmesh standby enable"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh leave",
        summary: "Leave the mesh",
        long_description: "\
Stops Certmesh here and deletes this machine's key, pin, checkpoint,
roster, kept rosters, remembered removals, invites and sealed secrets; on
Linux, as root, also the recorded pin and the installed web root. Needs
local administration and no secret, so a lost secret never strands a
machine. It can then join another mesh.",
        category: KoiCategory::Core,
        tags: &[
            KoiTag::Elevated,
            KoiTag::Destructive,
            KoiTag::Mutating,
            KoiTag::CliOnly,
        ],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh leave",
            description: "Leave the old mesh before joining a new one",
        }],
        see_also: &["certmesh join"],
        api: &[],
        confirmation: Some(Confirmation::TypeToken {
            message: "\
This machine leaves its mesh: its machine key and everything it holds of\n\
the mesh are deleted. Other members refuse it until it is admitted again.",
            token: "LEAVE",
        }),
    },
    CommandMeta {
        name: "certmesh guest list",
        summary: "Guests, the guest issuer and the LAN-names holders",
        long_description: "\
Lists the guests the roster holds, each with its address and route (the
bundle labelled as the weakest), the member holding the guest-issuer duty
and its role name, and the members a gateway forwards the suffix to.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh guest list",
            description: "Show guests",
        }],
        see_also: &["certmesh guest add", "certmesh guest binding"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_certmesh::http::paths::GUESTS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh guest add",
        summary: "Add an appliance as a guest",
        long_description: "\
Prepares a roster with the guest's name, address and route (acme,
signing-request or bundle), and signs it after you confirm. An ACME
guest then needs one binding.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh guest add gw 192.0.2.1",
            description: "Add the gateway as an ACME guest",
        }],
        see_also: &["certmesh guest binding", "certmesh guest issuer"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh guest remove",
        summary: "Remove a guest",
        long_description: "\
Prepares a roster without the guest: its name stops resolving and the
guest issuer's authority is narrowed, the old one revoked.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh guest remove printer",
            description: "Remove a guest",
        }],
        see_also: &["certmesh guest list"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh guest issuer",
        summary: "Give or move the guest-issuer duty",
        long_description: "\
Gives a member the guest-issuer duty, taking it from the member that
holds it, in one approval. The member serves ACME to guests at the role
name acme.<suffix> on the guest port; guests renew against it unchanged.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh guest issuer nas",
            description: "Make nas the guest issuer",
        }],
        see_also: &["certmesh guest binding", "certmesh guest lan-names"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh guest lan-names",
        summary: "Give or take the LAN-names duty",
        long_description: "\
Marks a member as one the gateway's resolver forwards the mesh suffix
to. Every member answers the mesh names; the duty says which ones the
gateway asks.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh guest lan-names nas",
            description: "Forward the suffix to nas",
        }],
        see_also: &["certmesh guest list"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh guest binding",
        summary: "The three values to paste into an ACME guest",
        long_description: "\
Asks the guest issuer, over its link and signed with this computer's
operator key, for a binding: the directory, a key id and an HMAC key.
It admits one account, for this guest's name only, once, within an hour.
Asks you to type yes, and for the authenticator code when this computer
requires one; right after the approval that added the guest, neither.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh guest binding gw",
            description: "Get the gateway's binding",
        }],
        see_also: &["certmesh guest add"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh guest sign",
        summary: "Sign a guest's own signing request",
        long_description: "\
Signs the guest's request for its name with the web authority's working
copy, for 90 days. The guest keeps its key. Asks you to type yes, and for
the authenticator code when this computer requires one.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh guest sign printer printer.csr --out printer.pem",
            description: "Sign a printer's request",
        }],
        see_also: &["certmesh guest bundle"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh guest bundle",
        summary: "Make a key and certificate for a guest (weakest)",
        long_description: "\
Makes the key here and writes chain, key and root to a folder. The
certificate's subject carries the bundle's label: the key crossed once.
Asks you to type yes, and for the authenticator code when this computer
requires one.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh guest bundle camera ./camera",
            description: "Make a camera's bundle",
        }],
        see_also: &["certmesh guest sign"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh web status",
        summary: "The web branch on this computer",
        long_description: "\
The chain this computer serves from (the approval's or a keeper's), when its
machine authority and certificate end, the web deadline and its warning,
whether keepers renew, where its files go and the mesh names it answers.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh web status",
            description: "Show the web branch",
        }],
        see_also: &["certmesh web files", "certmesh status"],
        api: &[
            ApiEndpoint {
                method: "GET",
                path: koi_certmesh::http::paths::WEB,
            },
            ApiEndpoint {
                method: "GET",
                path: koi_certmesh::http::paths::WEB_REVOCATIONS,
            },
        ],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh web files",
        summary: "Write the certificate as files for another server",
        long_description: "\
Writes cert.pem, chain.pem, fullchain.pem and key.pem into a folder Koi's
account can write, after every new certificate, and then runs the reload
command if one is given. Koi's own listener does not need them.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh web files /var/lib/koi/web-files --reload \"systemctl reload nginx\"",
            description: "Write the files and reload a server after each renewal",
        }],
        see_also: &["certmesh web status", "certmesh web no-files"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh web no-files",
        summary: "Stop writing the certificate as files",
        long_description: "\
Stops writing the files. The files already written stay where they are.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh web no-files",
            description: "Stop writing the files",
        }],
        see_also: &["certmesh web files"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh web revocations",
        summary: "The mesh's revocation list",
        long_description: "\
The revocation list the held roster carries, base64 DER, signed by the
suffix-limited authority: every machine and renewal authority of a removed
member. A device without Koi can be given it.",
        category: KoiCategory::Core,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh web revocations",
            description: "Print the revocation list",
        }],
        see_also: &["certmesh web status"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_certmesh::http::paths::WEB_REVOCATIONS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "certmesh replace-web-root",
        summary: "Replace the web root with the recovery words",
        long_description: "\
On an operator computer: asks for the recovery words, finds the newest roster
the members hold, and after a yes signs a roster that starts the next epoch
with a new web root and suffix authority, and every member's web authority
signed again under it. Members install the new root and drop the old one
when they adopt the roster. Use it when the web authority's working copy may
have leaked.",
        category: KoiCategory::Core,
        tags: &[KoiTag::Mutating, KoiTag::Elevated, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi certmesh replace-web-root",
            description: "Replace the web root (asks for the words, then a yes)",
        }],
        see_also: &["certmesh web status"],
        api: &[],
        confirmation: None,
    },
    // ── Discovery (mDNS) ─────────────────────────────────────────────
    CommandMeta {
        name: "mdns discover",
        summary: "Discover services on the local network",
        long_description: "\
Performs a multicast DNS browse on the local network and streams discovered
services to the terminal. By default it browses for all service types.
Provide a service type to filter (e.g. _http._tcp).

The command runs as a streaming operation - it will keep discovering
services until you press Ctrl+C or the --timeout expires.",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Streaming, KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi mdns discover",
                description: "Discover all service types",
            },
            Example {
                command: "koi mdns discover --timeout 10",
                description: "Stop after 10 seconds",
            },
        ],
        see_also: &["mdns subscribe", "mdns resolve"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_mdns::http::paths::DISCOVER,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns ping",
        summary: "Actively query the LAN now",
        long_description: "\
Forces the daemon's mDNS query burst: the meta-browse worker restarts,
re-querying _services._dns-sd._udp (the question every mDNS client answers)
and then each known service type, so every host on the network replies
immediately instead of waiting for its own announcement timer.

Use this when the discovery view feels stale or a device that just joined
has not shown up yet. Idempotent - repeated pings simply restart the burst.",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi mdns ping",
            description: "Ask every mDNS client to announce itself now",
        }],
        see_also: &["mdns discover"],
        api: &[ApiEndpoint {
            method: "POST",
            path: "/v1/mdns/browser/query",
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns announce",
        summary: "Announce a service on the local network",
        long_description: "\
Publishes a service on the local network via multicast DNS so that other
devices can discover it. The service stays registered in the daemon until
explicitly unregistered or the daemon shuts down.

Arguments: <name> <service-type> <port> [key=value ...]

The name is a human-readable label. The service type follows the mDNS
convention (e.g. _http._tcp, _ssh._tcp). Trailing key=value pairs become
TXT records.",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi mdns announce \"My App\" _http._tcp 8080",
                description: "Announce an HTTP service",
            },
            Example {
                command: "koi mdns announce \"NAS\" _smb._tcp 445 version=3",
                description: "With TXT record",
            },
        ],
        see_also: &["mdns unregister", "mdns discover"],
        api: &[ApiEndpoint {
            method: "POST",
            path: koi_mdns::http::paths::ANNOUNCE,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns unregister",
        summary: "Unregister a previously announced service",
        long_description: "\
Removes a service registration that was created with 'koi mdns announce'.
The registration ID was returned when the service was announced and can
also be found via 'koi mdns admin ls'.",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi mdns unregister abc123",
            description: "Remove a registration by ID",
        }],
        see_also: &["mdns announce", "mdns admin ls"],
        api: &[ApiEndpoint {
            method: "DELETE",
            path: koi_mdns::http::paths::UNREGISTER,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns resolve",
        summary: "Resolve a specific service instance",
        long_description: "\
Performs a targeted mDNS resolve for a specific service instance name.
Returns the host, port, IP addresses, and TXT records for that instance.

The instance name is the full mDNS name including the service type and
.local. suffix (e.g. \"My App._http._tcp.local.\").",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi mdns resolve \"My App._http._tcp.local.\"",
            description: "Resolve a service instance",
        }],
        see_also: &["mdns discover"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_mdns::http::paths::RESOLVE,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns subscribe",
        summary: "Subscribe to lifecycle events for a service type",
        long_description: "\
Streams real-time lifecycle events (found, lost, updated) for services
matching a given type. Useful for building reactive automations.

The subscription runs until Ctrl+C or --timeout. Each event is emitted
as a line of JSON when --json is used, or as a formatted line otherwise.",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Streaming, KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi mdns subscribe _http._tcp",
                description: "Stream service events",
            },
            Example {
                command: "koi mdns subscribe _http._tcp --json",
                description: "NDJSON for piping",
            },
        ],
        see_also: &["mdns discover"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_mdns::http::paths::SUBSCRIBE,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns admin status",
        summary: "Show daemon status",
        long_description: "\
Shows the internal mDNS daemon state: number of active registrations,
how many are alive vs draining, and whether the mDNS engine is running.",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Admin, KoiTag::ReadOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi mdns admin status",
            description: "Check daemon registration status",
        }],
        see_also: &["mdns admin ls"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_mdns::http::paths::ADMIN_STATUS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns admin ls",
        summary: "List all registrations",
        long_description: "\
Lists every active service registration in the daemon, including
registration IDs, service types, ports, and current state (alive/draining).",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Admin, KoiTag::ReadOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi mdns admin ls",
            description: "List all registrations",
        }],
        see_also: &["mdns admin inspect", "mdns admin status"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_mdns::http::paths::ADMIN_LS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns admin inspect",
        summary: "Inspect a registration by ID or prefix",
        long_description: "\
Shows detailed information about a single registration, including its
full mDNS advertisement, TXT records, creation time, and current state.
You can use a full ID or a unique prefix.",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Admin, KoiTag::ReadOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi mdns admin inspect abc123",
            description: "Inspect a registration",
        }],
        see_also: &["mdns admin ls"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_mdns::http::paths::ADMIN_INSPECT,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns admin unregister",
        summary: "Force-unregister a registration",
        long_description: "\
Immediately removes a registration from the daemon without a graceful
drain period. The service will stop being advertised on the network
instantly. Use 'mdns admin drain' for a graceful removal.",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Admin, KoiTag::Destructive, KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi mdns admin unregister abc123",
            description: "Force-unregister a registration",
        }],
        see_also: &["mdns admin drain", "mdns admin ls"],
        api: &[ApiEndpoint {
            method: "DELETE",
            path: koi_mdns::http::paths::ADMIN_UNREGISTER,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns admin drain",
        summary: "Force-drain a registration",
        long_description: "\
Puts a registration into draining state. The service continues to respond
to existing queries but no new announcements are sent. After the drain
period expires, the registration is fully removed.",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Admin, KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi mdns admin drain abc123",
            description: "Drain a registration",
        }],
        see_also: &["mdns admin revive", "mdns admin unregister"],
        api: &[ApiEndpoint {
            method: "POST",
            path: koi_mdns::http::paths::ADMIN_DRAIN,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "mdns admin revive",
        summary: "Revive a draining registration",
        long_description: "\
Moves a registration out of draining state back to alive. The service
resumes normal mDNS announcements on the network.",
        category: KoiCategory::Discovery,
        tags: &[KoiTag::Admin, KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi mdns admin revive abc123",
            description: "Revive a registration",
        }],
        see_also: &["mdns admin drain"],
        api: &[ApiEndpoint {
            method: "POST",
            path: koi_mdns::http::paths::ADMIN_REVIVE,
        }],
        confirmation: None,
    },
    // ── DNS ──────────────────────────────────────────────────────────
    CommandMeta {
        name: "dns serve",
        summary: "Start the DNS resolver",
        long_description: "\
Starts the local DNS resolver on the configured port (default 53).
The resolver handles queries for static records added via 'dns add'
and can forward unknown queries upstream.

Requires elevated privileges because port 53 is a privileged port.",
        category: KoiCategory::Dns,
        tags: &[KoiTag::Elevated, KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi dns serve",
            description: "Start the resolver",
        }],
        see_also: &["dns stop", "dns status", "dns add"],
        api: &[ApiEndpoint {
            method: "POST",
            path: koi_dns::http::paths::SERVE,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "dns stop",
        summary: "Stop the DNS resolver",
        long_description: "\
Stops the local DNS resolver. Static records are preserved and will be
served again when the resolver is restarted.",
        category: KoiCategory::Dns,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi dns stop",
            description: "Stop the resolver",
        }],
        see_also: &["dns serve"],
        api: &[ApiEndpoint {
            method: "POST",
            path: koi_dns::http::paths::STOP,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "dns status",
        summary: "Show DNS resolver status",
        long_description: "\
Shows whether the DNS resolver is running, which port and zone it is
configured for, and the number of static and mDNS-derived records.",
        category: KoiCategory::Dns,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi dns status",
            description: "Check resolver status",
        }],
        see_also: &["dns serve", "dns list"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_dns::http::paths::STATUS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "dns lookup",
        summary: "Lookup a name through the resolver",
        long_description: "\
Queries the local DNS resolver for a name. Supports A, AAAA, or ANY
record types via --record-type.

This is useful for testing that static records and mDNS-derived entries
resolve correctly before pointing production traffic at the resolver.",
        category: KoiCategory::Dns,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi dns lookup example.internal",
                description: "Query default (A) record",
            },
            Example {
                command: "koi dns lookup example.internal --record-type AAAA",
                description: "Query IPv6",
            },
        ],
        see_also: &["dns add", "dns list"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_dns::http::paths::LOOKUP,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "dns add",
        summary: "Add a static DNS entry",
        long_description: "\
Creates a static DNS record in the local resolver. The entry is persisted
to disk and survives daemon restarts.

Arguments: <name> <ip>

The name should be within the configured DNS zone (default: .internal).",
        category: KoiCategory::Dns,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[
            Example {
                command: "koi dns add example.internal 10.0.0.10",
                description: "Add a static record",
            },
            Example {
                command: "koi dns add db.internal 10.0.0.20",
                description: "Add another",
            },
        ],
        see_also: &["dns remove", "dns list", "dns lookup"],
        api: &[ApiEndpoint {
            method: "POST",
            path: koi_dns::http::paths::ADD,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "dns remove",
        summary: "Remove a static DNS entry",
        long_description: "\
Removes a static DNS record from the resolver. The change takes effect
immediately and is persisted to disk.",
        category: KoiCategory::Dns,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi dns remove example.internal",
            description: "Remove a static record",
        }],
        see_also: &["dns add", "dns list"],
        api: &[ApiEndpoint {
            method: "DELETE",
            path: koi_dns::http::paths::REMOVE,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "dns txt set",
        summary: "Publish an ephemeral DNS TXT value",
        long_description: "\
Publishes one in-memory TXT value in Koi's configured DNS zone. The value is
not persisted and disappears when the daemon stops. ACME dns-01 providers use
this command to publish their challenge proof.

Arguments: <name> <value>",
        category: KoiCategory::Dns,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi dns txt set _acme-challenge.app.internal <value>",
            description: "Publish an ACME challenge",
        }],
        see_also: &["dns txt clear"],
        api: &[ApiEndpoint {
            method: "PUT",
            path: koi_dns::http::paths::TXT,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "dns txt clear",
        summary: "Remove an exact ephemeral DNS TXT value",
        long_description: "\
Removes one exact in-memory TXT value without disturbing other values at the
same owner name. ACME providers should call this after validation completes.

Arguments: <name> <value>",
        category: KoiCategory::Dns,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi dns txt clear _acme-challenge.app.internal <value>",
            description: "Remove an ACME challenge",
        }],
        see_also: &["dns txt set"],
        api: &[ApiEndpoint {
            method: "DELETE",
            path: koi_dns::http::paths::TXT,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "dns list",
        summary: "List all resolvable names",
        long_description: "\
Shows all names the DNS resolver can answer for: static records added
via 'dns add' and entries derived from mDNS service discovery.",
        category: KoiCategory::Dns,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi dns list",
            description: "List static records",
        }],
        see_also: &["dns add", "dns lookup"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_dns::http::paths::LIST,
        }],
        confirmation: None,
    },
    // ── Health ────────────────────────────────────────────────────────
    CommandMeta {
        name: "health status",
        summary: "Show current health status",
        long_description: "\
Shows the current state of all registered health checks: service name,
check type (HTTP/TCP), last result, and last transition time.",
        category: KoiCategory::Health,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi health status",
                description: "Show health snapshot",
            },
            Example {
                command: "koi health status --json",
                description: "JSON for monitoring",
            },
        ],
        see_also: &["health watch", "health log"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_health::http::paths::STATUS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "health watch",
        summary: "Live terminal watch view",
        long_description: "\
Displays a live-updating dashboard of all health checks. The screen
refreshes at the configured interval (default: 2 seconds). Press
Ctrl+C to exit.

Use --interval to control refresh rate.",
        category: KoiCategory::Health,
        tags: &[KoiTag::Streaming, KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi health watch",
                description: "Default refresh rate",
            },
            Example {
                command: "koi health watch --interval 5",
                description: "Refresh every 5 seconds",
            },
        ],
        see_also: &["health status"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_health::http::paths::STATUS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "health add",
        summary: "Add a service health check",
        long_description: "\
Registers a new health check with the daemon. Supported check types:

  --http <url>      HTTP GET, expects 2xx response
  --tcp <host:port> TCP connection check

The check runs at the daemon's configured interval and reports state
transitions (healthy → unhealthy and back).",
        category: KoiCategory::Health,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[
            Example {
                command: "koi health add api --http https://example.com/health",
                description: "Add an HTTP check",
            },
            Example {
                command: "koi health add db --tcp 127.0.0.1:5432",
                description: "TCP port check",
            },
        ],
        see_also: &["health remove", "health status"],
        api: &[ApiEndpoint {
            method: "POST",
            path: koi_health::http::paths::ADD,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "health remove",
        summary: "Remove a service health check",
        long_description: "\
Removes a health check registration. The check stops running immediately
while its already-recorded transition history remains available in the log.",
        category: KoiCategory::Health,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi health remove api",
            description: "Remove a check",
        }],
        see_also: &["health add", "health status"],
        api: &[ApiEndpoint {
            method: "DELETE",
            path: koi_health::http::paths::REMOVE,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "health log",
        summary: "Show health transition log",
        long_description: "\
Shows the history of health state transitions: when services went from
healthy to unhealthy and back. Each entry includes a timestamp, service
name, old state, new state, and reason.",
        category: KoiCategory::Health,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi health log",
            description: "Show transition log",
        }],
        see_also: &["health status", "health watch"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_health::http::paths::LOG,
        }],
        confirmation: None,
    },
    // ── Proxy ─────────────────────────────────────────────────────────
    CommandMeta {
        name: "proxy add",
        summary: "Add or update a proxy entry",
        long_description: "\
Adds a TLS-terminating TCP passthrough. Koi binds the listen port, terminates
TLS with an operator-provided override certificate, a supplied node identity,
or a generated self-signed cert, then pipes raw bytes to the backend — so WebSockets and any bidirectional
protocol work transparently.

It is passthrough only: no path routing, no header injection, no rewrites. For
those, point this proxy at Caddy/Traefik/nginx and let them do L7 routing.

Arguments: <name> --listen <port> --backend <host:port>

If a proxy with the same name exists, it is updated in place.",
        category: KoiCategory::Proxy,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[
            Example {
                command: "koi proxy add web --listen 8443 --backend 127.0.0.1:8080",
                description: "Add a TLS passthrough",
            },
            Example {
                command: "koi proxy add api --listen 9443 --backend 127.0.0.1:3000",
                description: "Another passthrough",
            },
        ],
        see_also: &["proxy remove", "proxy list", "proxy status"],
        api: &[ApiEndpoint {
            method: "POST",
            path: koi_proxy::http::paths::ADD,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "proxy remove",
        summary: "Remove a proxy entry",
        long_description: "\
Removes a proxy entry by name. The listener stops immediately and the
port is released.",
        category: KoiCategory::Proxy,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi proxy remove web",
            description: "Remove a proxy",
        }],
        see_also: &["proxy add", "proxy list"],
        api: &[ApiEndpoint {
            method: "DELETE",
            path: koi_proxy::http::paths::REMOVE,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "proxy status",
        summary: "Show proxy status",
        long_description: "\
Shows all proxy listeners: name, listen port, backend, TLS certificate source
(override, supplied, or self-signed), and real STATE — running, or the bind/accept error
(e.g. 'address in use') when a listener failed to start.",
        category: KoiCategory::Proxy,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi proxy status",
            description: "Show proxy status",
        }],
        see_also: &["proxy list", "proxy add"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_proxy::http::paths::STATUS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "proxy list",
        summary: "List configured proxies",
        long_description: "\
Lists all configured proxy entries with their names, listen ports,
and backends. Use 'proxy status' for runtime details.",
        category: KoiCategory::Proxy,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi proxy list",
            description: "List proxies",
        }],
        see_also: &["proxy status", "proxy add"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_proxy::http::paths::LIST,
        }],
        confirmation: None,
    },
    // ── UDP ───────────────────────────────────────────────────────────
    CommandMeta {
        name: "udp bind",
        summary: "Bind a host UDP port",
        long_description: "\
Creates a new UDP socket on the host and returns a binding ID. The
binding is lease-based: it expires after `--lease` seconds unless
renewed with 'udp heartbeat'.

Containers cannot bind host UDP ports directly, so this command
provides a bridge: bind via Koi, then send/receive datagrams
through the binding ID.",
        category: KoiCategory::Udp,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi udp bind --port 5353",
                description: "Bind port 5353",
            },
            Example {
                command: "koi udp bind --port 0 --lease 600",
                description: "OS-assigned port, 10 min lease",
            },
        ],
        see_also: &["udp unbind", "udp status", "udp heartbeat"],
        api: &[ApiEndpoint {
            method: "POST",
            path: koi_udp::http::paths::BIND,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "udp unbind",
        summary: "Unbind (close) a UDP binding",
        long_description: "\
Closes a previously bound UDP socket and releases the port. Any
in-progress recv streams are terminated.",
        category: KoiCategory::Udp,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi udp unbind <id>",
            description: "Close a binding",
        }],
        see_also: &["udp bind", "udp status"],
        api: &[ApiEndpoint {
            method: "DELETE",
            path: koi_udp::http::paths::UNBIND,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "udp send",
        summary: "Send a datagram through a binding",
        long_description: "\
Sends a UDP datagram through an existing binding. The payload is
provided as a string on the CLI (base64-encoded in the HTTP API).
The destination is a host:port pair.",
        category: KoiCategory::Udp,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi udp send <id> --dest 10.0.0.5:5353 'hello'",
            description: "Send a datagram",
        }],
        see_also: &["udp bind"],
        api: &[ApiEndpoint {
            method: "POST",
            path: koi_udp::http::paths::SEND,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "udp status",
        summary: "Show active UDP bindings",
        long_description: "\
Lists all active UDP bindings with their IDs, local addresses, and
remaining lease times.",
        category: KoiCategory::Udp,
        tags: &[KoiTag::ReadOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi udp status",
            description: "List bindings",
        }],
        see_also: &["udp bind", "udp unbind"],
        api: &[ApiEndpoint {
            method: "GET",
            path: koi_udp::http::paths::STATUS,
        }],
        confirmation: None,
    },
    CommandMeta {
        name: "udp heartbeat",
        summary: "Renew a binding's lease",
        long_description: "\
Extends the lease of an active UDP binding, preventing it from
expiring. The lease is reset to its original duration.",
        category: KoiCategory::Udp,
        tags: &[KoiTag::Mutating],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi udp heartbeat <id>",
            description: "Renew lease",
        }],
        see_also: &["udp bind", "udp status"],
        api: &[ApiEndpoint {
            method: "PUT",
            path: koi_udp::http::paths::HEARTBEAT,
        }],
        confirmation: None,
    },
    // ── MCP ───────────────────────────────────────────────────────────
    CommandMeta {
        name: "mcp serve",
        summary: "Serve the MCP protocol over stdio",
        long_description: "\
Runs a Model Context Protocol (MCP) server on stdin/stdout so an AI agent
host (Claude Code, Claude Desktop, or any MCP client) can use Koi's local
network as a substrate: discover, name, and announce LAN services.

The server talks to a running Koi daemon (discovered via the breadcrumb,
or KOI_ENDPOINT/KOI_TOKEN). It exposes read tools (lan_discover,
lan_resolve, dns_lookup, lan_inventory, health_snapshot, runtime_instances,
mcp_servers_on_lan) and write tools (lan_announce, lan_unregister, dns_add,
dns_remove). Services announced via lan_announce are auto-heartbeated and
unregistered when the server stops. CA-admin operations are not exposed.

This command is launched by the MCP host, not run interactively. The daemon
ALSO serves the same MCP surface (tools + resources) over Streamable HTTP at
/v1/mcp on port 5641 (token-authenticated; enable/disable with --no-mcp-http
/ KOI_NO_MCP_HTTP), so a host without Koi installed can reach a remote Koi
host's MCP server by URL. See docs/guides/mcp.md for client configuration.",
        category: KoiCategory::Mcp,
        tags: &[KoiTag::Streaming, KoiTag::CliOnly],
        scope: KoiScope::Public,
        examples: &[Example {
            command: "koi mcp serve",
            description: "Serve MCP over stdio for an AI agent host",
        }],
        see_also: &["mdns discover", "mdns announce", "dns add"],
        api: &[],
        confirmation: None,
    },
    // ── Trust store (generic OS root distribution) ─────────────────────
    CommandMeta {
        name: "trust install",
        summary: "Install a CA certificate into the OS trust store",
        long_description: "\
Reads a PEM-encoded CA certificate and installs it into the operating system's
trusted-root store, so browsers and HTTP clients trust everything that root
signs — no per-app configuration.

Koi validates the input first: it must be a real X.509 certificate AND a CA
(it has the CA basic constraint). A server/leaf certificate is rejected with
\"not a CA certificate\". The root is recorded in state/trust.json so `koi trust
list` and `koi trust remove` can manage exactly the roots Koi installed — Koi
never enumerates or mutates the rest of the OS store.

Works with any CA root: step-ca, mkcert, Caddy's local CA or a corporate root.

Requires elevated privileges (Administrator / sudo).",
        category: KoiCategory::TrustStore,
        tags: &[KoiTag::Elevated, KoiTag::Mutating, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi trust install ./step-ca-root.pem",
            description: "Trust a step-ca root system-wide",
        }],
        see_also: &["trust list", "trust remove", "trust export"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "trust list",
        summary: "List the CA roots Koi installed",
        long_description: "\
Lists the CA roots that Koi installed into the OS trust store, with their
fingerprints and install timestamps. This shows only Koi's own footprint
(tracked in state/trust.json) — not the entire OS trust store. The read is
observational: it never replays a pending platform transition; use
`koi trust diagnose --fix` for explicit recovery.",
        category: KoiCategory::TrustStore,
        tags: &[KoiTag::ReadOnly, KoiTag::CliOnly],
        scope: KoiScope::Public,
        examples: &[
            Example {
                command: "koi trust list",
                description: "Show the roots Koi installed",
            },
            Example {
                command: "koi trust list --json",
                description: "Machine-readable output",
            },
        ],
        see_also: &["trust install", "trust remove"],
        api: &[],
        confirmation: None,
    },
    CommandMeta {
        name: "trust remove",
        summary: "Remove a Koi-installed CA root",
        long_description: "\
Removes a CA root that Koi installed, by the name shown in `koi trust list`.
The certificate is removed from the OS trust store and its entry is dropped
from state/trust.json. Roots Koi did not install are never touched.

Requires elevated privileges (Administrator / sudo).",
        category: KoiCategory::TrustStore,
        tags: &[KoiTag::Elevated, KoiTag::Mutating, KoiTag::CliOnly],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi trust remove koi-step-ca-root",
            description: "Untrust a previously installed root",
        }],
        see_also: &["trust list", "trust install"],
        api: &[],
        confirmation: None,
    },
    // ── factory-reset (Core; defined last to mirror the original manifest) ─
    CommandMeta {
        name: "factory-reset",
        summary: "Wipe all state and restart the service",
        long_description: "\
Destroys the Koi program data folder and recreates it from scratch,
then restarts the system service. This removes ALL local state:

  • mDNS registrations
  • CA private keys and issued certificates
  • DNS records
  • Health-check configurations
  • Proxy routes
  • Log files
  • config.toml

This is irreversible.

Requires elevated privileges (Administrator / sudo).",
        category: KoiCategory::Core,
        tags: &[
            KoiTag::Elevated,
            KoiTag::Destructive,
            KoiTag::Mutating,
            KoiTag::CliOnly,
        ],
        scope: KoiScope::Admin,
        examples: &[Example {
            command: "koi factory-reset",
            description: "Wipe all state and restart",
        }],
        see_also: &["uninstall", "install"],
        api: &[],
        confirmation: Some(Confirmation::TypeToken {
            message: "\
This will PERMANENTLY DELETE all Koi state including\n\
certificates, DNS records, and configuration.",
            token: "RESET",
        }),
    },
];
