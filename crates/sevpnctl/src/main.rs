//! sevpnctl - command line client of the sevpn daemon.

use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use rust_i18n::t;
use sevpn_core::api::{ConnState, ConnectionSummary, Manager1Proxy, SevpnError, Status};
use sevpn_core::config::Connection;

rust_i18n::i18n!("../sevpn-core/locales", fallback = "en");

#[derive(Parser)]
#[command(name = "sevpnctl", version, about = "SoftEther VPN client manager (CLI)")]
struct Cli {
    /// Connection name (default: the only one, or the active one)
    #[arg(short, long, global = true)]
    connection: Option<String>,

    /// Language: system, en, hr
    #[arg(long, global = true, default_value = "system")]
    lang: String,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List connections
    List {
        /// JSON array (with localized error messages)
        #[arg(long)]
        json: bool,
        /// Names only, one per line (for shell completion)
        #[arg(long, hide = true, conflicts_with = "json")]
        names: bool,
    },
    /// Print the connection list as a JSON line at start and on every change
    /// (for status bars); runs until stdout is closed
    Monitor {
        /// Also print every N seconds
        #[arg(short = 'n', default_value_t = 30)]
        interval: u64,
    },
    /// Connect and wait until the connection is up
    #[command(alias = "connect")]
    Up {
        /// Return immediately
        #[arg(long)]
        no_wait: bool,
    },
    /// Disconnect
    #[command(alias = "disconnect")]
    Down,
    /// Show status
    Status {
        #[arg(long)]
        brief: bool,
        #[arg(long)]
        json: bool,
    },
    /// Refresh the brief status periodically
    #[command(alias = "status-watch")]
    Watch {
        /// Interval in seconds
        #[arg(short = 'n', default_value_t = 2)]
        interval: u64,
    },
    /// Diagnostics (routes, DNS, session)
    Diag,
    /// Daemon and SoftEther logs
    Log {
        #[arg(short = 'n', default_value_t = 100)]
        lines: u32,
    },
    /// Print the connection configuration (TOML)
    Show,
    /// Create or replace a connection from a TOML file
    Save { file: PathBuf },
    /// Delete the connection
    Delete,
    /// Import a SoftEther .vpn file (exported from the Windows client)
    ImportVpn {
        file: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    /// Import a legacy shell configuration (KEY="value")
    ImportLegacy {
        file: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    /// Export the connection as a SoftEther .vpn file (without the password)
    ExportVpn {
        /// Write to this file instead of standard output
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Export the connection as a legacy shell configuration (KEY="value")
    ExportLegacy {
        /// Write to this file instead of standard output
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Set the account password (asked interactively)
    Password,
    /// Internet bypass: internet traffic and DNS outside the VPN while it stays connected
    Bypass {
        #[arg(value_enum)]
        state: OnOff,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

fn fail(e: &SevpnError) -> ! {
    eprintln!("{}", e.localized());
    std::process::exit(1)
}

trait OrFail<T> {
    fn or_fail(self) -> T;
}

impl<T> OrFail<T> for Result<T, SevpnError> {
    fn or_fail(self) -> T {
        self.unwrap_or_else(|e| fail(&e))
    }
}

impl<T> OrFail<T> for zbus::Result<T> {
    fn or_fail(self) -> T {
        self.unwrap_or_else(|e| fail(&SevpnError::ZBus(e)))
    }
}

async fn list(proxy: &Manager1Proxy<'_>) -> Vec<ConnectionSummary> {
    let text = proxy.list_connections().await.or_fail();
    serde_json::from_str(&text).unwrap_or_default()
}

/// Connections as JSON; errors get a localized `message`.
fn connections_json(all: &[ConnectionSummary]) -> serde_json::Value {
    serde_json::Value::Array(
        all.iter()
            .map(|c| {
                let mut v = serde_json::to_value(c).unwrap_or_default();
                if let (Some(e), Some(obj)) = (&c.error, v.get_mut("error").and_then(|e| e.as_object_mut())) {
                    obj.insert("message".into(), e.message().into());
                }
                v
            })
            .collect(),
    )
}

/// One line on stdout; a closed stdout (the reader went away) ends the program.
fn emit_line(v: &serde_json::Value) {
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{v}").and_then(|_| out.flush()).is_err() {
        std::process::exit(0);
    }
}

async fn emit_list(proxy: &Manager1Proxy<'_>) -> bool {
    match proxy.list_connections().await {
        Ok(text) => {
            let all: Vec<ConnectionSummary> = serde_json::from_str(&text).unwrap_or_default();
            emit_line(&serde_json::json!({ "available": true, "connections": connections_json(&all) }));
            true
        }
        Err(e) => {
            emit_line(&serde_json::json!({ "available": false, "error": e.localized() }));
            false
        }
    }
}

/// Exit when the reader of stdout goes away, without waiting for the next write.
fn exit_when_stdout_closes() {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::os::fd::AsFd;
    std::thread::spawn(|| {
        let stdout = std::io::stdout();
        loop {
            // No events requested: poll only reports errors and hang-ups.
            let mut fds = [PollFd::new(stdout.as_fd(), PollFlags::empty())];
            if poll(&mut fds, PollTimeout::NONE).is_ok()
                && fds[0]
                    .revents()
                    .is_some_and(|r| r.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL))
            {
                std::process::exit(0);
            }
        }
    });
}

/// `sevpnctl monitor`: the connection list on start, on every state change, when
/// a connection is saved, deleted or imported, when the daemon comes or goes, and
/// every `interval`.
async fn monitor(bus: &zbus::Connection, interval: Duration) {
    exit_when_stdout_closes();
    loop {
        let proxy = match Manager1Proxy::builder(bus)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
        {
            Ok(p) => p,
            Err(e) => {
                emit_line(&serde_json::json!({ "available": false, "error": SevpnError::ZBus(e).localized() }));
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let (Ok(mut changes), Ok(mut list_changes), Ok(mut owners)) = (
            proxy.receive_state_changed().await,
            proxy.receive_connections_changed().await,
            proxy.inner().receive_owner_changed().await,
        ) else {
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        };
        if !emit_list(&proxy).await {
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        loop {
            tokio::select! {
                Some(_) = changes.next() => { emit_list(&proxy).await; }
                Some(_) = list_changes.next() => { emit_list(&proxy).await; }
                Some(owner) = owners.next() => {
                    if owner.is_some() {
                        emit_list(&proxy).await;
                    } else {
                        emit_line(&serde_json::json!({
                            "available": false,
                            "error": t!("gui.daemon_unavailable").into_owned(),
                        }));
                    }
                }
                _ = tokio::time::sleep(interval) => { emit_list(&proxy).await; }
            }
        }
    }
}

/// Connection to act on: -c, the only one, or the only active one.
async fn pick(proxy: &Manager1Proxy<'_>, explicit: &Option<String>) -> String {
    if let Some(n) = explicit {
        return n.clone();
    }
    let all = list(proxy).await;
    match all.len() {
        0 => {
            eprintln!("{}", t!("cli.no_connections"));
            std::process::exit(1)
        }
        1 => all[0].name.clone(),
        _ => {
            let active: Vec<_> = all.iter().filter(|c| c.state.is_active() || c.killswitch_held).collect();
            if active.len() == 1 {
                return active[0].name.clone();
            }
            let names: Vec<_> = all.iter().map(|c| c.name.as_str()).collect();
            eprintln!("{}", t!("cli.multiple_connections", names = names.join(", ")));
            std::process::exit(1)
        }
    }
}

fn duration_since(ts: u64) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(ts);
    let s = now.saturating_sub(ts);
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

fn row(label: &str, value: &str) {
    if !value.is_empty() {
        println!("  {:<22} {value}", format!("{}:", label));
    }
}

fn print_status(st: &Status, brief: bool) {
    println!("{} {}", t!("label.connection"), st.name);
    row(&t!("label.state"), &st.state.label());
    if let Some(e) = &st.error {
        row(&t!("label.error"), &e.message());
    }
    if st.killswitch_held {
        row(&t!("label.killswitch"), &t!("label.killswitch_held"));
    }
    if st.bypass {
        row(&t!("label.bypass"), &t!("label.bypass_on"));
    }
    row(&t!("label.session"), &st.session.status);
    row(&t!("label.server"), &st.session.server);
    row(&t!("label.protocol"), &st.session.protocol);
    let udp = st.session.udp_acceleration_state().text_key().map(|k| t!(k).into_owned());
    row(&t!("label.udp_acceleration"), udp.as_deref().unwrap_or(&st.session.udp_acceleration));
    if let Some(ts) = st.connected_since {
        row(&t!("label.connected_since"), &duration_since(ts));
    }
    row(&t!("label.sent"), &st.session.bytes_sent);
    row(&t!("label.received"), &st.session.bytes_received);
    row(&t!("label.interface"), &st.interface);
    row(&t!("label.addresses"), &st.net.addresses.join(", "));
    row(&t!("label.gateway"), &st.net.gateway);
    row(&t!("label.dns"), &st.net.dns.join(", "));
    row(&t!("label.search"), &st.net.search.join(", "));
    if !brief {
        row(&t!("label.backend"), &st.net.backend);
        if !st.net.routes.is_empty() {
            println!("  {}:", t!("label.routes"));
            for r in &st.net.routes {
                println!("    {r}");
            }
        }
        if !st.killswitch_held {
            row(
                &t!("label.killswitch"),
                &if st.killswitch { t!("label.yes") } else { t!("label.no") },
            );
        }
        if st.ipv6_leak_blocked {
            row(&t!("label.ipv6_leak"), &t!("label.blocked"));
        }
        row(&t!("label.tcp_connections"), &st.session.tcp_connections);
    }
}

async fn status(proxy: &Manager1Proxy<'_>, name: &str) -> Status {
    let text = proxy.get_status(name).await.or_fail();
    serde_json::from_str(&text).unwrap_or_default()
}

fn read_file(path: &PathBuf) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("{}: {e}", path.display());
        std::process::exit(1)
    })
}

/// Print an export, or write it to a private file.
fn write_export(name: &str, text: &str, output: Option<PathBuf>) {
    let Some(path) = output else {
        print!("{text}");
        return;
    };
    use std::os::unix::fs::OpenOptionsExt;
    let res = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| f.write_all(text.as_bytes()));
    if let Err(e) = res {
        eprintln!("{}: {e}", path.display());
        std::process::exit(1)
    }
    println!("{}", t!("cli.exported", name = name, path = path.display()));
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cli = Cli::parse();
    sevpn_core::i18n::apply(&cli.lang);

    // SEVPN_BUS=session talks to a development daemon started with `sevpnd --session`.
    let bus = if std::env::var("SEVPN_BUS").as_deref() == Ok("session") {
        zbus::Connection::session().await
    } else {
        zbus::Connection::system().await
    }
    .or_fail();
    let proxy = Manager1Proxy::new(&bus).await.or_fail();

    match cli.command {
        Cmd::List { json, names } => {
            let all = list(&proxy).await;
            if names {
                for c in all {
                    println!("{}", c.name);
                }
                return;
            }
            if json {
                println!("{}", connections_json(&all));
                return;
            }
            for c in all {
                let err = c.error.map(|e| format!("  ({})", e.message())).unwrap_or_default();
                let held = if c.killswitch_held {
                    format!("  [{}: {}]", t!("label.killswitch"), t!("label.killswitch_held"))
                } else {
                    String::new()
                };
                println!(
                    "{:<16} {:<14} {}:{} / {}{err}{held}",
                    c.name,
                    c.state.label(),
                    c.server,
                    c.port,
                    c.hub
                );
            }
        }
        Cmd::Up { no_wait } => {
            let name = pick(&proxy, &cli.connection).await;
            let mut signals = proxy.receive_state_changed().await.or_fail();
            println!("{}", t!("cli.connecting", name = name));
            proxy.connect(&name).await.or_fail();
            if no_wait {
                return;
            }
            let timeout = tokio::time::sleep(Duration::from_secs(180));
            tokio::pin!(timeout);
            loop {
                tokio::select! {
                    _ = &mut timeout => break,
                    Some(sig) = signals.next() => {
                        let Ok(args) = sig.args() else { continue };
                        if args.name != name { continue; }
                        let state = ConnState::parse(&args.state);
                        match state {
                            ConnState::Connected => {
                                println!("{}", t!("cli.connected", name = name));
                                print_status(&status(&proxy, &name).await, true);
                                return;
                            }
                            ConnState::Failed => {
                                let code = sevpn_core::api::ErrorCode::parse(&args.error_code);
                                eprintln!("{}", code.message(&args.error_param));
                                if status(&proxy, &name).await.killswitch_held {
                                    eprintln!("{}", t!("cli.killswitch_held", name = name));
                                }
                                std::process::exit(1);
                            }
                            s => println!("  {}...", s.label()),
                        }
                    }
                }
            }
        }
        Cmd::Monitor { interval } => monitor(&bus, Duration::from_secs(interval.max(1))).await,
        Cmd::Down => {
            let name = pick(&proxy, &cli.connection).await;
            proxy.disconnect(&name).await.or_fail();
            println!("{}", t!("cli.disconnected", name = name));
        }
        Cmd::Status { brief, json } => {
            let name = pick(&proxy, &cli.connection).await;
            if json {
                println!("{}", proxy.get_status(&name).await.or_fail());
            } else {
                print_status(&status(&proxy, &name).await, brief);
            }
        }
        Cmd::Watch { interval } => {
            let name = pick(&proxy, &cli.connection).await;
            let interval = Duration::from_secs(interval.max(1));
            loop {
                let st = status(&proxy, &name).await;
                print!("\x1b[H\x1b[2J");
                println!("{}\n", t!("cli.watch_hint", seconds = interval.as_secs()));
                print_status(&st, true);
                let _ = std::io::stdout().flush();
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {},
                    _ = tokio::signal::ctrl_c() => break,
                }
            }
        }
        Cmd::Diag => {
            let name = pick(&proxy, &cli.connection).await;
            println!("{}", proxy.diagnose(&name).await.or_fail());
        }
        Cmd::Log { lines } => {
            let name = pick(&proxy, &cli.connection).await;
            println!("{}", proxy.get_log(&name, lines).await.or_fail());
        }
        Cmd::Show => {
            let name = pick(&proxy, &cli.connection).await;
            print!("{}", proxy.get_connection(&name).await.or_fail());
        }
        Cmd::Save { file } => {
            let name = cli.connection.clone().unwrap_or_else(|| {
                file.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
            });
            proxy.save_connection(&name, &read_file(&file)).await.or_fail();
            println!("{}", t!("cli.saved", name = name));
        }
        Cmd::Delete => {
            let name = pick(&proxy, &cli.connection).await;
            proxy.delete_connection(&name).await.or_fail();
            println!("{}", t!("cli.deleted", name = name));
        }
        Cmd::ImportVpn { file, name } => {
            let name = proxy
                .import_vpn_file(name.as_deref().unwrap_or(""), &read_file(&file))
                .await
                .or_fail();
            println!("{}", t!("cli.imported", name = name));
        }
        Cmd::ImportLegacy { file, name } => {
            let name = proxy
                .import_legacy(name.as_deref().unwrap_or(""), &read_file(&file))
                .await
                .or_fail();
            println!("{}", t!("cli.imported", name = name));
        }
        Cmd::ExportVpn { output } => {
            let name = pick(&proxy, &cli.connection).await;
            let text = proxy.export_vpn_file(&name).await.or_fail();
            write_export(&name, &text, output);
        }
        Cmd::ExportLegacy { output } => {
            let name = pick(&proxy, &cli.connection).await;
            let toml = proxy.get_connection(&name).await.or_fail();
            let conn = Connection::from_toml(&toml).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1)
            });
            write_export(&name, &sevpn_core::import::to_legacy(&name, &conn), output);
        }
        Cmd::Password => {
            let name = pick(&proxy, &cli.connection).await;
            let pw = rpassword::prompt_password(t!("cli.password_prompt", name = name).as_ref())
                .unwrap_or_else(|e| {
                    eprintln!("{e}");
                    std::process::exit(1)
                });
            proxy.set_password(&name, &pw).await.or_fail();
            println!("{}", t!("cli.password_set"));
        }
        Cmd::Bypass { state } => {
            let name = pick(&proxy, &cli.connection).await;
            let on = matches!(state, OnOff::On);
            proxy.set_bypass(&name, on).await.or_fail();
            if on {
                println!("{}", t!("cli.bypass_on", name = name));
            } else {
                println!("{}", t!("cli.bypass_off", name = name));
            }
        }
    }
}

/// The bash completion script against the command line definition.
#[cfg(test)]
mod completion_tests {
    use std::collections::BTreeSet;
    use std::process::Command;

    use clap::CommandFactory;

    use super::*;

    const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../data/bash-completion/sevpnctl");

    /// Run `setup` in an empty directory, then complete the last of `words`.
    fn complete_in(setup: &str, words: &[&str]) -> BTreeSet<String> {
        let program = format!(
            r#"source "$1" || exit 1; shift
            dir=$(mktemp -d) && cd "$dir" || exit 1
            trap 'rm -rf "$dir"' EXIT
            {setup}
            COMP_WORDS=(sevpnctl "$@"); COMP_CWORD=$#
            _sevpnctl
            printf '%s\n' "${{COMPREPLY[@]}}""#
        );
        let out = Command::new("bash")
            .args(["--norc", "-c", &program, "bash", SCRIPT])
            .args(words)
            .output()
            .expect("bash");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8(out.stdout).unwrap();
        text.lines().filter(|l| !l.is_empty()).map(str::to_string).collect()
    }

    fn complete(words: &[&str]) -> BTreeSet<String> {
        complete_in("", words)
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn command() -> clap::Command {
        let mut cmd = Cli::command();
        cmd.build();
        cmd
    }

    fn options(cmd: &clap::Command) -> BTreeSet<String> {
        cmd.get_arguments()
            .filter(|a| !a.is_hide_set())
            .flat_map(|a| {
                let short = a.get_short().map(|c| format!("-{c}"));
                short.into_iter().chain(a.get_long().map(|l| format!("--{l}")))
            })
            .collect()
    }

    #[test]
    fn commands() {
        let expected: BTreeSet<_> = command()
            .get_subcommands()
            .filter(|c| !c.is_hide_set())
            .map(|c| c.get_name().to_string())
            .collect();
        assert_eq!(complete(&[""]), expected);
        assert_eq!(complete(&["-c", "x", "--lang", "=", "hr", ""]), expected);
        assert_eq!(complete(&["help", ""]), expected);
        assert_eq!(complete(&["imp"]), set(&["import-vpn", "import-legacy"]));
        assert_eq!(complete(&["exp"]), set(&["export-vpn", "export-legacy"]));
        assert_eq!(complete(&["export-vpn", ""]), set(&[]));
        assert_eq!(complete(&["up", ""]), set(&[]));
        assert_eq!(complete(&["bypass", ""]), set(&["on", "off"]));
        assert_eq!(complete(&["bypass", "on", ""]), set(&[]));
    }

    #[test]
    fn command_options() {
        let cmd = command();
        assert_eq!(complete(&["-"]), options(&cmd));
        for sub in cmd.get_subcommands().filter(|c| c.get_name() != "help") {
            for name in std::iter::once(sub.get_name()).chain(sub.get_all_aliases()) {
                assert_eq!(complete(&[name, "-"]), options(sub), "sevpnctl {name}");
            }
        }
    }

    #[test]
    fn connection_names() {
        let setup = r#"printf '#!/bin/sh\n[ "$*" = "list --names" ] && echo home && echo office-1\n' > sevpnctl
            chmod +x sevpnctl; PATH=$dir:$PATH"#;
        let all = set(&["home", "office-1"]);
        assert_eq!(complete_in(setup, &["-c", ""]), all);
        assert_eq!(complete_in(setup, &["up", "--connection", "="]), all);
        assert_eq!(complete_in(setup, &["--connection", "=", "of"]), set(&["office-1"]));
        // No daemon
        let setup = r#"printf '#!/bin/sh\necho broken >&2; exit 1\n' > sevpnctl
            chmod +x sevpnctl; PATH=$dir:$PATH"#;
        assert_eq!(complete_in(setup, &["-c", ""]), set(&[]));
    }

    #[test]
    fn option_values() {
        let langs: BTreeSet<_> = std::iter::once("system")
            .chain(sevpn_core::i18n::SUPPORTED.iter().copied())
            .map(str::to_string)
            .collect();
        assert_eq!(complete(&["--lang", ""]), langs);
        assert_eq!(complete(&["log", "-n", ""]), set(&[]));
        assert_eq!(complete(&["import-vpn", "--name", ""]), set(&[]));
    }

    #[test]
    fn files() {
        let setup = "touch a.vpn 'my office.VPN' b.toml c.conf; mkdir dir";
        assert_eq!(complete_in(setup, &["import-vpn", ""]), set(&["a.vpn", "my office.VPN", "dir"]));
        assert_eq!(complete_in(setup, &["import-vpn", "--name", "x", "m"]), set(&["my office.VPN"]));
        assert_eq!(complete_in(setup, &["import-vpn", "a.vpn", ""]), set(&[]));
        assert_eq!(complete_in(setup, &["save", ""]), set(&["b.toml", "dir"]));
        assert_eq!(
            complete_in(setup, &["export-vpn", "-o", ""]),
            set(&["a.vpn", "my office.VPN", "b.toml", "c.conf", "dir"])
        );
        assert_eq!(complete_in(setup, &["export-legacy", "--output", "=", "c"]), set(&["c.conf"]));
        assert_eq!(
            complete_in(setup, &["import-legacy", ""]),
            set(&["a.vpn", "my office.VPN", "b.toml", "c.conf", "dir"])
        );
    }
}
