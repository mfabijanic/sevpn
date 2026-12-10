//! sevpnd - SoftEther VPN client manager daemon.

mod killswitch;
mod leak;
mod manager;
mod netlink;
#[cfg(test)]
mod netns_tests;
mod nft;
mod nm;
mod script;
mod service;
mod settings;
mod softether;

use std::path::PathBuf;

use anyhow::Context;
use sevpn_core::{DBUS_NAME, DBUS_PATH};
use tracing::info;
use tracing_subscriber::prelude::*;
use zbus::object_server::SignalEmitter;

use crate::manager::Manager;
use crate::service::Service;
use crate::settings::Settings;

const DEFAULT_SETTINGS: &str = "/etc/sevpn/daemon.toml";

struct Args {
    settings: PathBuf,
    session_bus: bool,
    no_polkit: bool,
}

fn parse_args() -> Args {
    let mut args = Args {
        settings: PathBuf::from(DEFAULT_SETTINGS),
        session_bus: false,
        no_polkit: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" => args.settings = it.next().map(PathBuf::from).unwrap_or(args.settings),
            "--session" => args.session_bus = true,
            "--no-polkit" => args.no_polkit = true,
            "--version" => {
                println!("sevpnd {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            _ => {
                eprintln!(
                    "Usage: sevpnd [--config <daemon.toml>] [--session] [--no-polkit]\n\
                     \n  --session    use the session bus (development)\
                     \n  --no-polkit  do not check authorization (development)"
                );
                std::process::exit(2);
            }
        }
    }
    args
}

/// systemd sets JOURNAL_STREAM to "dev:inode" of the stream connected to the journal.
fn stderr_is_journal() -> bool {
    let Ok(value) = std::env::var("JOURNAL_STREAM") else { return false };
    let Ok(st) = nix::sys::stat::fstat(std::io::stderr()) else { return false };
    value == format!("{}:{}", st.st_dev, st.st_ino)
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("SEVPND_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let registry = tracing_subscriber::registry().with(filter);
    if stderr_is_journal()
        && let Ok(journald) = tracing_journald::layer()
    {
        registry.with(journald.with_syslog_identifier("sevpnd".into())).init();
        return;
    }
    registry
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .init();
}

fn main() -> anyhow::Result<()> {
    // dhclient calls this binary as its script (see script.rs).
    if script::is_hook_invocation() {
        let settings = Settings::load(&PathBuf::from(DEFAULT_SETTINGS)).unwrap_or_default();
        std::process::exit(script::run_hook(&settings.state_dir));
    }

    let args = parse_args();
    init_logging();

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(args))
}

async fn run(args: Args) -> anyhow::Result<()> {
    if !nix::unistd::geteuid().is_root() && !args.session_bus {
        anyhow::bail!("sevpnd must run as root");
    }
    let settings = Settings::load(&args.settings)
        .with_context(|| format!("reading {}", args.settings.display()))?;

    // A separate system bus connection for NetworkManager, resolved and polkit.
    let system = zbus::Connection::system().await.context("connecting to the system bus")?;
    let manager = Manager::new(settings, system).await?;

    let builder = if args.session_bus {
        zbus::connection::Builder::session()
    } else {
        zbus::connection::Builder::system()
    };
    let bus = builder
        .name(DBUS_NAME)
        .serve_at(
            DBUS_PATH,
            Service {
                manager: manager.clone(),
                no_polkit: args.no_polkit,
            },
        )
        .build()
        .await
        .with_context(|| format!("registering {DBUS_NAME} on the D-Bus"))?;

    manager.set_emitter(SignalEmitter::new(&bus, DBUS_PATH)?.into_owned());
    manager.recover().await;
    tokio::spawn(manager.clone().monitor());

    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
    info!("sevpnd {} ready", env!("CARGO_PKG_VERSION"));

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = term.recv() => {},
        _ = tokio::signal::ctrl_c() => {},
    }
    info!("Shutting down, disconnecting active connections");
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
    manager.shutdown().await;
    drop(bus);
    Ok(())
}
