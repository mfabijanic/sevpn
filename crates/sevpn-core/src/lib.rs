//! Shared code for the sevpn daemon, CLI and GUI.

pub mod api;
pub mod config;
pub mod i18n;
pub mod import;
pub mod vpncmd;

rust_i18n::i18n!("locales", fallback = "en");

/// D-Bus well-known name, object path and interface of the daemon.
pub const DBUS_NAME: &str = "net.sevpn.Manager1";
pub const DBUS_PATH: &str = "/net/sevpn/Manager1";
pub const DBUS_INTERFACE: &str = "net.sevpn.Manager1";

/// polkit actions.
pub const ACTION_CONNECT: &str = "net.sevpn.connect";
pub const ACTION_CONFIGURE: &str = "net.sevpn.configure";
