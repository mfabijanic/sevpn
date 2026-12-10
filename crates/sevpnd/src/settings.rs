//! Daemon settings (`/etc/sevpn/daemon.toml`).

use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NetworkBackend {
    /// NetworkManager when it is running, otherwise the built-in DHCP backend.
    #[default]
    Auto,
    NetworkManager,
    Script,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NmConnectionType {
    /// Try a `tun` (tap mode) profile first, then `generic`.
    #[default]
    Auto,
    Tun,
    Generic,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Directory with `vpnclient` and `vpncmd`; autodetected when empty.
    pub vpnclient_dir: Option<PathBuf>,
    /// vpncmd target, e.g. `localhost` or `localhost:9931`.
    pub vpncmd_host: String,
    pub network_backend: NetworkBackend,
    pub nm_connection_type: NmConnectionType,
    /// DHCP client for the script backend (`dhclient`); autodetected when empty.
    pub dhcp_client: Option<PathBuf>,
    pub connections_dir: PathBuf,
    pub state_dir: PathBuf,
    /// Status refresh interval of connected sessions, seconds.
    pub monitor_interval: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            vpnclient_dir: None,
            vpncmd_host: "localhost".into(),
            network_backend: NetworkBackend::Auto,
            nm_connection_type: NmConnectionType::Auto,
            dhcp_client: None,
            connections_dir: PathBuf::from("/etc/sevpn/connections"),
            state_dir: PathBuf::from("/run/sevpn"),
            monitor_interval: 2,
        }
    }
}

/// Known install locations of the SoftEther VPN Client.
const VPNCLIENT_DIRS: &[&str] = &[
    "/opt/softether/vpnclient",
    "/opt/vpnclient",
    "/usr/local/vpnclient",
    "/usr/libexec/softether/vpnclient",
    "/usr/lib/softether/vpnclient",
    "/usr/lib/softethervpn/vpnclient",
    "/usr/local/libexec/softether/vpnclient",
];

impl Settings {
    pub fn load(path: &Path) -> anyhow::Result<Settings> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(toml::from_str(&text)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Directory containing `vpnclient` and `vpncmd`.
    pub fn find_vpnclient_dir(&self) -> Option<PathBuf> {
        if let Some(dir) = &self.vpnclient_dir {
            return Some(dir.clone());
        }
        VPNCLIENT_DIRS
            .iter()
            .map(PathBuf::from)
            .find(|d| d.join("vpnclient").is_file() && d.join("vpncmd").is_file())
            .or_else(|| {
                // Distribution packages that put both binaries in PATH.
                let vpncmd = which("vpncmd")?;
                let dir = vpncmd.parent()?.to_path_buf();
                dir.join("vpnclient").is_file().then_some(dir)
            })
    }

    pub fn find_dhcp_client(&self) -> Option<PathBuf> {
        self.dhcp_client.clone().or_else(|| which("dhclient"))
    }
}

/// Look a program up in the standard system directories.
pub fn which(name: &str) -> Option<PathBuf> {
    ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}
