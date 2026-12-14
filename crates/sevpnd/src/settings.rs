//! Daemon settings (`/etc/sevpn/daemon.toml`).

use std::path::{Path, PathBuf};

use serde::Deserialize;
use tracing::warn;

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

/// Where the SoftEther VPN Client is installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientPaths {
    pub vpnclient: PathBuf,
    pub vpncmd: PathBuf,
    /// Directory of the `vpnclient` binary: its configuration and `client_log` are there, and
    /// it is the working directory of `vpnclient` and `vpncmd`.
    pub home: PathBuf,
}

impl ClientPaths {
    /// Both programs in one directory, as SoftEther's own build lays them out.
    pub fn in_dir(dir: &Path) -> ClientPaths {
        ClientPaths { vpnclient: dir.join("vpnclient"), vpncmd: dir.join("vpncmd"), home: dir.to_path_buf() }
    }

    fn split(vpnclient_dir: &str, vpncmd_dir: &str) -> ClientPaths {
        ClientPaths {
            vpnclient: Path::new(vpnclient_dir).join("vpnclient"),
            vpncmd: Path::new(vpncmd_dir).join("vpncmd"),
            home: PathBuf::from(vpnclient_dir),
        }
    }

    fn exists(&self) -> bool {
        self.vpnclient.is_file() && self.vpncmd.is_file()
    }

    /// sevpnd runs both programs as root: each, and every directory above it, must be owned by
    /// root and not writable by group or others, or another user could replace them.
    pub fn check_trusted(&self) -> Result<(), String> {
        check_trusted(&self.vpnclient)?;
        check_trusted(&self.vpncmd)
    }
}

/// Distribution packages that put `vpnclient` and `vpncmd` in separate directories
/// (Arch Linux AUR `softethervpn`), checked first.
const SPLIT_LAYOUTS: &[(&str, &str)] = &[("/usr/lib/softethervpn/vpnclient", "/usr/lib/softethervpn/vpncmd")];

/// Known install locations of the SoftEther VPN Client with both programs in one directory:
/// packaged locations before hand-made ones.
const VPNCLIENT_DIRS: &[&str] = &[
    "/usr/libexec/softether/vpnclient",
    "/usr/lib/softether/vpnclient",
    "/usr/lib/softethervpn/vpnclient",
    "/usr/local/libexec/softether/vpnclient",
    "/opt/softether/vpnclient",
    "/opt/vpnclient",
    "/usr/local/vpnclient",
];

impl Settings {
    pub fn load(path: &Path) -> anyhow::Result<Settings> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(toml::from_str(&text)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// The SoftEther VPN Client: `vpnclient_dir` when set, otherwise the first known location.
    /// A location that root does not own alone is skipped with a warning.
    pub fn find_vpnclient(&self) -> Option<ClientPaths> {
        if let Some(dir) = &self.vpnclient_dir {
            let paths = ClientPaths::in_dir(dir);
            if !paths.exists() {
                warn!("vpnclient/vpncmd not found in {}", dir.display());
                return None;
            }
            return trusted_or_warn(paths);
        }
        let split = SPLIT_LAYOUTS.iter().map(|(client, cmd)| ClientPaths::split(client, cmd));
        let dirs = VPNCLIENT_DIRS.iter().map(|d| ClientPaths::in_dir(Path::new(d)));
        // Distribution packages that put both programs (or wrappers) in PATH.
        let path = which("vpncmd").and_then(|p| p.parent().map(ClientPaths::in_dir));
        split.chain(dirs).chain(path).filter(ClientPaths::exists).find_map(trusted_or_warn)
    }

    pub fn find_dhcp_client(&self) -> Option<PathBuf> {
        self.dhcp_client.clone().or_else(|| which("dhclient"))
    }
}

fn trusted_or_warn(paths: ClientPaths) -> Option<ClientPaths> {
    match paths.check_trusted() {
        Ok(()) => Some(paths),
        Err(why) => {
            warn!("SoftEther VPN Client in {} not used: {why}", paths.home.display());
            None
        }
    }
}

/// Owned by root and not writable by group or others.
pub fn is_trusted_meta(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

/// `path` (with symbolic links resolved) and every directory above it are trusted.
pub fn check_trusted(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let real = std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    for p in real.ancestors() {
        let meta = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if !is_trusted_meta(meta.uid(), meta.mode()) {
            return Err(format!("{} is not owned by root or is writable by others", p.display()));
        }
    }
    Ok(())
}

/// Look a program up in the standard system directories.
pub fn which(name: &str) -> Option<PathBuf> {
    ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_meta() {
        assert!(is_trusted_meta(0, 0o100755));
        assert!(is_trusted_meta(0, 0o040700));
        assert!(!is_trusted_meta(1000, 0o100755), "owned by a user");
        assert!(!is_trusted_meta(0, 0o100775), "group writable");
        assert!(!is_trusted_meta(0, 0o100757), "writable by others");
        assert!(!is_trusted_meta(0, 0o041777), "sticky, world writable (/tmp)");
    }

    #[test]
    fn writable_binary_is_not_trusted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sevpn-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("vpnclient");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777)).unwrap();
        let res = check_trusted(&bin);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(res.is_err());
    }

    #[test]
    fn missing_path_is_not_trusted() {
        assert!(check_trusted(Path::new("/nonexistent/sevpn/vpnclient")).is_err());
    }

    #[test]
    fn split_layout_home_is_the_vpnclient_dir() {
        let (client, cmd) = SPLIT_LAYOUTS[0];
        let p = ClientPaths::split(client, cmd);
        assert_eq!(p.vpnclient, Path::new("/usr/lib/softethervpn/vpnclient/vpnclient"));
        assert_eq!(p.vpncmd, Path::new("/usr/lib/softethervpn/vpncmd/vpncmd"));
        assert_eq!(p.home, Path::new("/usr/lib/softethervpn/vpnclient"));
    }
}
