//! Built-in network backend for systems without NetworkManager.
//!
//! `dhclient` runs with this daemon binary as its script (`-sf`); in that mode the binary only
//! writes the lease to the state directory. The daemon applies address, routes (including
//! DHCP options 121/249, like the Windows client) and DNS itself.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sevpn_core::api::{ErrorCode, NetInfo, SevpnError};
use sevpn_core::config::{Connection, Ipv6Mode, RouteMode, parse_cidr};
use tokio::process::Command;
use tracing::{info, warn};

use crate::netlink::{Netlink, TrackedRoute};

const STUB_RESOLV: &str = "/run/systemd/resolve/stub-resolv.conf";
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Variables of a dhclient lease that we use.
const LEASE_VARS: &[&str] = &[
    "reason",
    "interface",
    "new_ip_address",
    "new_subnet_mask",
    "new_routers",
    "new_domain_name_servers",
    "new_domain_name",
    "new_domain_search",
    "new_rfc3442_classless_static_routes",
    "new_ms_classless_static_routes",
    "new_interface_mtu",
];

/// dhclient script mode: called with no arguments and `reason`/`interface` in the environment.
pub fn is_hook_invocation() -> bool {
    std::env::args().len() == 1
        && std::env::var_os("reason").is_some()
        && std::env::var_os("interface").is_some()
}

/// Write the lease for the daemon; never touch the system from here.
pub fn run_hook(state_dir: &Path) -> i32 {
    let reason = std::env::var("reason").unwrap_or_default();
    let iface = std::env::var("interface").unwrap_or_default();
    if !iface.starts_with("vpn_") || iface.contains('/') {
        return 0;
    }
    match reason.as_str() {
        "BOUND" | "RENEW" | "REBIND" | "REBOOT" | "EXPIRE" | "FAIL" | "RELEASE" | "STOP" => {
            let vars: BTreeMap<String, String> = LEASE_VARS
                .iter()
                .map(|k| (k.to_string(), std::env::var(k).unwrap_or_default()))
                .collect();
            let path = lease_path(state_dir, &iface);
            let tmp = path.with_extension("tmp");
            let ok = serde_json::to_vec(&vars)
                .ok()
                .and_then(|data| std::fs::write(&tmp, data).ok())
                .and_then(|_| std::fs::rename(&tmp, &path).ok())
                .is_some();
            if ok { 0 } else { 1 }
        }
        // Never fall back to an old cached lease.
        "TIMEOUT" => 1,
        _ => 0,
    }
}

fn lease_path(state_dir: &Path, iface: &str) -> PathBuf {
    state_dir.join(format!("lease-{iface}.json"))
}

/// Parse DHCP classless static routes (RFC 3442 / MS 249): `"24 192 168 1 10 0 0 1"`.
pub fn parse_classless(s: &str) -> Option<Vec<(Ipv4Addr, u8, Ipv4Addr)>> {
    let t: Vec<u8> = s
        .split([' ', ','])
        .filter(|x| !x.is_empty())
        .map(|x| x.parse::<u8>().ok())
        .collect::<Option<_>>()?;
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        let width = t[i];
        if width > 32 {
            return None;
        }
        i += 1;
        let bytes = usize::from(width).div_ceil(8);
        let mut d = [0u8; 4];
        for (j, b) in d.iter_mut().enumerate().take(bytes) {
            *b = *t.get(i + j)?;
        }
        i += bytes;
        let gw = t.get(i..i + 4)?;
        i += 4;
        out.push((Ipv4Addr::from(d), width, Ipv4Addr::new(gw[0], gw[1], gw[2], gw[3])));
    }
    Some(out)
}

fn mask_to_prefix(mask: &str) -> u8 {
    mask.parse::<Ipv4Addr>()
        .map(|m| u32::from(m).count_ones() as u8)
        .unwrap_or(32)
}

/// What the script backend changed for one connection.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ScriptState {
    pub dhclient_pid: Option<i32>,
    pub routes: Vec<TrackedRoute>,
    pub dns: Vec<String>,
    pub search: Vec<String>,
    pub lease_mtime: Option<u64>,
    pub dns_method: String,
    /// IPv6 routes waiting for a router advertisement.
    #[serde(default)]
    pub ipv6_pending: bool,
}

/// IPv6 sysctls of the VPN interface for a mode: (name, value).
pub fn ipv6_sysctls(conn: &Connection) -> Vec<(&'static str, String)> {
    match conn.ipv6 {
        Ipv6Mode::Disabled => vec![("disable_ipv6", "1".into())],
        Ipv6Mode::Auto => vec![
            ("disable_ipv6", "0".into()),
            // Accept router advertisements even when forwarding is on.
            ("accept_ra", "2".into()),
            ("autoconf", "1".into()),
            ("accept_ra_defrtr", if conn.route_mode == RouteMode::Split { "0" } else { "1" }.into()),
            ("ra_defrtr_metric", conn.default_metric.to_string()),
        ],
    }
}

fn set_ipv6_sysctls(conn: &Connection, iface: &str) {
    for (key, value) in ipv6_sysctls(conn) {
        let path = format!("/proc/sys/net/ipv6/conf/{iface}/{key}");
        if let Err(e) = std::fs::write(&path, &value) {
            // ra_defrtr_metric needs Linux 5.18+.
            warn!("Cannot set {path} = {value}: {e}");
        }
    }
}

pub struct ScriptBackend {
    pub state_dir: PathBuf,
    pub dhclient: Option<PathBuf>,
    pub netlink: Netlink,
    pub bus: zbus::Connection,
}

fn mtime(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

impl ScriptBackend {
    pub async fn up(&self, conn: &Connection, iface: &str) -> Result<ScriptState, SevpnError> {
        let dhclient = self
            .dhclient
            .clone()
            .ok_or_else(|| SevpnError::new(ErrorCode::NoDhcpClient, ""))?;
        let exe = std::env::current_exe().map_err(|e| SevpnError::new(ErrorCode::Network, e.to_string()))?;

        self.netlink.flush_addresses(iface).await;
        set_ipv6_sysctls(conn, iface);
        self.netlink
            .link_up(iface)
            .await
            .map_err(|e| SevpnError::new(ErrorCode::Network, e.to_string()))?;

        let conf = self.state_dir.join(format!("dhclient-{iface}.conf"));
        std::fs::write(
            &conf,
            "option rfc3442-classless-static-routes code 121 = array of unsigned integer 8;\n\
             option ms-classless-static-routes code 249 = array of unsigned integer 8;\n\
             request subnet-mask, broadcast-address, routers, domain-name, domain-name-servers,\n\
             \tdomain-search, interface-mtu, rfc3442-classless-static-routes, ms-classless-static-routes;\n",
        )
        .map_err(|e| SevpnError::new(ErrorCode::Network, e.to_string()))?;
        let pid_file = self.state_dir.join(format!("dhclient-{iface}.pid"));
        let lease_db = self.state_dir.join(format!("dhclient-{iface}.leases"));
        let lease = lease_path(&self.state_dir, iface);
        let _ = std::fs::remove_file(&lease);
        let _ = std::fs::remove_file(&lease_db);

        info!("Starting {} on {iface}", dhclient.display());
        let child = Command::new(&dhclient)
            .args(["-4", "-1", "-cf"])
            .arg(&conf)
            .arg("-sf")
            .arg(&exe)
            .arg("-pf")
            .arg(&pid_file)
            .arg("-lf")
            .arg(&lease_db)
            .arg(iface)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(false)
            .spawn()
            .map_err(|e| SevpnError::new(ErrorCode::NoDhcpClient, e.to_string()))?;
        drop(child);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(conn.dhcp_timeout));
        let mut state = ScriptState::default();
        loop {
            if lease.exists() {
                break;
            }
            if tokio::time::Instant::now() > deadline {
                self.kill_dhclient(&pid_file);
                return Err(SevpnError::new(ErrorCode::DhcpTimeout, iface));
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        state.dhclient_pid = std::fs::read_to_string(&pid_file)
            .ok()
            .and_then(|s| s.trim().parse().ok());
        self.apply_lease(conn, iface, &mut state).await?;
        Ok(state)
    }

    fn kill_dhclient(&self, pid_file: &Path) {
        if let Some(pid) = std::fs::read_to_string(pid_file)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
        {
            let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::SIGTERM);
        }
        let _ = std::fs::remove_file(pid_file);
    }

    /// Re-apply when dhclient wrote a newer lease (renewal); called by the monitor.
    pub async fn refresh(&self, conn: &Connection, iface: &str, state: &mut ScriptState) -> Result<bool, SevpnError> {
        let lease = lease_path(&self.state_dir, iface);
        if mtime(&lease) == state.lease_mtime {
            if state.ipv6_pending && self.netlink.ipv6_router(iface).await.is_some() {
                self.apply_lease(conn, iface, state).await?;
                return Ok(true);
            }
            return Ok(false);
        }
        self.apply_lease(conn, iface, state).await?;
        Ok(true)
    }

    /// Apply the current lease again with another configuration (internet bypass on or off).
    /// DNS that the new configuration no longer has is taken back.
    pub async fn reapply(&self, conn: &Connection, iface: &str, state: &mut ScriptState, last_user: bool) -> Result<(), SevpnError> {
        let method = std::mem::take(&mut state.dns_method);
        self.apply_lease(conn, iface, state).await?;
        if state.dns_method.is_empty() {
            match method.as_str() {
                "resolved" => self.revert_link(iface).await,
                "file" if last_user => self.restore_resolv_conf(),
                _ => {}
            }
            state.dns.clear();
            state.search.clear();
        }
        Ok(())
    }

    /// Forget the DNS settings of the interface in systemd-resolved.
    async fn revert_link(&self, iface: &str) {
        if let Some(index) = self.netlink.link_index(iface).await {
            let _ = self
                .bus
                .call_method(
                    Some("org.freedesktop.resolve1"),
                    "/org/freedesktop/resolve1",
                    Some("org.freedesktop.resolve1.Manager"),
                    "RevertLink",
                    &(index as i32),
                )
                .await;
            let _ = self
                .bus
                .call_method(
                    Some("org.freedesktop.resolve1"),
                    "/org/freedesktop/resolve1",
                    Some("org.freedesktop.resolve1.Manager"),
                    "FlushCaches",
                    &(),
                )
                .await;
        }
    }

    async fn apply_lease(&self, conn: &Connection, iface: &str, state: &mut ScriptState) -> Result<(), SevpnError> {
        let lease = lease_path(&self.state_dir, iface);
        state.lease_mtime = mtime(&lease);
        let vars: BTreeMap<String, String> = std::fs::read(&lease)
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default();
        let get = |k: &str| vars.get(k).cloned().unwrap_or_default();

        let reason = get("reason");
        if matches!(reason.as_str(), "EXPIRE" | "FAIL" | "RELEASE" | "STOP") {
            warn!("DHCP {reason} on {iface}");
            self.remove_routes(state).await;
            self.netlink.flush_ipv4_addresses(iface).await;
            return Err(SevpnError::new(ErrorCode::DhcpTimeout, iface));
        }

        let ip: Ipv4Addr = get("new_ip_address")
            .parse()
            .map_err(|_| SevpnError::new(ErrorCode::DhcpTimeout, iface))?;
        let prefix = mask_to_prefix(&get("new_subnet_mask"));
        let current = self.netlink.addresses(iface).await;
        let wanted = format!("{ip}/{prefix}");
        if !current.contains(&wanted) {
            self.netlink.flush_ipv4_addresses(iface).await;
            self.netlink
                .add_address(iface, ip, prefix)
                .await
                .map_err(|e| SevpnError::new(ErrorCode::Network, e.to_string()))?;
        }
        info!("DHCP {reason} on {iface}: {wanted}");

        // Routes: pushed classless routes, default route, configured routes.
        let mut routes = Vec::new();
        let mut gateway: Option<Ipv4Addr> = get("new_routers")
            .split_whitespace()
            .next()
            .and_then(|g| g.parse().ok());
        let classless = {
            let r = get("new_rfc3442_classless_static_routes");
            if r.is_empty() { get("new_ms_classless_static_routes") } else { r }
        };
        if !classless.is_empty() {
            match parse_classless(&classless) {
                Some(list) => {
                    for (dest, len, via) in list {
                        if len == 0 {
                            if !via.is_unspecified() {
                                gateway = Some(via);
                            }
                            continue;
                        }
                        routes.push(TrackedRoute {
                            dest: dest.into(),
                            prefix: len,
                            gateway: (!via.is_unspecified()).then_some(via.into()),
                            oif: iface.to_string(),
                            metric: None,
                        });
                    }
                }
                None => warn!("Cannot parse classless routes: {classless}"),
            }
        }
        let want_default = match conn.route_mode {
            RouteMode::Split => false,
            RouteMode::Auto | RouteMode::Full => gateway.is_some(),
        };
        if conn.route_mode == RouteMode::Full && gateway.is_none() {
            warn!("route_mode=full but DHCP gave no gateway on {iface}");
        }
        if want_default {
            routes.push(TrackedRoute {
                dest: Ipv4Addr::UNSPECIFIED.into(),
                prefix: 0,
                gateway: gateway.map(IpAddr::V4),
                oif: iface.to_string(),
                metric: Some(conn.default_metric),
            });
        }
        // Configured networks: IPv4 through the DHCP gateway, IPv6 through the
        // router learned from router advertisements (may come later).
        let router6 = if conn.ipv6 == Ipv6Mode::Auto { self.netlink.ipv6_router(iface).await } else { None };
        state.ipv6_pending = false;
        for r in &conn.routes {
            match parse_cidr(r) {
                Some((dest @ IpAddr::V4(_), prefix)) => routes.push(TrackedRoute {
                    dest,
                    prefix,
                    gateway: gateway.map(IpAddr::V4),
                    oif: iface.to_string(),
                    metric: None,
                }),
                Some((dest @ IpAddr::V6(_), prefix)) => match router6 {
                    Some(gw) => routes.push(TrackedRoute {
                        dest,
                        prefix,
                        gateway: Some(gw),
                        oif: iface.to_string(),
                        metric: None,
                    }),
                    None if conn.ipv6 == Ipv6Mode::Auto => state.ipv6_pending = true,
                    None => warn!("IPv6 is disabled; route {r} skipped"),
                },
                None => {}
            }
        }

        // Remove routes that disappeared, add/replace the new ones.
        for old in &state.routes {
            if !routes.contains(old) {
                self.netlink.delete_route(old).await;
            }
        }
        let mut applied = Vec::new();
        for r in routes {
            match self.netlink.replace_route(&r).await {
                Ok(()) => applied.push(r),
                Err(e) => warn!("Cannot add route {r}: {e}"),
            }
        }
        state.routes = applied;

        // DNS
        let mut dns: Vec<String> = Vec::new();
        let mut search: Vec<String> = Vec::new();
        if conn.use_dhcp_dns {
            dns.extend(get("new_domain_name_servers").split_whitespace().map(String::from));
            for d in get("new_domain_search")
                .split_whitespace()
                .chain(get("new_domain_name").split_whitespace())
            {
                let d = d.trim_matches('"').trim_end_matches('.');
                if !d.is_empty() {
                    search.push(d.to_string());
                }
            }
        }
        dns.extend(conn.dns_servers.iter().cloned());
        search.extend(conn.dns_search.iter().cloned());
        dns.dedup();
        search.dedup();
        state.dns = dns.clone();
        state.search = search.clone();
        if dns.is_empty() {
            // Without DNS wanted (internet bypass) there is nothing to say.
            if conn.use_dhcp_dns || !conn.dns_servers.is_empty() {
                warn!("No DNS servers for {iface}; DNS unchanged");
            }
        } else {
            state.dns_method = self.apply_dns(conn, iface, &dns, &search).await?;
        }
        Ok(())
    }

    async fn resolved_active(&self) -> bool {
        let Ok(proxy) = zbus::fdo::DBusProxy::new(&self.bus).await else { return false };
        let Ok(name) = zbus::names::BusName::try_from("org.freedesktop.resolve1") else { return false };
        proxy.name_has_owner(name).await.unwrap_or(false)
    }

    async fn apply_dns(&self, conn: &Connection, iface: &str, dns: &[String], search: &[String]) -> Result<String, SevpnError> {
        if self.resolved_active().await {
            self.backup_resolv_conf();
            if std::fs::read_link(RESOLV_CONF).map(|p| p != Path::new(STUB_RESOLV)).unwrap_or(true) {
                let _ = std::fs::remove_file(RESOLV_CONF);
                std::os::unix::fs::symlink(STUB_RESOLV, RESOLV_CONF)
                    .map_err(|e| SevpnError::new(ErrorCode::Network, e.to_string()))?;
            }
            let index = self
                .netlink
                .link_index(iface)
                .await
                .ok_or_else(|| SevpnError::new(ErrorCode::Network, iface))? as i32;
            let servers: Vec<(i32, Vec<u8>)> = dns
                .iter()
                .filter_map(|s| s.parse::<IpAddr>().ok())
                .map(|ip| match ip {
                    IpAddr::V4(v4) => (AF_INET, v4.octets().to_vec()),
                    IpAddr::V6(v6) => (AF_INET6, v6.octets().to_vec()),
                })
                .collect();
            let mut domains: Vec<(String, bool)> = search.iter().map(|d| (d.clone(), false)).collect();
            if conn.dns_default_route {
                domains.push((".".into(), true));
            }
            let bus = &self.bus;
            let res = async {
                bus.call_method(
                    Some("org.freedesktop.resolve1"),
                    "/org/freedesktop/resolve1",
                    Some("org.freedesktop.resolve1.Manager"),
                    "SetLinkDNS",
                    &(index, servers),
                )
                .await?;
                bus.call_method(
                    Some("org.freedesktop.resolve1"),
                    "/org/freedesktop/resolve1",
                    Some("org.freedesktop.resolve1.Manager"),
                    "SetLinkDomains",
                    &(index, domains),
                )
                .await?;
                bus.call_method(
                    Some("org.freedesktop.resolve1"),
                    "/org/freedesktop/resolve1",
                    Some("org.freedesktop.resolve1.Manager"),
                    "SetLinkDefaultRoute",
                    &(index, conn.dns_default_route),
                )
                .await?;
                let _ = bus
                    .call_method(
                        Some("org.freedesktop.resolve1"),
                        "/org/freedesktop/resolve1",
                        Some("org.freedesktop.resolve1.Manager"),
                        "FlushCaches",
                        &(),
                    )
                    .await;
                Ok::<_, zbus::Error>(())
            }
            .await;
            res.map_err(|e| SevpnError::new(ErrorCode::Network, format!("systemd-resolved: {e}")))?;
            Ok("resolved".into())
        } else {
            self.backup_resolv_conf();
            let mut text = format!("# Generated by sevpnd for {iface}\n");
            if !search.is_empty() {
                text.push_str(&format!("search {}\n", search.join(" ")));
            }
            for s in dns.iter().take(3) {
                text.push_str(&format!("nameserver {s}\n"));
            }
            let tmp = PathBuf::from("/etc/.resolv.conf.sevpn");
            std::fs::write(&tmp, text)
                .and_then(|_| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)))
                .and_then(|_| {
                    let _ = std::fs::remove_file(RESOLV_CONF);
                    std::fs::rename(&tmp, RESOLV_CONF)
                })
                .map_err(|e| SevpnError::new(ErrorCode::Network, e.to_string()))?;
            Ok("file".into())
        }
    }

    fn backup_dir(&self) -> PathBuf {
        self.state_dir.join("resolv.conf.backup")
    }

    /// Save the original /etc/resolv.conf once (shared by all connections).
    fn backup_resolv_conf(&self) {
        let dir = self.backup_dir();
        if dir.exists() {
            return;
        }
        let _ = std::fs::create_dir_all(&dir);
        match std::fs::read_link(RESOLV_CONF) {
            Ok(target) => {
                let _ = std::fs::write(dir.join("symlink"), target.to_string_lossy().as_bytes());
            }
            Err(_) => {
                let _ = std::fs::copy(RESOLV_CONF, dir.join("file"));
            }
        }
        info!("Saved original {RESOLV_CONF}");
    }

    /// Restore /etc/resolv.conf when no other connection uses the script backend.
    pub fn restore_resolv_conf(&self) {
        let dir = self.backup_dir();
        if !dir.exists() {
            return;
        }
        if let Ok(target) = std::fs::read_to_string(dir.join("symlink")) {
            let _ = std::fs::remove_file(RESOLV_CONF);
            let _ = std::os::unix::fs::symlink(target.trim(), RESOLV_CONF);
        } else if dir.join("file").exists() {
            let _ = std::fs::remove_file(RESOLV_CONF);
            let _ = std::fs::copy(dir.join("file"), RESOLV_CONF);
        }
        let _ = std::fs::remove_dir_all(&dir);
        info!("Restored original {RESOLV_CONF}");
    }

    async fn remove_routes(&self, state: &mut ScriptState) {
        for r in state.routes.drain(..) {
            self.netlink.delete_route(&r).await;
        }
    }

    pub async fn down(&self, iface: &str, state: &mut ScriptState, last_user: bool) {
        self.kill_dhclient(&self.state_dir.join(format!("dhclient-{iface}.pid")));
        if let Some(pid) = state.dhclient_pid.take() {
            let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::SIGTERM);
        }
        self.remove_routes(state).await;
        self.revert_link(iface).await;
        self.netlink.flush_addresses(iface).await;
        for f in [
            lease_path(&self.state_dir, iface),
            self.state_dir.join(format!("dhclient-{iface}.conf")),
            self.state_dir.join(format!("dhclient-{iface}.leases")),
        ] {
            let _ = std::fs::remove_file(f);
        }
        if last_user {
            self.restore_resolv_conf();
        }
    }

    pub async fn info(&self, iface: &str, state: &ScriptState) -> NetInfo {
        NetInfo {
            backend: format!("dhclient ({})", if state.dns_method.is_empty() { "-" } else { &state.dns_method }),
            addresses: self.netlink.addresses(iface).await,
            gateway: state
                .routes
                .iter()
                .find(|r| r.prefix == 0)
                .and_then(|r| r.gateway)
                .map(|g| g.to_string())
                .unwrap_or_default(),
            routes: self.netlink.routes_via(iface).await,
            dns: state.dns.clone(),
            search: state.search.clone(),
        }
    }
}

const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classless() {
        let r = parse_classless("24 192 0 2 10 1 1 1 16 10 20 0 0 0 0 0 10 1 1 1").unwrap();
        assert_eq!(r[0], ("192.0.2.0".parse().unwrap(), 24, "10.1.1.1".parse().unwrap()));
        assert_eq!(r[1], ("10.20.0.0".parse().unwrap(), 16, Ipv4Addr::UNSPECIFIED));
        assert_eq!(r[2], (Ipv4Addr::UNSPECIFIED, 0, "10.1.1.1".parse().unwrap()));
        assert_eq!(parse_classless("24,192,0,2,10,1,1,1").unwrap().len(), 1);
        assert!(parse_classless("24 192 0").is_none());
        assert!(parse_classless("40 1 2 3 4 5").is_none());
    }

    #[test]
    fn sysctls() {
        let mut c = Connection::default();
        let v = ipv6_sysctls(&c);
        assert!(v.contains(&("disable_ipv6", "0".into())));
        assert!(v.contains(&("accept_ra_defrtr", "1".into())));
        assert!(v.contains(&("ra_defrtr_metric", "5".into())));
        c.route_mode = RouteMode::Split;
        assert!(ipv6_sysctls(&c).contains(&("accept_ra_defrtr", "0".into())));
        c.ipv6 = Ipv6Mode::Disabled;
        assert_eq!(ipv6_sysctls(&c), vec![("disable_ipv6", "1".into())]);
    }

    #[test]
    fn mask() {
        assert_eq!(mask_to_prefix("255.255.255.0"), 24);
        assert_eq!(mask_to_prefix("255.255.240.0"), 20);
        assert_eq!(mask_to_prefix("bad"), 32);
    }
}
