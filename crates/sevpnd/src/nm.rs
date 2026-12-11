//! NetworkManager backend: NM configures IP, DHCP (incl. option 121 routes), DNS on the tap.
//!
//! A volatile (in-memory) profile is activated on the `vpn_<nic>` interface after the
//! SoftEther session is up; NM deletes it again when it is deactivated.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use sevpn_core::api::{ErrorCode, NetInfo, SevpnError};
use sevpn_core::config::{Connection, Ipv6Mode, RouteMode, parse_cidr};
use tracing::{info, warn};
use zbus::proxy::CacheProperties;
use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant, Variant};

use crate::settings::NmConnectionType;

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager"
)]
pub trait NetworkManager {
    fn get_device_by_ip_iface(&self, iface: &str) -> zbus::Result<OwnedObjectPath>;

    #[allow(clippy::type_complexity)]
    fn add_and_activate_connection2(
        &self,
        connection: HashMap<&str, HashMap<&str, Variant<'_>>>,
        device: &ObjectPath<'_>,
        specific_object: &ObjectPath<'_>,
        options: HashMap<&str, Variant<'_>>,
    ) -> zbus::Result<(OwnedObjectPath, OwnedObjectPath, HashMap<String, OwnedVariant>)>;

    fn deactivate_connection(&self, active_connection: &ObjectPath<'_>) -> zbus::Result<()>;

    fn check_connectivity(&self) -> zbus::Result<u32>;

    #[zbus(property)]
    fn version(&self) -> zbus::Result<String>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Device",
    default_service = "org.freedesktop.NetworkManager"
)]
pub trait Device {
    #[zbus(property)]
    fn managed(&self) -> zbus::Result<bool>;
    #[zbus(property)]
    fn set_managed(&self, value: bool) -> zbus::Result<()>;
    #[zbus(property)]
    fn state(&self) -> zbus::Result<u32>;
    #[zbus(property)]
    fn ip4_config(&self) -> zbus::Result<OwnedObjectPath>;
    #[zbus(property)]
    fn ip6_config(&self) -> zbus::Result<OwnedObjectPath>;
    #[zbus(property)]
    fn active_connection(&self) -> zbus::Result<OwnedObjectPath>;

    #[allow(clippy::type_complexity)]
    fn get_applied_connection(&self, flags: u32) -> zbus::Result<(HashMap<String, HashMap<String, OwnedVariant>>, u64)>;

    fn reapply(
        &self,
        connection: HashMap<&str, HashMap<&str, Variant<'_>>>,
        version_id: u64,
        flags: u32,
    ) -> zbus::Result<()>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.IP4Config",
    default_service = "org.freedesktop.NetworkManager"
)]
pub trait IP4Config {
    #[zbus(property)]
    fn address_data(&self) -> zbus::Result<Vec<HashMap<String, OwnedVariant>>>;
    #[zbus(property)]
    fn gateway(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn route_data(&self) -> zbus::Result<Vec<HashMap<String, OwnedVariant>>>;
    #[zbus(property)]
    fn nameserver_data(&self) -> zbus::Result<Vec<HashMap<String, OwnedVariant>>>;
    #[zbus(property)]
    fn searches(&self) -> zbus::Result<Vec<String>>;
    #[zbus(property)]
    fn domains(&self) -> zbus::Result<Vec<String>>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.IP6Config",
    default_service = "org.freedesktop.NetworkManager"
)]
pub trait IP6Config {
    #[zbus(property)]
    fn address_data(&self) -> zbus::Result<Vec<HashMap<String, OwnedVariant>>>;
    #[zbus(property)]
    fn gateway(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn route_data(&self) -> zbus::Result<Vec<HashMap<String, OwnedVariant>>>;
    #[zbus(property)]
    fn nameservers(&self) -> zbus::Result<Vec<Vec<u8>>>;
    #[zbus(property)]
    fn searches(&self) -> zbus::Result<Vec<String>>;
    #[zbus(property)]
    fn domains(&self) -> zbus::Result<Vec<String>>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Connection.Active",
    default_service = "org.freedesktop.NetworkManager"
)]
pub trait Active {
    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;
}

/// NM device states.
const NM_DEVICE_STATE_UNMANAGED: u32 = 10;
const NM_DEVICE_STATE_DISCONNECTED: u32 = 30;
const NM_DEVICE_STATE_ACTIVATED: u32 = 100;
const NM_DEVICE_STATE_FAILED: u32 = 120;

/// Profile id prefix; used to recognise our profiles.
pub const PROFILE_PREFIX: &str = "sevpn-";

pub struct NmBackend {
    conn: zbus::Connection,
    kind: NmConnectionType,
}

fn net_err(e: impl std::fmt::Display) -> SevpnError {
    SevpnError::new(ErrorCode::Network, e.to_string())
}

fn variant_str(v: &OwnedVariant) -> String {
    v.downcast_ref::<String>().unwrap_or_default()
}

fn variant_u32(v: &OwnedVariant) -> u32 {
    v.downcast_ref::<u32>().unwrap_or_default()
}

impl NmBackend {
    /// Backend if NetworkManager is running on the system bus.
    pub async fn detect(conn: &zbus::Connection, kind: NmConnectionType) -> Option<NmBackend> {
        let nm = NetworkManagerProxy::new(conn).await.ok()?;
        let version = nm.version().await.ok()?;
        info!("NetworkManager {version} detected");
        Some(NmBackend { conn: conn.clone(), kind })
    }

    async fn nm(&self) -> zbus::Result<NetworkManagerProxy<'static>> {
        NetworkManagerProxy::new(&self.conn).await
    }

    async fn device(&self, iface: &str) -> zbus::Result<DeviceProxy<'static>> {
        let path = self.nm().await?.get_device_by_ip_iface(iface).await?;
        DeviceProxy::builder(&self.conn)
            .path(path)
            .cache_properties(CacheProperties::No)
            .build()
            .await
    }

    /// Wait until NM knows the interface (it appears asynchronously after vpnclient creates it).
    async fn wait_device(&self, iface: &str) -> Result<DeviceProxy<'static>, SevpnError> {
        let mut last = None;
        for _ in 0..20 {
            match self.device(iface).await {
                Ok(d) => return Ok(d),
                Err(e) => last = Some(e),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Err(net_err(format!(
            "NetworkManager does not know {iface}: {}",
            last.map(|e| e.to_string()).unwrap_or_default()
        )))
    }

    fn settings<'a>(
        name: &str,
        conn: &'a Connection,
        iface: &'a str,
        kind: NmConnectionType,
    ) -> HashMap<&'static str, HashMap<&'static str, Variant<'a>>> {
        let mut s: HashMap<&'static str, HashMap<&'static str, Variant<'a>>> = HashMap::new();

        let ty = match kind {
            NmConnectionType::Generic => "generic",
            _ => "tun",
        };
        let mut c = HashMap::new();
        c.insert("id", Variant::from(format!("{PROFILE_PREFIX}{name}")));
        c.insert("uuid", Variant::from(uuid::Uuid::new_v4().to_string()));
        c.insert("type", Variant::from(ty));
        c.insert("interface-name", Variant::from(iface));
        c.insert("autoconnect", Variant::from(false));
        s.insert("connection", c);

        if ty == "tun" {
            let mut t = HashMap::new();
            t.insert("mode", Variant::from(2u32)); // tap
            s.insert("tun", t);
        }

        let dns: Vec<IpAddr> = conn.dns_servers.iter().filter_map(|s| s.parse().ok()).collect();
        let routes: Vec<(IpAddr, u8)> = conn.routes.iter().filter_map(|r| parse_cidr(r)).collect();
        let route_data = |v6: bool| -> Vec<HashMap<String, Variant<'static>>> {
            routes
                .iter()
                .filter(|(ip, _)| ip.is_ipv6() == v6)
                .map(|(ip, len)| {
                    let mut m = HashMap::new();
                    m.insert("dest".to_string(), Variant::from(ip.to_string()));
                    m.insert("prefix".to_string(), Variant::from(u32::from(*len)));
                    m
                })
                .collect()
        };

        // IPv4: DHCP (option 121 routes, DNS) like the Windows client.
        let mut v4 = HashMap::new();
        v4.insert("method", Variant::from("auto"));
        v4.insert("may-fail", Variant::from(false));
        v4.insert("route-metric", Variant::from(i64::from(conn.default_metric)));
        v4.insert("dhcp-timeout", Variant::from(conn.dhcp_timeout as i32));
        v4.insert("never-default", Variant::from(conn.route_mode == RouteMode::Split));
        v4.insert("ignore-auto-dns", Variant::from(!conn.use_dhcp_dns));
        let dns4: Vec<u32> = dns
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(u32::from_ne_bytes(v4.octets())),
                IpAddr::V6(_) => None,
            })
            .collect();
        if !dns4.is_empty() {
            v4.insert("dns", Variant::from(dns4));
        }
        let mut search: Vec<String> = conn.dns_search.clone();
        if conn.dns_default_route {
            // Route every DNS query to the VPN servers (systemd-resolved "~." domain)
            // and prefer them over other connections.
            search.push("~.".into());
            v4.insert("dns-priority", Variant::from(-50i32));
        }
        if !search.is_empty() {
            v4.insert("dns-search", Variant::from(search));
        }
        let routes4 = route_data(false);
        if !routes4.is_empty() {
            v4.insert("route-data", Variant::from(routes4));
        }
        s.insert("ipv4", v4);

        // IPv6: SLAAC/DHCPv6 when the hub offers it; a VPN without IPv6 still connects.
        let mut v6 = HashMap::new();
        match conn.ipv6 {
            Ipv6Mode::Disabled => {
                v6.insert("method", Variant::from("disabled"));
            }
            Ipv6Mode::Auto => {
                v6.insert("method", Variant::from("auto"));
                v6.insert("may-fail", Variant::from(true));
                v6.insert("addr-gen-mode", Variant::from(1i32)); // stable-privacy
                v6.insert("route-metric", Variant::from(i64::from(conn.default_metric)));
                v6.insert("never-default", Variant::from(conn.route_mode == RouteMode::Split));
                v6.insert("ignore-auto-dns", Variant::from(!conn.use_dhcp_dns));
                let dns6: Vec<Vec<u8>> = dns
                    .iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V6(v6) => Some(v6.octets().to_vec()),
                        IpAddr::V4(_) => None,
                    })
                    .collect();
                if !dns6.is_empty() {
                    v6.insert("dns", Variant::from(dns6));
                }
                if conn.dns_default_route {
                    v6.insert("dns-priority", Variant::from(-50i32));
                }
                let routes6 = route_data(true);
                if !routes6.is_empty() {
                    v6.insert("route-data", Variant::from(routes6));
                }
            }
        }
        s.insert("ipv6", v6);

        s
    }

    /// Activate the profile and wait until NM has configured the interface.
    pub async fn up(&self, name: &str, conn: &Connection, iface: &str) -> Result<NmState, SevpnError> {
        let device = self.wait_device(iface).await?;
        if !device.managed().await.unwrap_or(false) {
            device.set_managed(true).await.map_err(net_err)?;
            // Give NM a moment to take the device over.
            for _ in 0..20 {
                if device.state().await.unwrap_or(0) > NM_DEVICE_STATE_UNMANAGED {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }

        let kinds: &[NmConnectionType] = match self.kind {
            NmConnectionType::Auto => &[NmConnectionType::Tun, NmConnectionType::Generic],
            NmConnectionType::Tun => &[NmConnectionType::Tun],
            NmConnectionType::Generic => &[NmConnectionType::Generic],
        };

        let nm = self.nm().await.map_err(net_err)?;
        let root = ObjectPath::try_from("/").expect("valid path");
        let mut last_err = String::new();

        for kind in kinds {
            let settings = Self::settings(name, conn, iface, *kind);
            let mut options = HashMap::new();
            options.insert("persist", Variant::from("volatile"));

            let active = match nm
                .add_and_activate_connection2(settings, device.inner().path(), &root, options)
                .await
            {
                Ok((_, active, _)) => active,
                Err(e) => {
                    warn!("NetworkManager refused {kind:?} profile on {iface}: {e}");
                    last_err = e.to_string();
                    continue;
                }
            };
            info!("NetworkManager activating {kind:?} profile on {iface}");

            let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(conn.dhcp_timeout) + 5);
            loop {
                let state = device.state().await.unwrap_or(0);
                if state == NM_DEVICE_STATE_ACTIVATED {
                    return Ok(NmState { active: active.to_string() });
                }
                if state == NM_DEVICE_STATE_FAILED || tokio::time::Instant::now() > deadline {
                    let _ = nm.deactivate_connection(&active).await;
                    return Err(SevpnError::new(ErrorCode::DhcpTimeout, iface));
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
        Err(net_err(last_err))
    }

    /// Change the IP configuration of the active profile in place (internet bypass on or
    /// off): NM drops or restores the default route and DNS. NM renews the DHCP lease, which
    /// keeps the address.
    pub async fn reapply(&self, name: &str, conn: &Connection, iface: &str) -> Result<(), SevpnError> {
        let device = self.device(iface).await.map_err(net_err)?;
        let (applied, version) = device.get_applied_connection(0).await.map_err(net_err)?;
        // The IP sections do not depend on the profile type.
        let mut wanted = Self::settings(name, conn, iface, NmConnectionType::Tun);
        let mut settings: HashMap<&str, HashMap<&str, Variant<'_>>> = HashMap::new();
        for (section, values) in &applied {
            if section == "ipv4" || section == "ipv6" {
                continue;
            }
            let mut copy = HashMap::new();
            for (k, v) in values {
                copy.insert(k.as_str(), Variant::try_clone(v).map_err(net_err)?);
            }
            settings.insert(section.as_str(), copy);
        }
        for section in ["ipv4", "ipv6"] {
            if let Some(values) = wanted.remove(section) {
                settings.insert(section, values);
            }
        }
        device.reapply(settings, version, 0).await.map_err(net_err)?;
        info!("NetworkManager reapplied the IP configuration of {iface}");
        Ok(())
    }

    /// Ask NM to check connectivity now, in the background: after a failed check NM adds a
    /// penalty to the default route metric until a check succeeds.
    pub fn check_connectivity(&self) {
        let conn = self.conn.clone();
        tokio::spawn(async move {
            if let Ok(nm) = NetworkManagerProxy::new(&conn).await {
                let _ = nm.check_connectivity().await;
            }
        });
    }

    /// Is the profile still active on the interface?
    pub async fn is_up(&self, iface: &str) -> bool {
        match self.device(iface).await {
            Ok(d) => d.state().await.unwrap_or(0) == NM_DEVICE_STATE_ACTIVATED,
            Err(_) => false,
        }
    }

    /// Deactivate our profile and hand the interface back (unmanaged).
    pub async fn down(&self, iface: &str, state: Option<&NmState>) {
        let Ok(nm) = self.nm().await else { return };
        let device = self.device(iface).await.ok();

        let mut active_paths = Vec::new();
        if let Some(s) = state
            && let Ok(p) = OwnedObjectPath::try_from(s.active.clone())
        {
            active_paths.push(p);
        }
        if let Some(d) = &device
            && let Ok(p) = d.active_connection().await
            && p.as_str() != "/"
        {
            // Only our own profiles.
            let ours = match ActiveProxy::builder(&self.conn).path(p.clone()).build().await {
                Ok(a) => a.id().await.map(|id| id.starts_with(PROFILE_PREFIX)).unwrap_or(false),
                Err(_) => false,
            };
            if ours && !active_paths.contains(&p) {
                active_paths.push(p);
            }
        }
        for p in active_paths {
            let _ = nm.deactivate_connection(&p).await;
        }
        if let Some(d) = device {
            for _ in 0..20 {
                if d.state().await.unwrap_or(0) <= NM_DEVICE_STATE_DISCONNECTED {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let _ = d.set_managed(false).await;
        }
    }

    /// IP configuration that NM applied (IPv4, then IPv6).
    pub async fn info(&self, iface: &str) -> NetInfo {
        let mut info = NetInfo { backend: "NetworkManager".into(), ..Default::default() };
        let Ok(device) = self.device(iface).await else { return info };

        if let Ok(path) = device.ip4_config().await
            && path.as_str() != "/"
            && let Ok(cfg) = IP4ConfigProxy::builder(&self.conn)
                .path(path)
                .cache_properties(CacheProperties::No)
                .build()
                .await
        {
            info.addresses.extend(format_addresses(&cfg.address_data().await.unwrap_or_default()));
            info.gateway = cfg.gateway().await.unwrap_or_default();
            info.routes.extend(format_routes(&cfg.route_data().await.unwrap_or_default()));
            info.dns.extend(
                cfg.nameserver_data()
                    .await
                    .unwrap_or_default()
                    .iter()
                    .map(|n| n.get("address").map(variant_str).unwrap_or_default()),
            );
            info.search.extend(cfg.searches().await.unwrap_or_default());
            info.search.extend(cfg.domains().await.unwrap_or_default());
        }

        if let Ok(path) = device.ip6_config().await
            && path.as_str() != "/"
            && let Ok(cfg) = IP6ConfigProxy::builder(&self.conn)
                .path(path)
                .cache_properties(CacheProperties::No)
                .build()
                .await
        {
            info.addresses.extend(
                format_addresses(&cfg.address_data().await.unwrap_or_default())
                    .into_iter()
                    .filter(|a| !a.starts_with("fe80:")),
            );
            let gw6 = cfg.gateway().await.unwrap_or_default();
            if !gw6.is_empty() {
                info.gateway = if info.gateway.is_empty() { gw6 } else { format!("{}, {gw6}", info.gateway) };
            }
            info.routes.extend(
                format_routes(&cfg.route_data().await.unwrap_or_default())
                    .into_iter()
                    .filter(|r| !r.starts_with("fe80:") && !r.starts_with("ff00:")),
            );
            info.dns.extend(
                cfg.nameservers()
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|b| <[u8; 16]>::try_from(b).ok())
                    .map(|b| std::net::Ipv6Addr::from(b).to_string()),
            );
            info.search.extend(cfg.searches().await.unwrap_or_default());
            info.search.extend(cfg.domains().await.unwrap_or_default());
        }

        // "~" / "~." only mark "all DNS queries through this link"; not a search domain.
        let mut seen = std::collections::HashSet::new();
        info.search.retain(|d| d != "~" && d != "~." && seen.insert(d.clone()));
        info
    }
}

fn format_addresses(data: &[HashMap<String, OwnedVariant>]) -> Vec<String> {
    data.iter()
        .map(|a| {
            format!(
                "{}/{}",
                a.get("address").map(variant_str).unwrap_or_default(),
                a.get("prefix").map(variant_u32).unwrap_or_default()
            )
        })
        .collect()
}

fn format_routes(data: &[HashMap<String, OwnedVariant>]) -> Vec<String> {
    data.iter()
        .map(|r| {
            let dest = r.get("dest").map(variant_str).unwrap_or_default();
            let prefix = r.get("prefix").map(variant_u32).unwrap_or_default();
            let mut s = if prefix == 0 { "default".into() } else { format!("{dest}/{prefix}") };
            if let Some(nh) = r.get("next-hop").map(variant_str).filter(|s| !s.is_empty()) {
                s.push_str(&format!(" via {nh}"));
            }
            if let Some(m) = r.get("metric").map(variant_u32) {
                s.push_str(&format!(" metric {m}"));
            }
            s
        })
        .collect()
}

/// Persisted NM state of a connection.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct NmState {
    pub active: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        Connection {
            server: "vpn.example.com".into(),
            hub: "HUB".into(),
            username: "user".into(),
            nic: "example".into(),
            routes: vec!["192.0.2.0/24".into(), "2001:db8:1::/48".into()],
            dns_servers: vec!["192.0.2.53".into(), "2001:db8::53".into()],
            ..Default::default()
        }
    }

    fn get<'a>(s: &'a HashMap<&str, HashMap<&str, Variant<'_>>>, sec: &str, key: &str) -> Option<&'a Variant<'a>> {
        s.get(sec)?.get(key)
    }

    #[test]
    fn ipv6_auto() {
        let c = conn();
        let s = NmBackend::settings("example", &c, "vpn_example", NmConnectionType::Tun);
        assert_eq!(get(&s, "ipv6", "method"), Some(&Variant::from("auto")));
        assert_eq!(get(&s, "ipv6", "may-fail"), Some(&Variant::from(true)));
        assert_eq!(get(&s, "ipv4", "may-fail"), Some(&Variant::from(false)));
        // DNS split by family: au for IPv4, aay for IPv6.
        let dns4 = get(&s, "ipv4", "dns").unwrap();
        assert_eq!(dns4.value_signature().to_string(), "au");
        let dns6 = get(&s, "ipv6", "dns").unwrap();
        assert_eq!(dns6.value_signature().to_string(), "aay");
        assert_eq!(
            Vec::<Vec<u8>>::try_from(dns6.try_clone().unwrap()).unwrap(),
            vec!["2001:db8::53".parse::<std::net::Ipv6Addr>().unwrap().octets().to_vec()]
        );
        // Routes split by family.
        let r4 = format!("{:?}", get(&s, "ipv4", "route-data").unwrap());
        let r6 = format!("{:?}", get(&s, "ipv6", "route-data").unwrap());
        assert!(r4.contains("192.0.2.0") && !r4.contains("2001:db8:1::"));
        assert!(r6.contains("2001:db8:1::") && !r6.contains("192.0.2.0"));
        assert_eq!(get(&s, "ipv6", "dns-priority"), Some(&Variant::from(-50i32)));
    }

    #[test]
    fn ipv6_disabled_and_split() {
        let c = Connection { ipv6: Ipv6Mode::Disabled, route_mode: RouteMode::Split, ..conn() };
        let s = NmBackend::settings("example", &c, "vpn_example", NmConnectionType::Generic);
        assert_eq!(get(&s, "ipv6", "method"), Some(&Variant::from("disabled")));
        assert!(get(&s, "ipv6", "dns").is_none());
        assert_eq!(get(&s, "ipv4", "never-default"), Some(&Variant::from(true)));
        assert_eq!(get(&s, "connection", "type"), Some(&Variant::from("generic")));
    }

    #[test]
    fn bypassed() {
        let c = conn().bypassed();
        let s = NmBackend::settings("example", &c, "vpn_example", NmConnectionType::Tun);
        for family in ["ipv4", "ipv6"] {
            assert_eq!(get(&s, family, "never-default"), Some(&Variant::from(true)));
            assert_eq!(get(&s, family, "ignore-auto-dns"), Some(&Variant::from(true)));
            assert!(get(&s, family, "dns").is_none());
            assert!(get(&s, family, "dns-search").is_none());
            assert!(get(&s, family, "dns-priority").is_none());
            // The VPN networks stay.
            assert!(get(&s, family, "route-data").is_some());
        }
    }
}
