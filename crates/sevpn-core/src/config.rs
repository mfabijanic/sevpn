//! VPN connection configuration (`/etc/sevpn/connections/<name>.toml`).

use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::api::ErrorCode;

/// Authentication type of the SoftEther account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AuthType {
    /// Password checked by the VPN server itself.
    #[default]
    Standard,
    /// Password checked by RADIUS / NT domain.
    Radius,
}

impl AuthType {
    pub fn as_str(self) -> &'static str {
        self.as_vpncmd()
    }

    pub fn as_vpncmd(self) -> &'static str {
        match self {
            AuthType::Standard => "standard",
            AuthType::Radius => "radius",
        }
    }

    /// The type behind vpncmd's `AccountGet` "Authentication Type" text
    /// ("Standard Password Authentication", "RADIUS or NT Domain Authentication");
    /// `None` for the other SoftEther types (anonymous, certificate, smart card).
    pub fn from_account_get(text: &str) -> Option<AuthType> {
        let text = text.trim();
        if text.starts_with("Standard Password") {
            Some(AuthType::Standard)
        } else if text.starts_with("RADIUS") {
            Some(AuthType::Radius)
        } else {
            None
        }
    }
}

/// How the default route is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RouteMode {
    /// Like the Windows client: default route through the VPN only if DHCP gives a gateway.
    #[default]
    Auto,
    /// Always route all traffic through the VPN.
    Full,
    /// Never route the default route through the VPN.
    Split,
}

impl RouteMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RouteMode::Auto => "auto",
            RouteMode::Full => "full",
            RouteMode::Split => "split",
        }
    }
}

impl FromStr for RouteMode {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "auto" => Ok(RouteMode::Auto),
            "full" => Ok(RouteMode::Full),
            "split" => Ok(RouteMode::Split),
            _ => Err(()),
        }
    }
}

impl FromStr for AuthType {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "standard" | "password" => Ok(AuthType::Standard),
            "radius" => Ok(AuthType::Radius),
            _ => Err(()),
        }
    }
}

/// IPv6 on the VPN interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Ipv6Mode {
    /// Like the Windows client: SLAAC/DHCPv6 when the hub offers IPv6.
    #[default]
    Auto,
    /// IPv6 switched off on the VPN interface.
    Disabled,
}

impl Ipv6Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Ipv6Mode::Auto => "auto",
            Ipv6Mode::Disabled => "disabled",
        }
    }
}

impl FromStr for Ipv6Mode {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "auto" => Ok(Ipv6Mode::Auto),
            "disabled" | "off" | "no" => Ok(Ipv6Mode::Disabled),
            _ => Err(()),
        }
    }
}

fn default_port() -> u16 {
    443
}
fn default_true() -> bool {
    true
}
fn default_connect_timeout() -> u32 {
    30
}
fn default_dhcp_timeout() -> u32 {
    30
}
fn default_metric() -> u32 {
    5
}
fn default_retry_count() -> u32 {
    5
}
fn default_retry_interval() -> u32 {
    15
}

/// One VPN connection. The connection name is the file name, not a field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    /// SoftEther account (VPN Connection Setting) name; defaults to the connection name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account: String,

    /// VPN server host name.
    pub server: String,
    /// Optional fixed IPv4/IPv6 address of the server (gets a host route too).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_ip: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub hub: String,

    pub username: String,
    #[serde(default)]
    pub auth_type: AuthType,

    /// SoftEther virtual adapter name; the Linux interface is `vpn_<nic>`.
    pub nic: String,

    #[serde(default = "default_connect_timeout")]
    pub connect_timeout: u32,
    #[serde(default = "default_dhcp_timeout")]
    pub dhcp_timeout: u32,

    #[serde(default)]
    pub route_mode: RouteMode,
    #[serde(default = "default_metric")]
    pub default_metric: u32,
    /// Additional networks routed through the VPN (IPv4 or IPv6 CIDR).
    #[serde(default)]
    pub routes: Vec<String>,

    /// Let local networks bypass the VPN (`local_networks`; with the kill switch
    /// also the directly connected private networks).
    // Left out when unset, so that older versions still read the file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_lan: bool,
    /// Networks behind the local router (IPv4 or IPv6 CIDR), used with `allow_lan`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_networks: Vec<String>,

    /// IPv6 on the VPN interface.
    #[serde(default)]
    pub ipv6: Ipv6Mode,
    /// With all traffic through the VPN: block IPv6 outside the VPN when the
    /// VPN gives no IPv6 default route.
    #[serde(default = "default_true")]
    pub block_ipv6_leak: bool,

    /// Use DNS servers and domains received by DHCP.
    #[serde(default = "default_true")]
    pub use_dhcp_dns: bool,
    /// Additional DNS servers (IPv4 or IPv6).
    #[serde(default)]
    pub dns_servers: Vec<String>,
    /// Additional search domains.
    #[serde(default)]
    pub dns_search: Vec<String>,
    /// Send all DNS queries to the VPN DNS servers.
    #[serde(default = "default_true")]
    pub dns_default_route: bool,

    /// Block all traffic outside the VPN while connected.
    #[serde(default)]
    pub killswitch: bool,
    /// Let the user send internet traffic and DNS outside the VPN for a while (internet
    /// bypass), the VPN networks staying reachable. Never together with the kill switch.
    // Left out when unset, so that older versions still read the file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_bypass: bool,

    #[serde(default = "default_retry_count")]
    pub retry_count: u32,
    #[serde(default = "default_retry_interval")]
    pub retry_interval: u32,
}

impl Default for Connection {
    fn default() -> Self {
        Connection {
            account: String::new(),
            server: String::new(),
            server_ip: String::new(),
            port: default_port(),
            hub: String::new(),
            username: String::new(),
            auth_type: AuthType::default(),
            nic: String::new(),
            connect_timeout: default_connect_timeout(),
            dhcp_timeout: default_dhcp_timeout(),
            route_mode: RouteMode::default(),
            default_metric: default_metric(),
            routes: Vec::new(),
            allow_lan: false,
            local_networks: Vec::new(),
            ipv6: Ipv6Mode::default(),
            block_ipv6_leak: true,
            use_dhcp_dns: true,
            dns_servers: Vec::new(),
            dns_search: Vec::new(),
            dns_default_route: true,
            killswitch: false,
            allow_bypass: false,
            retry_count: default_retry_count(),
            retry_interval: default_retry_interval(),
        }
    }
}

/// A configuration problem: error code plus the offending field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code:?}: {field}")]
pub struct ConfigError {
    pub code: ErrorCode,
    pub field: String,
}

impl ConfigError {
    fn invalid(field: &str) -> Self {
        ConfigError {
            code: ErrorCode::InvalidConfig,
            field: field.to_string(),
        }
    }
}

/// Connection names: file names, also used in D-Bus calls and nftables table names.
pub fn valid_connection_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(['.', '-'])
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// SoftEther NIC name: `vpn_` + name must fit the 15 character Linux interface limit.
pub fn valid_nic_name(nic: &str) -> bool {
    !nic.is_empty() && nic.len() <= 11 && nic.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Host names, hubs, user names and account names end up as vpncmd arguments.
fn valid_vpncmd_value(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(|c| c.is_control() || c == '"' || c == '/')
}

fn valid_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn valid_domain(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    valid_hostname(s)
}

/// Parse `a.b.c.d/len` or `x:y::z/len`; a bare address is a host (/32, /128).
pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = match s.split_once('/') {
        Some((ip, len)) => (ip, Some(len.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let ip: IpAddr = ip.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = len.unwrap_or(max);
    (len <= max).then_some((ip, len))
}

/// Network address of `ip/len` (host bits cleared).
pub fn network_address(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len.min(128))).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    }
}

impl Connection {
    /// Networks that bypass the VPN; empty unless `allow_lan` is set.
    pub fn bypass_networks(&self) -> Vec<(IpAddr, u8)> {
        if !self.allow_lan {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (ip, len) in self.local_networks.iter().filter_map(|s| parse_cidr(s)) {
            let net = (network_address(ip, len), len);
            if !out.contains(&net) {
                out.push(net);
            }
        }
        out
    }

    /// The internet bypass may be switched on.
    pub fn bypass_allowed(&self) -> bool {
        self.allow_bypass && !self.killswitch
    }

    /// Network configuration while the internet bypass is on: no default route and no DNS
    /// from the VPN, so internet traffic and DNS use the local network as before connecting.
    /// The VPN networks (pushed and configured routes) stay.
    pub fn bypassed(&self) -> Connection {
        Connection {
            route_mode: RouteMode::Split,
            use_dhcp_dns: false,
            dns_servers: Vec::new(),
            dns_search: Vec::new(),
            dns_default_route: false,
            ..self.clone()
        }
    }

    /// SoftEther account name for this connection.
    pub fn account_name<'a>(&'a self, conn_name: &'a str) -> &'a str {
        if self.account.is_empty() {
            conn_name
        } else {
            &self.account
        }
    }

    /// Linux network interface created by vpnclient for the NIC.
    pub fn interface(&self) -> String {
        format!("vpn_{}", self.nic)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.account.is_empty() && !valid_vpncmd_value(&self.account) {
            return Err(ConfigError::invalid("account"));
        }
        if !valid_hostname(&self.server) {
            return Err(ConfigError::invalid("server"));
        }
        if !self.server_ip.is_empty() && self.server_ip.parse::<IpAddr>().is_err() {
            return Err(ConfigError::invalid("server_ip"));
        }
        if self.port == 0 {
            return Err(ConfigError::invalid("port"));
        }
        if !valid_vpncmd_value(&self.hub) {
            return Err(ConfigError::invalid("hub"));
        }
        if !valid_vpncmd_value(&self.username) {
            return Err(ConfigError::invalid("username"));
        }
        if !valid_nic_name(&self.nic) {
            return Err(ConfigError::invalid("nic"));
        }
        if !(5..=600).contains(&self.connect_timeout) {
            return Err(ConfigError::invalid("connect_timeout"));
        }
        if !(5..=600).contains(&self.dhcp_timeout) {
            return Err(ConfigError::invalid("dhcp_timeout"));
        }
        if self.routes.iter().any(|r| parse_cidr(r).is_none()) {
            return Err(ConfigError::invalid("routes"));
        }
        // A /0 network would bypass the VPN completely.
        if self.local_networks.iter().any(|r| parse_cidr(r).is_none_or(|(_, len)| len == 0)) {
            return Err(ConfigError::invalid("local_networks"));
        }
        if self.dns_servers.iter().any(|s| s.parse::<IpAddr>().is_err()) {
            return Err(ConfigError::invalid("dns_servers"));
        }
        if self.dns_search.iter().any(|d| !valid_domain(d)) {
            return Err(ConfigError::invalid("dns_search"));
        }
        Ok(())
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let conn: Connection = toml::from_str(text).map_err(|e| ConfigError {
            code: ErrorCode::InvalidConfig,
            field: e.message().to_string(),
        })?;
        conn.validate()?;
        Ok(conn)
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_type_from_account_get() {
        assert_eq!(AuthType::from_account_get("Standard Password Authentication"), Some(AuthType::Standard));
        assert_eq!(AuthType::from_account_get("RADIUS or NT Domain Authentication"), Some(AuthType::Radius));
        assert_eq!(AuthType::from_account_get("Anonymous Authentication"), None);
        assert_eq!(AuthType::from_account_get("-"), None);
    }

    fn sample() -> Connection {
        Connection {
            server: "vpn.example.com".into(),
            hub: "EXAMPLE".into(),
            username: "user".into(),
            nic: "example".into(),
            ..Default::default()
        }
    }

    #[test]
    fn roundtrip() {
        let c = Connection {
            routes: vec!["192.0.2.0/24".into()],
            dns_servers: vec!["192.0.2.53".into()],
            dns_search: vec!["example.com".into()],
            ..sample()
        };
        let text = c.to_toml();
        assert_eq!(Connection::from_toml(&text).unwrap(), c);
    }

    #[test]
    fn minimal_toml_uses_defaults() {
        let c = Connection::from_toml(
            "server = \"vpn.example.com\"\nhub = \"H\"\nusername = \"u\"\nnic = \"n\"\n",
        )
        .unwrap();
        assert_eq!(c.port, 443);
        assert_eq!(c.route_mode, RouteMode::Auto);
        assert!(c.use_dhcp_dns);
        assert_eq!(c.interface(), "vpn_n");
    }

    #[test]
    fn validation() {
        assert!(sample().validate().is_ok());
        let bad = Connection { nic: "much_too_long_nic".into(), ..sample() };
        assert_eq!(bad.validate().unwrap_err().field, "nic");
        let bad = Connection { routes: vec!["10.0.0.0/33".into()], ..sample() };
        assert_eq!(bad.validate().unwrap_err().field, "routes");
        let bad = Connection { hub: "a\"b".into(), ..sample() };
        assert_eq!(bad.validate().unwrap_err().field, "hub");
        assert!(Connection::from_toml("server = \"x\"\nbogus = 1\n").is_err());
    }

    #[test]
    fn names() {
        assert!(valid_connection_name("office-1"));
        assert!(!valid_connection_name("../etc"));
        assert!(!valid_connection_name(".hidden"));
        assert!(valid_nic_name("abc_123"));
        assert!(!valid_nic_name("abc-123"));
    }

    #[test]
    fn cidr() {
        assert_eq!(parse_cidr("10.1.0.0/16"), Some(("10.1.0.0".parse().unwrap(), 16)));
        assert_eq!(parse_cidr("10.1.2.3"), Some(("10.1.2.3".parse().unwrap(), 32)));
        assert_eq!(parse_cidr("10.1.2.3/40"), None);
        assert_eq!(parse_cidr("2001:db8::/32"), Some(("2001:db8::".parse().unwrap(), 32)));
        assert_eq!(parse_cidr("2001:db8::1"), Some(("2001:db8::1".parse().unwrap(), 128)));
        assert_eq!(parse_cidr("2001:db8::/129"), None);
        assert_eq!(parse_cidr("2001:db8::/x"), None);
    }

    #[test]
    fn local_networks() {
        // Unset fields are not written (older versions reject unknown fields).
        assert!(!sample().to_toml().contains("local_networks"));
        assert!(!sample().to_toml().contains("allow_lan"));
        let mut c = Connection {
            allow_lan: true,
            local_networks: vec![
                "192.0.2.5/24".into(),
                "192.0.2.0/24".into(),
                "198.51.100.7".into(),
                "2001:db8::5/64".into(),
            ],
            ..sample()
        };
        assert_eq!(Connection::from_toml(&c.to_toml()).unwrap(), c);
        assert_eq!(
            c.bypass_networks(),
            vec![
                ("192.0.2.0".parse().unwrap(), 24),
                ("198.51.100.7".parse().unwrap(), 32),
                ("2001:db8::".parse().unwrap(), 64),
            ]
        );
        c.allow_lan = false;
        assert!(c.bypass_networks().is_empty());
        for bad in ["0.0.0.0/0", "::/0", "x"] {
            c.local_networks = vec![bad.into()];
            assert_eq!(c.validate().unwrap_err().field, "local_networks");
        }
    }

    #[test]
    fn bypass() {
        assert!(!sample().to_toml().contains("allow_bypass"));
        assert!(!sample().bypass_allowed());
        let c = Connection {
            allow_bypass: true,
            routes: vec!["192.0.2.0/24".into()],
            dns_servers: vec!["192.0.2.53".into()],
            dns_search: vec!["example.com".into()],
            ..sample()
        };
        assert_eq!(Connection::from_toml(&c.to_toml()).unwrap(), c);
        assert!(c.bypass_allowed());
        assert!(!Connection { killswitch: true, ..c.clone() }.bypass_allowed());
        let b = c.bypassed();
        assert_eq!(b.route_mode, RouteMode::Split);
        assert!(!b.use_dhcp_dns && !b.dns_default_route);
        assert!(b.dns_servers.is_empty() && b.dns_search.is_empty());
        assert_eq!(b.routes, c.routes);
        assert_eq!(b.interface(), c.interface());
    }

    #[test]
    fn ipv6_config() {
        let c = Connection {
            server_ip: "2001:db8::10".into(),
            routes: vec!["192.0.2.0/24".into(), "2001:db8:1::/48".into()],
            dns_servers: vec!["192.0.2.53".into(), "2001:db8::53".into()],
            ipv6: Ipv6Mode::Disabled,
            block_ipv6_leak: false,
            ..sample()
        };
        assert!(c.validate().is_ok());
        assert_eq!(Connection::from_toml(&c.to_toml()).unwrap(), c);
        let d = sample();
        assert_eq!(d.ipv6, Ipv6Mode::Auto);
        assert!(d.block_ipv6_leak);
        let bad = Connection { dns_servers: vec!["2001:db8::zz".into()], ..sample() };
        assert_eq!(bad.validate().unwrap_err().field, "dns_servers");
    }
}
