//! Importers and exporters: legacy shell configuration and SoftEther `.vpn` export files.

use std::collections::BTreeMap;

use crate::config::{AuthType, Connection, ConfigError, RouteMode};

/// Parse a shell style configuration (`KEY="value"`, `KEY=( "a" "b" )`, comments).
pub fn parse_shell_vars(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut vars = BTreeMap::new();
    let mut lines = text.lines();

    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = line.split_once('=') else { continue };
        let key = key.trim();
        if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let rest = rest.trim();

        if let Some(after) = rest.strip_prefix('(') {
            // Array, possibly over several lines.
            let mut body = String::from(after);
            while !body.contains(')') {
                match lines.next() {
                    Some(l) => {
                        let l = l.trim();
                        if !l.starts_with('#') {
                            body.push(' ');
                            body.push_str(l);
                        }
                    }
                    None => break,
                }
            }
            let body = body.split(')').next().unwrap_or("");
            vars.insert(key.to_string(), split_words(body));
        } else {
            let value = split_words(strip_comment(rest)).into_iter().next().unwrap_or_default();
            vars.insert(key.to_string(), vec![value]);
        }
    }
    vars
}

fn strip_comment(s: &str) -> &str {
    let mut in_quote = None;
    for (i, c) in s.char_indices() {
        match (c, in_quote) {
            ('"' | '\'', None) => in_quote = Some(c),
            (q, Some(open)) if q == open => in_quote = None,
            ('#', None) => return &s[..i],
            _ => {}
        }
    }
    s
}

/// Split shell words, honouring single and double quotes.
fn split_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut has_word = false;

    for c in s.chars() {
        match (c, in_quote) {
            ('"' | '\'', None) => {
                in_quote = Some(c);
                has_word = true;
            }
            (q, Some(open)) if q == open => in_quote = None,
            (c, None) if c.is_whitespace() => {
                if has_word {
                    words.push(std::mem::take(&mut cur));
                    has_word = false;
                }
            }
            ('#', None) if !has_word => break,
            (c, _) => {
                cur.push(c);
                has_word = true;
            }
        }
    }
    if has_word {
        words.push(cur);
    }
    words
}

fn one(vars: &BTreeMap<String, Vec<String>>, key: &str) -> String {
    vars.get(key)
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_default()
}

fn list(vars: &BTreeMap<String, Vec<String>>, key: &str) -> Vec<String> {
    vars.get(key).cloned().unwrap_or_default()
}

fn yes(v: &str, default: bool) -> bool {
    match v {
        "yes" | "true" | "1" => true,
        "no" | "false" | "0" => false,
        _ => default,
    }
}

fn num<T: std::str::FromStr>(v: &str, default: T) -> T {
    v.parse().unwrap_or(default)
}

/// Convert a legacy `vpn.conf` / `vpn.d/<name>.conf` file to a [`Connection`].
pub fn from_legacy(text: &str) -> Result<Connection, ConfigError> {
    let v = parse_shell_vars(text);
    let d = Connection::default();

    let mut nic = one(&v, "VPN_NIC_NAME");
    if nic.is_empty() {
        nic = one(&v, "VPN_NIC").trim_start_matches("vpn_").to_string();
    }

    let conn = Connection {
        account: one(&v, "VPN_ACCOUNT").or_else_str(one(&v, "VPN_NAME")),
        server: one(&v, "VPN_SERVER"),
        server_ip: one(&v, "VPN_SERVER_IP"),
        port: num(&one(&v, "VPN_PORT"), d.port),
        hub: one(&v, "VPN_HUB"),
        username: one(&v, "VPN_USERNAME"),
        auth_type: one(&v, "VPN_AUTH_TYPE").parse().unwrap_or(AuthType::Standard),
        nic,
        connect_timeout: num(&one(&v, "CONNECT_TIMEOUT"), d.connect_timeout),
        dhcp_timeout: num(&one(&v, "DHCP_TIMEOUT"), d.dhcp_timeout),
        route_mode: one(&v, "ROUTE_MODE").parse().unwrap_or(RouteMode::Auto),
        default_metric: num(&one(&v, "VPN_DEFAULT_METRIC"), d.default_metric),
        routes: list(&v, "VPN_ROUTES"),
        allow_lan: yes(&one(&v, "ALLOW_LAN"), d.allow_lan),
        local_networks: list(&v, "VPN_LOCAL_NETWORKS"),
        ipv6: one(&v, "VPN_IPV6").parse().unwrap_or_default(),
        block_ipv6_leak: yes(&one(&v, "BLOCK_IPV6_LEAK"), true),
        use_dhcp_dns: yes(&one(&v, "USE_DHCP_DNS"), true),
        dns_servers: list(&v, "VPN_DNS_SERVERS"),
        dns_search: list(&v, "VPN_DNS_SEARCH"),
        dns_default_route: yes(&one(&v, "DNS_DEFAULT_ROUTE"), true),
        killswitch: yes(&one(&v, "KILLSWITCH"), false),
        allow_bypass: yes(&one(&v, "ALLOW_BYPASS"), d.allow_bypass),
        retry_count: num(&one(&v, "VPN_RETRY_COUNT"), d.retry_count),
        retry_interval: num(&one(&v, "VPN_RETRY_INTERVAL"), d.retry_interval),
    };
    conn.validate()?;
    Ok(conn)
}

/// Shell quoting that [`parse_shell_vars`] reads back (it knows no escapes).
fn quote(s: &str) -> String {
    if s.contains('"') { format!("'{s}'") } else { format!("\"{s}\"") }
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// Write a [`Connection`] as a legacy shell configuration, read back by [`from_legacy`].
pub fn to_legacy(name: &str, conn: &Connection) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let mut var = |key: &str, value: &str| {
        let _ = writeln!(o, "{key}={}", quote(value));
    };
    var("VPN_NAME", name);
    if !conn.account.is_empty() {
        var("VPN_ACCOUNT", &conn.account);
    }
    var("VPN_SERVER", &conn.server);
    if !conn.server_ip.is_empty() {
        var("VPN_SERVER_IP", &conn.server_ip);
    }
    var("VPN_PORT", &conn.port.to_string());
    var("VPN_HUB", &conn.hub);
    var("VPN_USERNAME", &conn.username);
    var("VPN_AUTH_TYPE", conn.auth_type.as_str());
    var("VPN_NIC_NAME", &conn.nic);
    var("CONNECT_TIMEOUT", &conn.connect_timeout.to_string());
    var("DHCP_TIMEOUT", &conn.dhcp_timeout.to_string());
    var("ROUTE_MODE", conn.route_mode.as_str());
    var("VPN_DEFAULT_METRIC", &conn.default_metric.to_string());
    var("ALLOW_LAN", yes_no(conn.allow_lan));
    var("VPN_IPV6", conn.ipv6.as_str());
    var("BLOCK_IPV6_LEAK", yes_no(conn.block_ipv6_leak));
    var("USE_DHCP_DNS", yes_no(conn.use_dhcp_dns));
    var("DNS_DEFAULT_ROUTE", yes_no(conn.dns_default_route));
    var("KILLSWITCH", yes_no(conn.killswitch));
    var("ALLOW_BYPASS", yes_no(conn.allow_bypass));
    var("VPN_RETRY_COUNT", &conn.retry_count.to_string());
    var("VPN_RETRY_INTERVAL", &conn.retry_interval.to_string());

    for (key, values) in [
        ("VPN_ROUTES", &conn.routes),
        ("VPN_LOCAL_NETWORKS", &conn.local_networks),
        ("VPN_DNS_SERVERS", &conn.dns_servers),
        ("VPN_DNS_SEARCH", &conn.dns_search),
    ] {
        let _ = writeln!(o, "{key}=(");
        for v in values {
            let _ = writeln!(o, "    {}", quote(v));
        }
        let _ = writeln!(o, ")");
    }
    format!("# sevpn connection {name}\n{o}")
}

trait OrElseStr {
    fn or_else_str(self, other: String) -> String;
}

impl OrElseStr for String {
    fn or_else_str(self, other: String) -> String {
        if self.is_empty() { other } else { self }
    }
}

/// Fields read from a SoftEther `.vpn` export (a `declare root { ... }` config file).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct VpnFile {
    pub account_name: String,
    pub hostname: String,
    pub port: u16,
    pub hub: String,
    pub username: String,
    pub device_name: String,
    /// SoftEther auth type number (1 = anonymous, 2 = password, 3 = plain/RADIUS, 4 = cert).
    pub auth_type: u32,
}

/// Decode SoftEther config string escapes (`$20` = space, `$$` = `$`).
fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            let hex: String = chars.clone().take(2).collect();
            if hex.len() == 2
                && let Ok(b) = u8::from_str_radix(&hex, 16)
            {
                out.push(b as char);
                chars.next();
                chars.next();
                continue;
            }
            if chars.peek() == Some(&'$') {
                chars.next();
            }
            out.push('$');
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse the interesting fields of a `.vpn` file.
pub fn parse_vpn_file(text: &str) -> VpnFile {
    let mut f = VpnFile { port: 443, ..Default::default() };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(ty), Some(key)) = (parts.next(), parts.next()) else { continue };
        let value = unescape(parts.collect::<Vec<_>>().join(" ").as_str());
        match (ty, key) {
            ("string", "AccountName") => f.account_name = value,
            ("string", "Hostname") => f.hostname = value,
            ("uint", "Port") => f.port = value.parse().unwrap_or(443),
            ("string", "HubName") => f.hub = value,
            ("string", "Username") => f.username = value,
            ("string", "DeviceName") => f.device_name = value,
            ("uint", "AuthType") => f.auth_type = value.parse().unwrap_or(0),
            _ => {}
        }
    }
    f
}

/// Make a valid NIC name (letters, digits, `_`, max 11) from any text.
pub fn sanitize_nic(s: &str) -> String {
    let mut nic: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .take(11)
        .collect();
    if nic.is_empty() {
        nic = "sevpn".into();
    }
    nic
}

/// Replace `AccountName` and `DeviceName` in a `.vpn` file, so the import gets known names.
pub fn rewrite_vpn_names(text: &str, account: &str, nic: &str) -> String {
    let escape = |s: &str| s.replace('$', "$$").replace(' ', "$20");
    text.lines()
        .map(|line| {
            let trimmed = line.trim_start();
            let indent = &line[..line.len() - trimmed.len()];
            if trimmed.starts_with("string AccountName ") {
                format!("{indent}string AccountName {}", escape(account))
            } else if trimmed.starts_with("string DeviceName ") {
                format!("{indent}string DeviceName {}", escape(nic))
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Remove saved passwords and private keys from a `.vpn` file before it leaves the machine.
pub fn strip_vpn_secrets(text: &str) -> String {
    const SECRETS: [&str; 4] = ["HashedPassword", "EncryptedPassword", "PlainPassword", "ClientKey"];
    text.lines()
        .filter(|line| {
            let mut parts = line.split_whitespace();
            parts.next();
            !parts.next().is_some_and(|key| SECRETS.contains(&key))
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

/// Convert a parsed `.vpn` file to a [`Connection`].
pub fn from_vpn_file(f: &VpnFile, account: &str) -> Connection {
    Connection {
        account: account.to_string(),
        server: f.hostname.clone(),
        port: f.port,
        hub: f.hub.clone(),
        username: f.username.clone(),
        auth_type: if f.auth_type == 3 { AuthType::Radius } else { AuthType::Standard },
        nic: sanitize_nic(if f.device_name.is_empty() { account } else { &f.device_name }),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY: &str = r#"
# comment
VPN_NAME="example"
VPN_SERVER="vpn.example.com"
VPN_SERVER_IP="192.0.2.10"   # fixed
VPN_PORT="443"
VPN_HUB="HUB"
VPN_USERNAME='user.name'
VPN_NIC="vpn_example"
VPN_DNS_SERVERS=(
    "192.0.2.53"
    # "192.0.2.54"
    "192.0.2.55"
)
VPN_ROUTES=(
)
KILLSWITCH="no"
"#;

    #[test]
    fn legacy() {
        let c = from_legacy(LEGACY).unwrap();
        assert_eq!(c.account, "example");
        assert_eq!(c.server_ip, "192.0.2.10");
        assert_eq!(c.username, "user.name");
        assert_eq!(c.nic, "example");
        assert_eq!(c.dns_servers, vec!["192.0.2.53", "192.0.2.55"]);
        assert!(c.routes.is_empty());
        assert!(!c.killswitch);
    }

    const VPN: &str = "declare root\n{\n\tdeclare ClientOption\n\t{\n\
        \t\tstring AccountName My$20Office\n\
        \t\tstring DeviceName office\n\
        \t\tstring Hostname vpn.example.com\n\
        \t\tstring HubName HUB\n\
        \t\tuint Port 5555\n\
        \t}\n\tdeclare ClientAuth\n\t{\n\t\tuint AuthType 2\n\t\tstring Username user\n\t}\n}\n";

    #[test]
    fn vpn_file() {
        let f = parse_vpn_file(VPN);
        assert_eq!(f.account_name, "My Office");
        assert_eq!(f.port, 5555);
        assert_eq!(f.username, "user");
        let c = from_vpn_file(&f, "office");
        assert_eq!(c.nic, "office");
        assert!(c.validate().is_ok());
        let re = rewrite_vpn_names(VPN, "new name", "nic2");
        let f2 = parse_vpn_file(&re);
        assert_eq!(f2.account_name, "new name");
        assert_eq!(f2.device_name, "nic2");
    }

    #[test]
    fn legacy_round_trip() {
        let c = Connection {
            account: "Office".into(),
            server: "vpn.example.com".into(),
            server_ip: "192.0.2.10".into(),
            port: 5555,
            hub: "HUB".into(),
            username: "user.name".into(),
            auth_type: AuthType::Radius,
            nic: "office".into(),
            route_mode: RouteMode::Full,
            routes: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
            allow_lan: true,
            local_networks: vec!["192.168.1.0/24".into()],
            ipv6: crate::config::Ipv6Mode::Disabled,
            block_ipv6_leak: false,
            use_dhcp_dns: false,
            dns_servers: vec!["192.0.2.53".into()],
            dns_search: vec!["example.com".into(), "corp.example.com".into()],
            dns_default_route: false,
            killswitch: true,
            retry_count: 3,
            retry_interval: 7,
            ..Default::default()
        };
        assert_eq!(from_legacy(&to_legacy("office", &c)).unwrap(), c);

        let d = Connection {
            server: "vpn.example.com".into(),
            hub: "HUB".into(),
            username: "u".into(),
            nic: "x".into(),
            allow_bypass: true,
            ..Default::default()
        };
        let back = from_legacy(&to_legacy("plain", &d)).unwrap();
        assert_eq!(back, Connection { account: "plain".into(), ..d });
    }

    #[test]
    fn strip_secrets() {
        let with = VPN.replace("uint AuthType 2", "uint AuthType 2\n\t\tbyte HashedPassword abcd==");
        let out = strip_vpn_secrets(&with);
        assert!(!out.contains("HashedPassword"));
        let f = parse_vpn_file(&out);
        assert_eq!(f.hostname, "vpn.example.com");
        assert_eq!(f.username, "user");
        assert_eq!(f.auth_type, 2);
    }

    #[test]
    fn nic() {
        assert_eq!(sanitize_nic("My-Office VPN"), "my_office_v");
        assert_eq!(sanitize_nic(""), "sevpn");
    }
}
