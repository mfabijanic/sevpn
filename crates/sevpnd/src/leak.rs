//! IPv6 leak protection.
//!
//! When the IPv4 default route goes through the VPN, IPv6 traffic that does not go through the
//! VPN interface would bypass the VPN (a VPN without IPv6, or IPv6 of the local network). While
//! active, this table rejects such traffic. Rejecting (not dropping) makes applications fall
//! back to IPv4 at once. IPv6 through the VPN, link-local traffic and the VPN server stay allowed.

use std::net::IpAddr;

use crate::nft::{self, LocalNet};

pub fn table_name(conn: &str) -> String {
    nft::table_name("sevpn_v6leak", conn)
}

pub fn ruleset(conn: &str, iface: &str, servers: &[IpAddr], local: &[LocalNet]) -> String {
    let table = table_name(conn);
    let mut servers6 = String::new();
    for ip in servers.iter().filter(|ip| ip.is_ipv6()) {
        servers6.push_str(&format!("        ip6 daddr {ip} accept\n"));
    }
    for net in local.iter().filter(|n| n.dest.is_ipv6()) {
        servers6.push_str(&net.accept_rule());
    }
    format!(
        "table inet {table} {{\n\
         \x20   chain output {{\n\
         \x20       type filter hook output priority 0; policy accept;\n\
         \x20       meta nfproto != ipv6 accept\n\
         \x20       oifname \"lo\" accept\n\
         \x20       oifname \"{iface}\" accept\n\
         \x20       ip6 daddr {{ fe80::/10, ff02::/16 }} accept\n\
         \x20       {nd}\n\
         {servers6}\
         \x20       meta l4proto tcp reject with tcp reset\n\
         \x20       reject with icmpv6 type admin-prohibited\n\
         \x20   }}\n\
         }}\n",
        nd = nft::ICMPV6_ND
    )
}

pub async fn enable(conn: &str, iface: &str, servers: &[IpAddr], local: &[LocalNet]) -> anyhow::Result<()> {
    nft::load(&table_name(conn), &ruleset(conn, iface, servers, local)).await
}

pub async fn disable(conn: &str) {
    nft::delete(&table_name(conn)).await;
}

pub async fn active(conn: &str) -> bool {
    nft::exists(&table_name(conn)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        let r = ruleset(
            "office",
            "vpn_office",
            &["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            &[
                LocalNet { iface: "eth0".into(), dest: "198.51.100.0".parse().unwrap(), prefix: 24 },
                LocalNet { iface: "eth0".into(), dest: "2001:db8:5::".parse().unwrap(), prefix: 64 },
            ],
        );
        assert!(r.contains("oifname \"eth0\" ip6 daddr 2001:db8:5::/64 accept"));
        assert!(!r.contains("198.51.100.0"));
        assert!(r.contains("table inet sevpn_v6leak_office"));
        assert!(r.contains("meta nfproto != ipv6 accept"));
        assert!(r.contains("oifname \"vpn_office\" accept"));
        assert!(r.contains("ip6 daddr 2001:db8::1 accept"));
        assert!(!r.contains("192.0.2.1"));
        assert!(r.contains("reject with icmpv6 type admin-prohibited"));
    }
}
