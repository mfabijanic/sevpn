//! nftables kill switch: while active, only the VPN interface, the VPN server and explicitly
//! allowed local networks are reachable.

use std::net::IpAddr;

use crate::nft::{self, LocalNet};

pub fn table_name(conn: &str) -> String {
    nft::table_name("sevpn_killswitch", conn)
}

pub fn ruleset(conn: &str, iface: &str, servers: &[IpAddr], port: u16, local: &[LocalNet]) -> String {
    let table = table_name(conn);
    let mut rules = String::new();
    for ip in servers {
        let family = if ip.is_ipv4() { "ip" } else { "ip6" };
        rules.push_str(&format!("        {family} daddr {ip} tcp dport {port} accept\n"));
        // UDP acceleration uses dynamic ports.
        rules.push_str(&format!("        {family} daddr {ip} meta l4proto udp accept\n"));
    }
    for net in local {
        rules.push_str(&net.accept_rule());
    }
    format!(
        "table inet {table} {{\n\
         \x20   chain output {{\n\
         \x20       type filter hook output priority 0; policy drop;\n\
         \x20       oifname \"lo\" accept\n\
         \x20       oifname \"{iface}\" accept\n\
         {rules}\
         \x20       udp dport 67 accept\n\
         \x20       {nd}\n\
         \x20   }}\n\
         }}\n",
        nd = nft::ICMPV6_ND
    )
}

pub async fn enable(conn: &str, iface: &str, servers: &[IpAddr], port: u16, local: &[LocalNet]) -> anyhow::Result<()> {
    nft::load(&table_name(conn), &ruleset(conn, iface, servers, port, local)).await
}

pub async fn disable(conn: &str) {
    nft::delete(&table_name(conn)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        let r = ruleset(
            "my.vpn",
            "vpn_x",
            &["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            443,
            &[],
        );
        assert!(r.contains("table inet sevpn_killswitch_my_vpn"));
        assert!(r.contains("oifname \"vpn_x\" accept"));
        assert!(r.contains("ip daddr 192.0.2.1 tcp dport 443 accept"));
        assert!(r.contains("ip6 daddr 2001:db8::1 meta l4proto udp accept"));
        assert!(r.contains("nd-neighbor-solicit"));
        assert!(!r.contains("eth0"));
        let net = LocalNet { iface: "eth0".into(), dest: "198.51.100.0".parse().unwrap(), prefix: 24 };
        let r = ruleset("x", "vpn_x", &[], 443, &[net]);
        assert!(r.contains("oifname \"eth0\" ip daddr 198.51.100.0/24 accept"));
    }
}
