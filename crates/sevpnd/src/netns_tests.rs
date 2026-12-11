//! Integration tests in a private network namespace (no root needed):
//!
//!   unshare -rn cargo test -p sevpnd -- --ignored netns
//!
//! They create dummy interfaces with `ip`, then check the daemon's netlink and
//! nftables code against the kernel.

use std::net::IpAddr;
use std::process::Command;

use crate::netlink::{Netlink, TrackedRoute};
use crate::nft::LocalNet;
use crate::{killswitch, leak, nft};

fn ip(args: &str) {
    let ok = Command::new("ip")
        .args(args.split_whitespace())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(ok, "ip {args} failed");
}

fn in_private_netns() -> bool {
    // A fresh namespace has only "lo"; refuse to touch a real system.
    let out = Command::new("ip").args(["-o", "link"]).output().expect("ip");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().all(|l| l.contains(": lo:") || l.contains("eth_t") || l.contains("vpn_t"))
}

fn setup() {
    assert!(in_private_netns(), "run inside `unshare -rn`");
    let _ = Command::new("ip").args(["link", "del", "eth_t"]).status();
    let _ = Command::new("ip").args(["link", "del", "vpn_t"]).status();
    ip("link set lo up");
    ip("link add eth_t type dummy");
    ip("link add vpn_t type dummy");
    ip("link set eth_t up");
    ip("link set vpn_t up");
    ip("addr add 198.51.100.2/24 dev eth_t");
    ip("addr add 2001:db8:100::2/64 dev eth_t nodad");
    ip("addr add 10.8.0.2/24 dev vpn_t");
    ip("addr add 2001:db8:8::2/64 dev vpn_t nodad");
    ip("route add default via 198.51.100.1 dev eth_t metric 100");
    ip("-6 route add default via 2001:db8:100::1 dev eth_t metric 100");
}

/// One test: both parts share the namespace and its interfaces.
#[tokio::test]
#[ignore]
async fn netns_dual_stack() {
    setup();
    netlink_dual_stack().await;
    nftables_rulesets().await;
}

async fn netlink_dual_stack() {
    let nl = Netlink::new().unwrap();

    // Lookups for both families.
    let r4 = nl.lookup("192.0.2.10".parse().unwrap()).await.unwrap();
    assert_eq!(r4.oif, "eth_t");
    assert_eq!(r4.gateway, Some("198.51.100.1".parse().unwrap()));
    let r6 = nl.lookup("2001:db8:ffff::10".parse().unwrap()).await.unwrap();
    assert_eq!(r6.oif, "eth_t");
    assert_eq!(r6.gateway, Some("2001:db8:100::1".parse().unwrap()));
    assert!(!nl.default_via("vpn_t", true).await);

    // Host routes /32 and /128 through the physical gateway.
    let host4 = TrackedRoute {
        dest: "192.0.2.10".parse().unwrap(),
        prefix: 32,
        gateway: r4.gateway,
        oif: r4.oif.clone(),
        metric: None,
    };
    let host6 = TrackedRoute {
        dest: "2001:db8:ffff::10".parse().unwrap(),
        prefix: 128,
        gateway: r6.gateway,
        oif: r6.oif.clone(),
        metric: None,
    };
    nl.replace_route(&host4).await.unwrap();
    nl.replace_route(&host6).await.unwrap();

    // Default routes through the VPN with a lower metric: everything else goes there.
    for (dest, gw) in [("0.0.0.0", "10.8.0.1"), ("::", "2001:db8:8::1")] {
        nl.replace_route(&TrackedRoute {
            dest: dest.parse().unwrap(),
            prefix: 0,
            gateway: Some(gw.parse().unwrap()),
            oif: "vpn_t".into(),
            metric: Some(5),
        })
        .await
        .unwrap();
    }
    assert!(nl.default_via("vpn_t", false).await);
    assert!(nl.default_via("vpn_t", true).await);
    assert_eq!(nl.default_route_on("vpn_t", false).await, Some((Some("10.8.0.1".parse().unwrap()), 5)));
    assert_eq!(nl.default_route_on("vpn_t", true).await, Some((Some("2001:db8:8::1".parse().unwrap()), 5)));

    // NetworkManager's penalty (+20000) on the VPN default route: the halves of the address
    // space through the VPN still win over the local default route.
    for (dest, gw) in [("0.0.0.0", "10.8.0.1"), ("::", "2001:db8:8::1")] {
        let route = |metric| TrackedRoute {
            dest: dest.parse().unwrap(),
            prefix: 0,
            gateway: Some(gw.parse().unwrap()),
            oif: "vpn_t".into(),
            metric: Some(metric),
        };
        nl.replace_route(&route(20005)).await.unwrap();
        nl.delete_route(&route(5)).await;
    }
    assert!(!nl.default_via("vpn_t", false).await);
    assert_eq!(nl.default_route_on("vpn_t", false).await.map(|(_, m)| m), Some(20005));
    let halves: Vec<TrackedRoute> = [
        ("0.0.0.0", "10.8.0.1"),
        ("128.0.0.0", "10.8.0.1"),
        ("::", "2001:db8:8::1"),
        ("8000::", "2001:db8:8::1"),
    ]
    .iter()
    .map(|(dest, gw)| TrackedRoute {
        dest: dest.parse().unwrap(),
        prefix: 1,
        gateway: Some(gw.parse().unwrap()),
        oif: "vpn_t".into(),
        metric: None,
    })
    .collect();
    for r in &halves {
        nl.replace_route(r).await.unwrap();
    }
    assert!(nl.default_via("vpn_t", false).await);
    assert!(nl.default_via("vpn_t", true).await);
    // The local default route is still found, for local networks.
    assert_eq!(nl.physical_default(false).await.unwrap().oif, "eth_t");
    for r in &halves {
        nl.delete_route(r).await;
    }
    // Back to the normal metric for the rest of the test.
    for (dest, gw) in [("0.0.0.0", "10.8.0.1"), ("::", "2001:db8:8::1")] {
        let route = |metric| TrackedRoute {
            dest: dest.parse().unwrap(),
            prefix: 0,
            gateway: Some(gw.parse().unwrap()),
            oif: "vpn_t".into(),
            metric: Some(metric),
        };
        nl.replace_route(&route(5)).await.unwrap();
        nl.delete_route(&route(20005)).await;
    }
    assert_eq!(nl.ipv6_router("vpn_t").await, Some("2001:db8:8::1".parse::<IpAddr>().unwrap()));
    // The server itself still goes through the physical interface.
    assert_eq!(nl.lookup("192.0.2.10".parse().unwrap()).await.unwrap().oif, "eth_t");
    assert_eq!(nl.lookup("2001:db8:ffff::10".parse().unwrap()).await.unwrap().oif, "eth_t");

    // Addresses and routes of both families, without link-local ones.
    let addrs = nl.addresses("vpn_t").await;
    assert_eq!(addrs, vec!["10.8.0.2/24".to_string(), "2001:db8:8::2/64".to_string()]);
    let routes = nl.routes_via("vpn_t").await;
    assert!(routes.iter().any(|r| r.starts_with("default via 10.8.0.1")), "{routes:?}");
    assert!(routes.iter().any(|r| r.starts_with("default via 2001:db8:8::1")), "{routes:?}");
    assert!(routes.iter().any(|r| r.starts_with("2001:db8:8::/64")), "{routes:?}");
    assert!(!routes.iter().any(|r| r.starts_with("fe80")), "{routes:?}");

    // A local network bypasses the VPN through the physical router.
    let phys4 = nl.physical_default(false).await.unwrap();
    assert_eq!((phys4.oif.as_str(), phys4.gateway), ("eth_t", r4.gateway));
    let phys6 = nl.physical_default(true).await.unwrap();
    assert_eq!((phys6.oif.as_str(), phys6.gateway), ("eth_t", r6.gateway));
    let (inside, outside): (IpAddr, IpAddr) = ("203.0.113.5".parse().unwrap(), "203.0.114.5".parse().unwrap());
    let local = TrackedRoute {
        dest: "203.0.113.0".parse().unwrap(),
        prefix: 24,
        gateway: phys4.gateway,
        oif: phys4.oif,
        metric: None,
    };
    assert_eq!(nl.lookup(inside).await.unwrap().oif, "vpn_t");
    nl.replace_route(&local).await.unwrap();
    assert_eq!(nl.lookup(inside).await.unwrap().oif, "eth_t");
    assert_eq!(nl.lookup(outside).await.unwrap().oif, "vpn_t");
    nl.delete_route(&local).await;
    assert_eq!(nl.lookup(inside).await.unwrap().oif, "vpn_t");

    // IPv4-only flush keeps IPv6 addresses.
    nl.flush_ipv4_addresses("vpn_t").await;
    assert_eq!(nl.addresses("vpn_t").await, vec!["2001:db8:8::2/64".to_string()]);

    nl.delete_route(&host4).await;
    nl.delete_route(&host6).await;
    assert_eq!(nl.lookup("2001:db8:ffff::10".parse().unwrap()).await.unwrap().oif, "vpn_t");
}

async fn nftables_rulesets() {
    if crate::settings::which("nft").is_none() {
        eprintln!("nft not installed, skipped");
        return;
    }
    let servers: Vec<IpAddr> = vec!["192.0.2.10".parse().unwrap(), "2001:db8:ffff::10".parse().unwrap()];

    leak::enable("test.conn", "vpn_t", &servers, &[]).await.unwrap();
    assert!(leak::active("test.conn").await);
    // IPv6 past the VPN (on-link network of eth_t) is rejected at once (TCP reset);
    // without the table the connection would hang on neighbour discovery.
    let started = std::time::Instant::now();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::TcpStream::connect("[2001:db8:100::99]:80"),
    )
    .await;
    match res {
        Ok(Err(e)) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused, "{e}"),
        other => panic!("expected a refused connection, got {other:?}"),
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    let local: Vec<LocalNet> = [("203.0.113.0", 24), ("2001:db8:5::", 64)]
        .into_iter()
        .map(|(d, prefix)| LocalNet { iface: "eth_t".into(), dest: d.parse().unwrap(), prefix })
        .collect();
    killswitch::enable("test.conn", "vpn_t", &servers, 443, &local).await.unwrap();
    assert!(nft::exists(&killswitch::table_name("test.conn")).await);
    // The kill switch lets only the local network out of eth_t (a UDP send
    // fails at once when the output hook drops it).
    let udp = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    ip("route add 203.0.112.0/23 via 198.51.100.1 dev eth_t");
    assert!(udp.send_to(b"x", "203.0.113.5:9").await.is_ok());
    assert!(udp.send_to(b"x", "203.0.112.5:9").await.is_err());
    // Loading again replaces the table.
    killswitch::enable("test.conn", "vpn_t", &servers, 443, &[]).await.unwrap();
    assert!(udp.send_to(b"x", "203.0.113.5:9").await.is_err());
    leak::enable("test.conn", "vpn_t", &servers, &local).await.unwrap();

    // Held kill switch: the VPN interface goes away, physical traffic stays blocked except
    // to the VPN server, until the table is deleted.
    ip("link del vpn_t");
    assert!(nft::exists(&killswitch::table_name("test.conn")).await);
    assert!(udp.send_to(b"x", "198.51.100.9:53").await.is_err());
    assert!(udp.send_to(b"x", "192.0.2.10:443").await.is_ok());

    leak::disable("test.conn").await;
    killswitch::disable("test.conn").await;
    assert!(!leak::active("test.conn").await);
    assert!(!nft::exists(&killswitch::table_name("test.conn")).await);
    assert!(udp.send_to(b"x", "198.51.100.9:53").await.is_ok());
}
