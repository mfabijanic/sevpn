//! Routes and addresses through rtnetlink.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures_util::TryStreamExt;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags};
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteScope, RouteType};
use rtnetlink::{Handle, RouteMessageBuilder};
use serde::{Deserialize, Serialize};

/// A route that the daemon added and must remove again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedRoute {
    pub dest: IpAddr,
    pub prefix: u8,
    pub gateway: Option<IpAddr>,
    pub oif: String,
    pub metric: Option<u32>,
}

impl std::fmt::Display for TrackedRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.dest, self.prefix)?;
        if let Some(gw) = self.gateway {
            write!(f, " via {gw}")?;
        }
        write!(f, " dev {}", self.oif)?;
        if let Some(m) = self.metric {
            write!(f, " metric {m}")?;
        }
        Ok(())
    }
}

/// Result of a route lookup (`ip route get`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteInfo {
    pub gateway: Option<IpAddr>,
    pub oif: String,
}

#[derive(Clone)]
pub struct Netlink {
    handle: Handle,
}

impl Netlink {
    pub fn new() -> anyhow::Result<Netlink> {
        let (conn, handle, _) = rtnetlink::new_connection()?;
        tokio::spawn(conn);
        Ok(Netlink { handle })
    }

    pub async fn link_index(&self, name: &str) -> Option<u32> {
        let mut links = self.handle.link().get().match_name(name).execute();
        match links.try_next().await {
            Ok(Some(msg)) => Some(msg.header.index),
            _ => None,
        }
    }

    pub async fn link_name(&self, index: u32) -> Option<String> {
        let mut links = self.handle.link().get().match_ifindex(index).execute();
        let msg = links.try_next().await.ok()??;
        msg.attributes.iter().find_map(|a| match a {
            LinkAttribute::IfName(n) => Some(n.clone()),
            _ => None,
        })
    }

    pub async fn link_exists(&self, name: &str) -> bool {
        self.link_index(name).await.is_some()
    }

    pub async fn link_up(&self, name: &str) -> anyhow::Result<()> {
        let index = self
            .link_index(name)
            .await
            .ok_or_else(|| anyhow::anyhow!("interface {name} does not exist"))?;
        let mut msg = rtnetlink::packet_route::link::LinkMessage::default();
        msg.header.index = index;
        msg.header.flags = LinkFlags::Up;
        msg.header.change_mask = LinkFlags::Up;
        self.handle.link().set(msg).execute().await?;
        Ok(())
    }

    /// `ip route get <dest>` (IPv4 or IPv6).
    pub async fn lookup(&self, dest: IpAddr) -> Option<RouteInfo> {
        let msg = RouteMessageBuilder::<IpAddr>::new()
            .destination_prefix(dest, host_prefix(dest))
            .build();
        let mut stream = self.handle.route().lookup(msg).ok()?.execute();
        let route = stream.try_next().await.ok()??;
        let mut gateway = None;
        let mut oif = None;
        for attr in &route.attributes {
            match attr {
                RouteAttribute::Gateway(gw) => gateway = route_ip(gw),
                RouteAttribute::Oif(i) => oif = Some(*i),
                _ => {}
            }
        }
        let oif = self.link_name(oif?).await?;
        Some(RouteInfo { gateway, oif })
    }

    /// The default route outside any VPN (`vpn_*`): the one with the lowest metric. Unlike
    /// `lookup`, this finds the local router while the VPN takes the default route.
    pub async fn physical_default(&self, ipv6: bool) -> Option<RouteInfo> {
        use rtnetlink::packet_route::AddressFamily;
        let family = if ipv6 { AddressFamily::Inet6 } else { AddressFamily::Inet };
        let mut stream = self.handle.route().dump().match_family(family).execute();
        let mut found = Vec::new();
        while let Ok(Some(route)) = stream.try_next().await {
            if route.header.destination_prefix_length != 0
                || route.header.table != 254
                || route.header.kind != RouteType::Unicast
            {
                continue;
            }
            let (mut gateway, mut oif, mut metric) = (None, None, 0);
            for attr in &route.attributes {
                match attr {
                    RouteAttribute::Gateway(g) => gateway = route_ip(g),
                    RouteAttribute::Oif(i) => oif = Some(*i),
                    RouteAttribute::Priority(p) => metric = *p,
                    _ => {}
                }
            }
            if let Some(oif) = oif {
                found.push((metric, oif, gateway));
            }
        }
        found.sort_by_key(|(metric, ..)| *metric);
        for (_, index, gateway) in found {
            if let Some(oif) = self.link_name(index).await
                && oif != "lo"
                && !oif.starts_with("vpn_")
            {
                return Some(RouteInfo { gateway, oif });
            }
        }
        None
    }

    async fn route_message(&self, r: &TrackedRoute) -> anyhow::Result<RouteMessage> {
        let index = self
            .link_index(&r.oif)
            .await
            .ok_or_else(|| anyhow::anyhow!("interface {} does not exist", r.oif))?;
        let mut b = RouteMessageBuilder::<IpAddr>::new_static()
            .destination_prefix(r.dest, r.prefix)
            .output_interface(index);
        match r.gateway {
            Some(gw) => b = b.gateway(gw),
            None => b = b.scope(RouteScope::Link),
        }
        if let Some(m) = r.metric {
            b = b.priority(m);
        }
        Ok(b.build())
    }

    /// `ip route replace`.
    pub async fn replace_route(&self, r: &TrackedRoute) -> anyhow::Result<()> {
        let msg = self.route_message(r).await?;
        self.handle.route().replace(msg).execute().await?;
        Ok(())
    }

    /// `ip route del`; a route that is already gone is not an error.
    pub async fn delete_route(&self, r: &TrackedRoute) {
        if let Ok(msg) = self.route_message(r).await {
            let _ = self.handle.route().del(msg).execute().await;
        }
    }

    /// Addresses of an interface as `addr/len`, IPv4 first; IPv6 link-local
    /// addresses are left out.
    pub async fn addresses(&self, name: &str) -> Vec<String> {
        let Some(index) = self.link_index(name).await else { return Vec::new() };
        let mut out = Vec::new();
        let mut stream = self
            .handle
            .address()
            .dump()
            .match_ifindex(index)
            .execute();
        while let Ok(Some(msg)) = stream.try_next().await {
            for attr in &msg.attributes {
                if let AddressAttribute::Address(ip) = attr
                    && !is_link_local(ip)
                {
                    out.push((ip.is_ipv6(), format!("{ip}/{}", msg.header.prefix_len)));
                }
            }
        }
        out.sort_by_key(|(v6, _)| *v6);
        out.dedup();
        out.into_iter().map(|(_, s)| s).collect()
    }

    /// IPv6 router of an interface (default route learned from router advertisements).
    pub async fn ipv6_router(&self, name: &str) -> Option<IpAddr> {
        let index = self.link_index(name).await?;
        let mut stream = self
            .handle
            .route()
            .dump()
            .match_family(rtnetlink::packet_route::AddressFamily::Inet6)
            .match_oif(index)
            .execute();
        while let Ok(Some(route)) = stream.try_next().await {
            if route.header.destination_prefix_length != 0 || route.header.table != 254 {
                continue;
            }
            let mut oif = None;
            let mut gw = None;
            for attr in &route.attributes {
                match attr {
                    RouteAttribute::Gateway(g) => gw = route_ip(g),
                    RouteAttribute::Oif(i) => oif = Some(*i),
                    _ => {}
                }
            }
            if oif == Some(index) && gw.is_some() {
                return gw;
            }
        }
        None
    }

    /// Whether traffic to the internet would leave through `iface`.
    ///
    /// Asks the kernel for the route to a documentation address (RFC 5737 TEST-NET-3,
    /// RFC 3849); nothing is sent, and no network routes those addresses specially, so the
    /// answer is the default route.
    pub async fn default_via(&self, iface: &str, ipv6: bool) -> bool {
        let probe = if ipv6 {
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
        } else {
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))
        };
        self.lookup(probe).await.is_some_and(|r| r.oif == iface)
    }

    pub async fn add_address(&self, name: &str, ip: Ipv4Addr, prefix: u8) -> anyhow::Result<()> {
        let index = self
            .link_index(name)
            .await
            .ok_or_else(|| anyhow::anyhow!("interface {name} does not exist"))?;
        let msg = rtnetlink::AddressMessageBuilder::<Ipv4Addr>::new()
            .ifindex(index)
            .address(ip, prefix)
            .build();
        self.handle.address().replace(msg).execute().await?;
        Ok(())
    }

    /// Remove all addresses of an interface.
    pub async fn flush_addresses(&self, name: &str) {
        self.flush(name, false).await;
    }

    /// Remove the IPv4 addresses only (IPv6 SLAAC addresses stay).
    pub async fn flush_ipv4_addresses(&self, name: &str) {
        self.flush(name, true).await;
    }

    async fn flush(&self, name: &str, ipv4_only: bool) {
        let Some(index) = self.link_index(name).await else { return };
        let mut stream = self
            .handle
            .address()
            .dump()
            .match_ifindex(index)
            .execute();
        let mut msgs = Vec::new();
        while let Ok(Some(msg)) = stream.try_next().await {
            if !ipv4_only || msg.header.family == rtnetlink::packet_route::AddressFamily::Inet {
                msgs.push(msg);
            }
        }
        for msg in msgs {
            let _ = self.handle.address().del(msg).execute().await;
        }
    }

    /// The default route through an interface: gateway and metric (lowest metric first).
    pub async fn default_route_on(&self, name: &str, ipv6: bool) -> Option<(Option<IpAddr>, u32)> {
        use rtnetlink::packet_route::AddressFamily;
        let index = self.link_index(name).await?;
        let family = if ipv6 { AddressFamily::Inet6 } else { AddressFamily::Inet };
        let mut stream = self.handle.route().dump().match_family(family).match_oif(index).execute();
        let mut best: Option<(Option<IpAddr>, u32)> = None;
        while let Ok(Some(route)) = stream.try_next().await {
            if route.header.destination_prefix_length != 0
                || route.header.table != 254
                || route.header.kind != RouteType::Unicast
            {
                continue;
            }
            let (mut gateway, mut oif, mut metric) = (None, None, 0);
            for attr in &route.attributes {
                match attr {
                    RouteAttribute::Gateway(g) => gateway = route_ip(g),
                    RouteAttribute::Oif(i) => oif = Some(*i),
                    RouteAttribute::Priority(p) => metric = *p,
                    _ => {}
                }
            }
            if oif == Some(index) && best.is_none_or(|(_, m)| metric < m) {
                best = Some((gateway, metric));
            }
        }
        best
    }

    /// Routes (IPv4, then IPv6) through an interface, formatted like `ip route`.
    /// IPv6 link-local and multicast routes are left out.
    pub async fn routes_via(&self, name: &str) -> Vec<String> {
        let Some(index) = self.link_index(name).await else { return Vec::new() };
        let mut out = Vec::new();
        for family in [
            rtnetlink::packet_route::AddressFamily::Inet,
            rtnetlink::packet_route::AddressFamily::Inet6,
        ] {
            out.extend(self.routes_via_family(index, family).await);
        }
        out
    }

    async fn routes_via_family(&self, index: u32, family: rtnetlink::packet_route::AddressFamily) -> Vec<String> {
        let mut stream = self
            .handle
            .route()
            .dump()
            .match_family(family)
            .match_oif(index)
            .execute();
        let mut out = Vec::new();
        while let Ok(Some(route)) = stream.try_next().await {
            let mut dest = None;
            let mut gw = None;
            let mut oif = None;
            let mut metric = None;
            for attr in &route.attributes {
                match attr {
                    RouteAttribute::Destination(d) => dest = route_ip(d),
                    RouteAttribute::Gateway(g) => gw = route_ip(g),
                    RouteAttribute::Oif(i) => oif = Some(*i),
                    RouteAttribute::Priority(p) => metric = Some(*p),
                    _ => {}
                }
            }
            if oif != Some(index) || route.header.table != 254 {
                continue;
            }
            if dest.is_some_and(|d| is_link_local(&d) || d.is_multicast()) {
                continue;
            }
            let mut s = match dest {
                Some(d) => format!("{d}/{}", route.header.destination_prefix_length),
                None => "default".to_string(),
            };
            if let Some(g) = gw {
                s.push_str(&format!(" via {g}"));
            }
            if let Some(m) = metric {
                s.push_str(&format!(" metric {m}"));
            }
            out.push(s);
        }
        out
    }
}

fn host_prefix(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

fn route_ip(a: &RouteAddress) -> Option<IpAddr> {
    match a {
        RouteAddress::Inet(ip) => Some(IpAddr::V4(*ip)),
        RouteAddress::Inet6(ip) => Some(IpAddr::V6(*ip)),
        _ => None,
    }
}

fn is_link_local(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
}
