//! nftables helpers shared by the kill switch and the IPv6 leak protection.

use std::net::IpAddr;
use std::process::Stdio;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::settings::which;

/// `<prefix>_<connection>` with characters nft accepts in table names.
pub fn table_name(prefix: &str, conn: &str) -> String {
    let safe: String = conn
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("{prefix}_{safe}")
}

pub async fn nft(args: &[&str], input: Option<&str>) -> anyhow::Result<()> {
    let nft = which("nft").ok_or_else(|| anyhow::anyhow!("nft is not installed"))?;
    let mut child = Command::new(nft)
        .args(args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin.write_all(text.as_bytes()).await?;
    }
    let out = child.wait_with_output().await?;
    if out.status.success() {
        Ok(())
    } else {
        anyhow::bail!("nft: {}", String::from_utf8_lossy(&out.stderr).trim())
    }
}

/// A local network reachable outside the VPN through a physical interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNet {
    pub iface: String,
    pub dest: IpAddr,
    pub prefix: u8,
}

impl LocalNet {
    /// Rule that accepts traffic to the network, only through its interface.
    pub fn accept_rule(&self) -> String {
        let family = if self.dest.is_ipv4() { "ip" } else { "ip6" };
        format!(
            "        oifname \"{}\" {family} daddr {}/{} accept\n",
            self.iface, self.dest, self.prefix
        )
    }
}

/// Replace an `inet` table with the given ruleset, in one transaction: there is no
/// moment without the rules when an active table is reloaded.
pub async fn load(table: &str, ruleset: &str) -> anyhow::Result<()> {
    let script = format!("add table inet {table}\ndelete table inet {table}\n{ruleset}");
    nft(&["-f", "-"], Some(&script)).await
}

/// Delete an `inet` table; a missing table is not an error.
pub async fn delete(table: &str) {
    let _ = nft(&["delete", "table", "inet", table], None).await;
}

/// Whether an `inet` table exists.
pub async fn exists(table: &str) -> bool {
    nft(&["list", "table", "inet", table], None).await.is_ok()
}

/// ICMPv6 neighbour/router discovery: needed to reach anything over IPv6 on a link.
pub const ICMPV6_ND: &str =
    "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept";
