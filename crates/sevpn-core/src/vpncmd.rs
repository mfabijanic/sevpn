//! Parsing of `vpncmd /CSV` output.
//!
//! With `/CSV` vpncmd prints every result table as CSV: a header row followed by data rows.
//! Item/value tables (e.g. `AccountStatusGet`) have the header `Item,Value`. Any non-CSV
//! lines (banner, "The command completed successfully.") are skipped.

use std::collections::BTreeMap;

use crate::api::SessionInfo;

/// A parsed table: header names and rows.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Table {
    pub header: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl Table {
    /// Rows as maps keyed by header name.
    pub fn records(&self) -> Vec<BTreeMap<String, String>> {
        self.rows
            .iter()
            .map(|row| {
                self.header
                    .iter()
                    .cloned()
                    .zip(row.iter().cloned())
                    .collect()
            })
            .collect()
    }

    /// Item/value table as a map.
    /// Key/value rows. A row with an empty key continues the previous value.
    pub fn items(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut last: Option<String> = None;
        for r in self.rows.iter().filter(|r| r.len() >= 2) {
            let (key, value) = (r[0].trim(), r[1].trim());
            if key.is_empty() {
                if let Some(v) = last.as_ref().and_then(|k| out.get_mut(k))
                    && !value.is_empty()
                {
                    let v: &mut String = v;
                    v.push_str(" / ");
                    v.push_str(value);
                }
                continue;
            }
            out.insert(key.to_string(), value.to_string());
            last = Some(key.to_string());
        }
        out
    }
}

fn parse_line(line: &str) -> Option<Vec<String>> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(line.as_bytes());
    let rec = rdr.records().next()?.ok()?;
    Some(rec.iter().map(|s| s.to_string()).collect())
}

/// Parse all CSV tables in vpncmd output.
///
/// A table starts at a line with at least two fields; the following lines with the same
/// number of fields are its rows.
pub fn parse_tables(output: &str) -> Vec<Table> {
    let mut tables = Vec::new();
    let mut current: Option<Table> = None;

    for line in output.lines() {
        let line = line.trim_end_matches('\r');
        let fields = if line.contains(',') { parse_line(line) } else { None };

        match (fields, current.as_mut()) {
            (Some(f), Some(t)) if f.len() == t.header.len() => t.rows.push(f),
            (Some(f), _) if f.len() >= 2 => {
                if let Some(t) = current.take() {
                    tables.push(t);
                }
                current = Some(Table { header: f, rows: Vec::new() });
            }
            _ => {
                if let Some(t) = current.take() {
                    tables.push(t);
                }
            }
        }
    }
    if let Some(t) = current {
        tables.push(t);
    }
    tables
}

/// First item/value table in the output.
pub fn parse_items(output: &str) -> BTreeMap<String, String> {
    parse_tables(output)
        .into_iter()
        .find(|t| t.header.len() == 2)
        .map(|t| t.items())
        .unwrap_or_default()
}

/// First multi-column table in the output, as records.
pub fn parse_records(output: &str) -> Vec<BTreeMap<String, String>> {
    parse_tables(output)
        .into_iter()
        .next()
        .map(|t| t.records())
        .unwrap_or_default()
}

/// Session status value meaning the VPN session is established.
pub fn is_established(session_status: &str) -> bool {
    session_status.contains("Connection Completed") || session_status.contains("Session Established")
}

fn first<'a>(items: &'a BTreeMap<String, String>, keys: &[&str]) -> &'a str {
    keys.iter()
        .find_map(|k| items.get(*k))
        .map(|s| s.as_str())
        .unwrap_or("")
}

/// Build [`SessionInfo`] from `AccountStatusGet` items.
pub fn session_info(items: BTreeMap<String, String>) -> SessionInfo {
    SessionInfo {
        status: first(&items, &["Session Status"]).to_string(),
        server: first(&items, &["Server Name"]).to_string(),
        hub: first(&items, &["Virtual Hub Name"]).to_string(),
        protocol: first(&items, &["Physical Underlay Protocol", "Underlay Protocol", "VPN Session Protocol"])
            .split(" / ")
            .next()
            .unwrap_or_default()
            .to_string(),
        udp_acceleration: first(&items, &["UDP Acceleration is Active", "UDP Acceleration is Supported"])
            .to_string(),
        tcp_connections: first(&items, &["Number of TCP Connections"]).to_string(),
        established_since: first(
            &items,
            &["Current Session has been Established since", "First Session has been Established since"],
        )
        .to_string(),
        bytes_sent: first(&items, &["Outgoing Data Size"]).to_string(),
        bytes_received: first(&items, &["Incoming Data Size"]).to_string(),
        raw: items,
    }
}

/// Quote a vpncmd argument for batch (`/IN:`) files.
pub fn quote_arg(s: &str) -> String {
    format!("\"{s}\"")
}

/// Escape a file path given to vpncmd as an unnamed argument.
///
/// vpncmd takes an argument that starts with a single `/` for a parameter name (like `/HUB:`)
/// and rejects it; a doubled `/` makes it a plain value.
pub fn path_arg(path: &str) -> String {
    if path.starts_with('/') {
        format!("/{path}")
    } else {
        path.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_path_is_not_a_parameter() {
        assert_eq!(path_arg("/run/sevpn/a.vpn"), "//run/sevpn/a.vpn");
        assert_eq!(path_arg("a.vpn"), "a.vpn");
    }

    const STATUS: &str = "vpncmd command - SoftEther VPN Command Line Management Utility\n\
        Item,Value\n\
        VPN Connection Setting Name,example\n\
        Session Status,Connection Completed (Session Established)\n\
        Server Name,vpn.example.com\n\
        Port Number,TCP Port 443\n\
        Physical Underlay Protocol,Standard TCP/IP (IPv4)\n\
        ,IPv4 UDPAccel_Ver=2 UDPAccel_MSS=1309\n\
        \"Outgoing Data Size\",\"1,234 bytes\"\n\
        \n\
        The command completed successfully.\n";

    const LIST: &str = "VPN Connection Setting Name,Status,VPN Server Hostname,Virtual Hub,Virtual Network Adapter Name\n\
        example,Offline,vpn.example.com:443 (Direct TCP/IP Connection),HUB,example\n\
        other,Connected,vpn2.example.com:443 (Direct TCP/IP Connection),HUB2,other\n";

    #[test]
    fn items() {
        let items = parse_items(STATUS);
        assert_eq!(items["Session Status"], "Connection Completed (Session Established)");
        assert_eq!(items["Outgoing Data Size"], "1,234 bytes");
        assert!(is_established(&items["Session Status"]));
        let info = session_info(items);
        assert_eq!(info.server, "vpn.example.com");
        assert_eq!(info.bytes_sent, "1,234 bytes");
        assert_eq!(info.protocol, "Standard TCP/IP (IPv4)");
        assert_eq!(
            info.raw["Physical Underlay Protocol"],
            "Standard TCP/IP (IPv4) / IPv4 UDPAccel_Ver=2 UDPAccel_MSS=1309"
        );
        assert!(!info.raw.contains_key(""));
    }

    #[test]
    fn records() {
        let recs = parse_records(LIST);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[1]["VPN Connection Setting Name"], "other");
        assert_eq!(recs[0]["Virtual Network Adapter Name"], "example");
    }

    #[test]
    fn empty_and_errors() {
        assert!(parse_items("Error occurred. (Error code: 37)\n").is_empty());
        assert!(parse_records("").is_empty());
    }
}
