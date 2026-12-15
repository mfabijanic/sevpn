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
/// SoftEther error: user authentication failed (wrong password or authentication type).
pub const ERR_AUTH_FAILED: u32 = 9;

/// The last failure the SoftEther client log (`client_log/client_YYYYMMDD.log`) reports for
/// `account` since its latest connection attempt began: the SoftEther error code and the cause.
///
/// `AccountStatusGet` only says "Retrying" while vpnclient tries again; the cause is only in
/// the log, in lines such as
/// `… VPN Connection Setting "office": The connection has been either disconnected or it
/// failed. Cause: User authentication failed. (code 9)`. A new attempt begins with
/// `… Connection processing for VPN Connection Setting "office" has started.`, so failures of
/// earlier attempts are not reported.
pub fn last_failure(log: &str, account: &str) -> Option<(u32, String)> {
    let quoted = format!("\"{account}\"");
    let tagged = format!("{quoted}:");
    let mut failure = None;
    for line in log.lines() {
        let Some(at) = line.find(&quoted) else { continue };
        let Some(rest) = line[at..].strip_prefix(&tagged) else {
            // "Connection processing … has started": a new attempt.
            failure = None;
            continue;
        };
        if let Some(found) = parse_failure(rest) {
            failure = Some(found);
        }
    }
    failure
}

/// `<message> Cause: <cause> (code N)` → (N, cause); the whole message when it has no "Cause:".
fn parse_failure(text: &str) -> Option<(u32, String)> {
    let inner = text.trim_end().strip_suffix(')')?;
    let open = inner.rfind('(')?;
    let code = inner[open + 1..].split_whitespace().last()?.parse().ok()?;
    let message = inner[..open].trim();
    let cause = message.rsplit_once("Cause:").map(|(_, c)| c).unwrap_or(message);
    Some((code, cause.trim().trim_end_matches('.').to_string()))
}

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
    fn udp_acceleration_state() {
        use crate::api::UdpAcceleration;
        let session = |active: &str, supported: &str| {
            let mut items = BTreeMap::new();
            if !active.is_empty() {
                items.insert("UDP Acceleration is Active".to_string(), active.to_string());
            }
            if !supported.is_empty() {
                items.insert("UDP Acceleration is Supported".to_string(), supported.to_string());
            }
            session_info(items).udp_acceleration_state()
        };
        assert_eq!(session("Yes", "Yes"), UdpAcceleration::Active);
        assert_eq!(session("No", "Yes"), UdpAcceleration::NotGettingThrough);
        assert_eq!(session("No", "No"), UdpAcceleration::Unsupported);
        assert_eq!(session("", ""), UdpAcceleration::Unknown);
        assert_eq!(UdpAcceleration::Unknown.text_key(), None);
    }

    const CLIENT_LOG: &str = "\
2026-12-14 08:41:13.233 Connection processing for VPN Connection Setting \"office\" has started.
2026-12-14 08:41:13.233 VPN Connection Setting \"office\": Connection operation starting (this is now 1 times).
2026-12-14 08:41:14.069 VPN Connection Setting \"office\": The connection has been either disconnected or it failed. Cause: User authentication failed. (code 9)
2026-12-14 08:41:29.077 VPN Connection Setting \"office\": Connection operation starting (this is now 2 times).
2026-12-14 08:41:29.169 VPN Connection Setting \"home vpn\": The connection has been either disconnected or it failed. Cause: Connection to the server failed. Check network connection and make sure that address and port number of destination server are correct. (code 1)
";

    #[test]
    fn last_failure_auth() {
        assert_eq!(last_failure(CLIENT_LOG, "office"), Some((ERR_AUTH_FAILED, "User authentication failed".into())));
    }

    #[test]
    fn last_failure_account_with_space() {
        let (code, cause) = last_failure(CLIENT_LOG, "home vpn").unwrap();
        assert_eq!(code, 1);
        assert!(cause.starts_with("Connection to the server failed"));
    }

    #[test]
    fn last_failure_only_for_the_account() {
        assert_eq!(last_failure(CLIENT_LOG, "offi"), None);
        assert_eq!(last_failure(CLIENT_LOG, "other"), None);
    }

    #[test]
    fn last_failure_forgets_earlier_attempts() {
        let log = format!(
            "{CLIENT_LOG}2026-12-14 09:00:00.000 Connection processing for VPN Connection Setting \"office\" has started.\n"
        );
        assert_eq!(last_failure(&log, "office"), None);
        let later = format!(
            "{log}2026-12-14 09:00:01.000 VPN Connection Setting \"office\": The connection has been either disconnected or it failed. Cause: The command has been canceled by user. (code 6)\n"
        );
        assert_eq!(last_failure(&later, "office"), Some((6, "The command has been canceled by user".into())));
    }

    #[test]
    fn failure_without_cause_label() {
        assert_eq!(parse_failure(": Verbindung fehlgeschlagen (Code 9)"), Some((9, ": Verbindung fehlgeschlagen".into())));
        assert_eq!(parse_failure(": Connection operation starting (this is now 2 times)."), None);
    }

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
