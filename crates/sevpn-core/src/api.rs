//! D-Bus API shared by the daemon and its clients.
//!
//! Structured data is passed as JSON strings, so the API stays simple to call from
//! any language (busctl, Python, shell).

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zbus::DBusError;

/// Error codes; clients translate them, the daemon never sends sentences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    NotFound,
    AlreadyExists,
    InvalidConfig,
    InvalidName,
    InvalidPassword,
    NotAuthorized,
    VpnClient,
    AccountMissing,
    SessionTimeout,
    SessionFailed,
    AuthFailed,
    NoServerRoute,
    ServerResolve,
    Network,
    DhcpTimeout,
    NoDhcpClient,
    Busy,
    ImportFailed,
    ExportFailed,
    AdapterMissing,
    BypassNotAllowed,
    Failed,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::NotFound => "not_found",
            ErrorCode::AlreadyExists => "already_exists",
            ErrorCode::InvalidConfig => "invalid_config",
            ErrorCode::InvalidName => "invalid_name",
            ErrorCode::InvalidPassword => "invalid_password",
            ErrorCode::NotAuthorized => "not_authorized",
            ErrorCode::VpnClient => "vpn_client",
            ErrorCode::AccountMissing => "account_missing",
            ErrorCode::SessionTimeout => "session_timeout",
            ErrorCode::SessionFailed => "session_failed",
            ErrorCode::AuthFailed => "auth_failed",
            ErrorCode::NoServerRoute => "no_server_route",
            ErrorCode::ServerResolve => "server_resolve",
            ErrorCode::Network => "network",
            ErrorCode::DhcpTimeout => "dhcp_timeout",
            ErrorCode::NoDhcpClient => "no_dhcp_client",
            ErrorCode::Busy => "busy",
            ErrorCode::ImportFailed => "import_failed",
            ErrorCode::ExportFailed => "export_failed",
            ErrorCode::AdapterMissing => "adapter_missing",
            ErrorCode::BypassNotAllowed => "bypass_not_allowed",
            ErrorCode::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> ErrorCode {
        serde_json::from_value(serde_json::Value::String(s.to_string())).unwrap_or(ErrorCode::Failed)
    }

    /// Translated, human readable message.
    pub fn message(self, param: &str) -> String {
        let key = format!("error.{}", self.as_str());
        rust_i18n::t!(key.as_str(), param = param).into_owned()
    }
}

/// D-Bus errors (`net.sevpn.Error.<Code>`); the message is the parameter of the code.
#[derive(DBusError, Debug)]
#[zbus(prefix = "net.sevpn.Error")]
pub enum SevpnError {
    #[zbus(error)]
    ZBus(zbus::Error),
    NotFound(String),
    AlreadyExists(String),
    InvalidConfig(String),
    InvalidName(String),
    InvalidPassword(String),
    NotAuthorized(String),
    VpnClient(String),
    AccountMissing(String),
    SessionTimeout(String),
    SessionFailed(String),
    AuthFailed(String),
    NoServerRoute(String),
    ServerResolve(String),
    Network(String),
    DhcpTimeout(String),
    NoDhcpClient(String),
    Busy(String),
    ImportFailed(String),
    ExportFailed(String),
    AdapterMissing(String),
    BypassNotAllowed(String),
    Failed(String),
}

impl SevpnError {
    pub fn new(code: ErrorCode, param: impl Into<String>) -> Self {
        let p = param.into();
        match code {
            ErrorCode::NotFound => SevpnError::NotFound(p),
            ErrorCode::AlreadyExists => SevpnError::AlreadyExists(p),
            ErrorCode::InvalidConfig => SevpnError::InvalidConfig(p),
            ErrorCode::InvalidName => SevpnError::InvalidName(p),
            ErrorCode::InvalidPassword => SevpnError::InvalidPassword(p),
            ErrorCode::NotAuthorized => SevpnError::NotAuthorized(p),
            ErrorCode::VpnClient => SevpnError::VpnClient(p),
            ErrorCode::AccountMissing => SevpnError::AccountMissing(p),
            ErrorCode::SessionTimeout => SevpnError::SessionTimeout(p),
            ErrorCode::SessionFailed => SevpnError::SessionFailed(p),
            ErrorCode::AuthFailed => SevpnError::AuthFailed(p),
            ErrorCode::NoServerRoute => SevpnError::NoServerRoute(p),
            ErrorCode::ServerResolve => SevpnError::ServerResolve(p),
            ErrorCode::Network => SevpnError::Network(p),
            ErrorCode::DhcpTimeout => SevpnError::DhcpTimeout(p),
            ErrorCode::NoDhcpClient => SevpnError::NoDhcpClient(p),
            ErrorCode::Busy => SevpnError::Busy(p),
            ErrorCode::ImportFailed => SevpnError::ImportFailed(p),
            ErrorCode::ExportFailed => SevpnError::ExportFailed(p),
            ErrorCode::AdapterMissing => SevpnError::AdapterMissing(p),
            ErrorCode::BypassNotAllowed => SevpnError::BypassNotAllowed(p),
            ErrorCode::Failed => SevpnError::Failed(p),
        }
    }

    /// Error code and parameter; D-Bus transport errors map to `Failed`.
    pub fn code(&self) -> (ErrorCode, String) {
        use SevpnError::*;
        match self {
            ZBus(e) => (ErrorCode::Failed, e.to_string()),
            NotFound(p) => (ErrorCode::NotFound, p.clone()),
            AlreadyExists(p) => (ErrorCode::AlreadyExists, p.clone()),
            InvalidConfig(p) => (ErrorCode::InvalidConfig, p.clone()),
            InvalidName(p) => (ErrorCode::InvalidName, p.clone()),
            InvalidPassword(p) => (ErrorCode::InvalidPassword, p.clone()),
            NotAuthorized(p) => (ErrorCode::NotAuthorized, p.clone()),
            VpnClient(p) => (ErrorCode::VpnClient, p.clone()),
            AccountMissing(p) => (ErrorCode::AccountMissing, p.clone()),
            SessionTimeout(p) => (ErrorCode::SessionTimeout, p.clone()),
            SessionFailed(p) => (ErrorCode::SessionFailed, p.clone()),
            AuthFailed(p) => (ErrorCode::AuthFailed, p.clone()),
            NoServerRoute(p) => (ErrorCode::NoServerRoute, p.clone()),
            ServerResolve(p) => (ErrorCode::ServerResolve, p.clone()),
            Network(p) => (ErrorCode::Network, p.clone()),
            DhcpTimeout(p) => (ErrorCode::DhcpTimeout, p.clone()),
            NoDhcpClient(p) => (ErrorCode::NoDhcpClient, p.clone()),
            Busy(p) => (ErrorCode::Busy, p.clone()),
            ImportFailed(p) => (ErrorCode::ImportFailed, p.clone()),
            ExportFailed(p) => (ErrorCode::ExportFailed, p.clone()),
            AdapterMissing(p) => (ErrorCode::AdapterMissing, p.clone()),
            BypassNotAllowed(p) => (ErrorCode::BypassNotAllowed, p.clone()),
            Failed(p) => (ErrorCode::Failed, p.clone()),
        }
    }

    /// Translated message for users.
    pub fn localized(&self) -> String {
        if let SevpnError::ZBus(e) = self {
            return ErrorCode::Failed.message(&describe_zbus_error(e));
        }
        let (code, param) = self.code();
        code.message(&param)
    }
}

impl From<crate::config::ConfigError> for SevpnError {
    fn from(e: crate::config::ConfigError) -> Self {
        SevpnError::new(e.code, e.field)
    }
}

fn describe_zbus_error(e: &zbus::Error) -> String {
    let s = e.to_string();
    if s.contains("ServiceUnknown") || s.contains("was not provided by any .service files") {
        rust_i18n::t!("error.daemon_not_running").into_owned()
    } else {
        s
    }
}

/// Connection state as seen by clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnState {
    #[default]
    Disconnected,
    Connecting,
    Configuring,
    Connected,
    Reconnecting,
    Disconnecting,
    Failed,
}

impl ConnState {
    pub fn as_str(self) -> &'static str {
        match self {
            ConnState::Disconnected => "disconnected",
            ConnState::Connecting => "connecting",
            ConnState::Configuring => "configuring",
            ConnState::Connected => "connected",
            ConnState::Reconnecting => "reconnecting",
            ConnState::Disconnecting => "disconnecting",
            ConnState::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> ConnState {
        serde_json::from_value(serde_json::Value::String(s.to_string()))
            .unwrap_or(ConnState::Disconnected)
    }

    /// Busy states (a connect/disconnect is in progress).
    pub fn is_busy(self) -> bool {
        matches!(
            self,
            ConnState::Connecting | ConnState::Configuring | ConnState::Disconnecting
        )
    }

    /// The tunnel is (or is being) used.
    pub fn is_active(self) -> bool {
        !matches!(self, ConnState::Disconnected | ConnState::Failed)
    }

    pub fn label(self) -> String {
        let key = format!("state.{}", self.as_str());
        rust_i18n::t!(key.as_str()).into_owned()
    }
}

/// An error attached to a connection state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorInfo {
    pub code: ErrorCode,
    pub param: String,
}

impl ErrorInfo {
    pub fn message(&self) -> String {
        self.code.message(&self.param)
    }
}

/// Row of `ListConnections`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionSummary {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub hub: String,
    pub username: String,
    pub interface: String,
    pub state: ConnState,
    #[serde(default)]
    pub error: Option<ErrorInfo>,
    /// The VPN is down and the kill switch still blocks traffic; `Disconnect` lifts it.
    #[serde(default)]
    pub killswitch_held: bool,
    /// The connection allows the internet bypass (`allow_bypass`; still not with the kill
    /// switch, see [`Status::killswitch`]).
    #[serde(default)]
    pub bypass_allowed: bool,
    /// The internet bypass is on.
    #[serde(default)]
    pub bypass: bool,
}

/// SoftEther session information (from `AccountStatusGet`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SessionInfo {
    /// Raw "Session Status" text from vpnclient.
    pub status: String,
    pub server: String,
    pub hub: String,
    pub protocol: String,
    pub udp_acceleration: String,
    pub tcp_connections: String,
    pub established_since: String,
    pub bytes_sent: String,
    pub bytes_received: String,
    /// All items as reported by vpncmd.
    pub raw: BTreeMap<String, String>,
}

/// UDP acceleration of a session, from vpnclient's "UDP Acceleration is Active" and
/// "UDP Acceleration is Supported" items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpAcceleration {
    Active,
    /// Client and server allow it; vpnclient is still testing UDP, so TCP is used for now.
    Checking,
    /// Client and server allow it, but UDP to the server does not get through, so TCP is used.
    NotGettingThrough,
    Unsupported,
    /// vpnclient did not say.
    Unknown,
}

/// Seconds after connecting in which "supported but not active" does not yet mean that UDP does
/// not get through: vpnclient uses UDP only after it has worked for a while.
const UDP_CHECK_SECS: u64 = 30;

impl UdpAcceleration {
    /// Translation key of the text for people, `None` when unknown.
    pub fn text_key(self) -> Option<&'static str> {
        match self {
            UdpAcceleration::Active => Some("udp.active"),
            UdpAcceleration::Checking => Some("udp.checking"),
            UdpAcceleration::NotGettingThrough => Some("udp.not_getting_through"),
            UdpAcceleration::Unsupported => Some("udp.unsupported"),
            UdpAcceleration::Unknown => None,
        }
    }
}

impl SessionInfo {
    /// What vpnclient says; [`Status::udp_acceleration_state`] also knows a new connection.
    pub fn udp_acceleration_state(&self) -> UdpAcceleration {
        let yes = |key: &str| self.raw.get(key).map(|v| v.trim().eq_ignore_ascii_case("yes"));
        match (yes("UDP Acceleration is Active"), yes("UDP Acceleration is Supported")) {
            (Some(true), _) => UdpAcceleration::Active,
            (_, Some(true)) => UdpAcceleration::NotGettingThrough,
            (_, Some(false)) => UdpAcceleration::Unsupported,
            _ => UdpAcceleration::Unknown,
        }
    }
}

/// IP configuration of the VPN interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct NetInfo {
    pub backend: String,
    pub addresses: Vec<String>,
    pub gateway: String,
    pub routes: Vec<String>,
    pub dns: Vec<String>,
    pub search: Vec<String>,
}

/// Result of `GetStatus`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Status {
    pub name: String,
    pub state: ConnState,
    pub error: Option<ErrorInfo>,
    pub interface: String,
    /// Unix time when the connection was established.
    pub connected_since: Option<u64>,
    pub session: SessionInfo,
    pub net: NetInfo,
    pub killswitch: bool,
    /// See [`ConnectionSummary::killswitch_held`].
    #[serde(default)]
    pub killswitch_held: bool,
    /// IPv6 outside the VPN is blocked (all traffic through a VPN without IPv6).
    #[serde(default)]
    pub ipv6_leak_blocked: bool,
    /// Internet traffic and DNS go outside the VPN for now; the VPN networks stay.
    #[serde(default)]
    pub bypass: bool,
}

impl Status {
    /// UDP acceleration to show to people.
    pub fn udp_acceleration_state(&self) -> UdpAcceleration {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.udp_acceleration_at(now)
    }

    fn udp_acceleration_at(&self, now: u64) -> UdpAcceleration {
        let new = self.connected_since.is_none_or(|ts| now.saturating_sub(ts) < UDP_CHECK_SECS);
        match self.session.udp_acceleration_state() {
            UdpAcceleration::NotGettingThrough if new => UdpAcceleration::Checking,
            state => state,
        }
    }
}

/// Client side proxy of the daemon.
#[zbus::proxy(
    interface = "net.sevpn.Manager1",
    default_service = "net.sevpn.Manager1",
    default_path = "/net/sevpn/Manager1"
)]
pub trait Manager1 {
    /// JSON array of [`ConnectionSummary`].
    fn list_connections(&self) -> Result<String, SevpnError>;
    /// Connection configuration as TOML.
    fn get_connection(&self, name: &str) -> Result<String, SevpnError>;
    /// Create or replace a connection from TOML.
    fn save_connection(&self, name: &str, toml: &str) -> Result<(), SevpnError>;
    fn delete_connection(&self, name: &str) -> Result<(), SevpnError>;
    /// Import a Windows `.vpn` export; returns the connection name.
    fn import_vpn_file(&self, name: &str, contents: &str) -> Result<String, SevpnError>;
    /// Import a legacy shell configuration (`KEY="value"`); returns the connection name.
    fn import_legacy(&self, name: &str, contents: &str) -> Result<String, SevpnError>;
    /// The SoftEther account as a `.vpn` file, without the password.
    fn export_vpn_file(&self, name: &str) -> Result<String, SevpnError>;
    fn set_password(&self, name: &str, password: &str) -> Result<(), SevpnError>;
    fn connect(&self, name: &str) -> Result<(), SevpnError>;
    fn disconnect(&self, name: &str) -> Result<(), SevpnError>;
    /// Switch the internet bypass of a connected connection on or off.
    fn set_bypass(&self, name: &str, enabled: bool) -> Result<(), SevpnError>;
    /// JSON [`Status`].
    fn get_status(&self, name: &str) -> Result<String, SevpnError>;
    fn get_log(&self, name: &str, lines: u32) -> Result<String, SevpnError>;
    fn diagnose(&self, name: &str) -> Result<String, SevpnError>;

    /// A connection was saved, deleted or imported (its settings, such as `allow_bypass`,
    /// changed without a state change).
    #[zbus(signal)]
    fn connections_changed(&self) -> zbus::Result<()>;

    #[zbus(signal)]
    fn state_changed(
        &self,
        name: String,
        state: String,
        error_code: String,
        error_param: String,
    ) -> zbus::Result<()>;

    #[zbus(property)]
    fn version(&self) -> zbus::Result<String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_is_checked_after_connecting() {
        let state = |active: &str, supported: &str, connected_since, now| {
            let mut st = Status { connected_since, ..Default::default() };
            st.session.raw.insert("UDP Acceleration is Active".into(), active.into());
            st.session.raw.insert("UDP Acceleration is Supported".into(), supported.into());
            st.udp_acceleration_at(now)
        };
        assert_eq!(state("No", "Yes", None, 1000), UdpAcceleration::Checking);
        assert_eq!(state("No", "Yes", Some(1000), 1005), UdpAcceleration::Checking);
        assert_eq!(state("No", "Yes", Some(1000), 1030), UdpAcceleration::NotGettingThrough);
        assert_eq!(state("Yes", "Yes", Some(1000), 1005), UdpAcceleration::Active);
        assert_eq!(state("No", "No", Some(1000), 1005), UdpAcceleration::Unsupported);
    }
}
