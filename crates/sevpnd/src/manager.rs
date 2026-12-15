//! Connection manager: configuration, connect/disconnect flow, monitoring.

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sevpn_core::api::{
    ConnState, ConnectionSummary, ErrorCode, ErrorInfo, NetInfo, SessionInfo, SevpnError, Status,
};
use sevpn_core::config::{AuthType, Connection, RouteMode, network_address, parse_cidr, valid_connection_name};
use sevpn_core::{import, vpncmd};
use tokio::task::AbortHandle;
use tracing::{error, info, warn};
use zbus::object_server::SignalEmitter;

use crate::netlink::{Netlink, RouteInfo, TrackedRoute};
use crate::nm::{NmBackend, NmState};
use crate::script::{ScriptBackend, ScriptState};
use crate::settings::{NetworkBackend, Settings};
use crate::softether::{ERR_ACCOUNT_INACTIVE, VpnClient};
use crate::nft::LocalNet;
use crate::{killswitch, leak, service};

pub enum Backend {
    Nm(NmBackend),
    Script(ScriptBackend),
}

/// What a connection changed on the system; persisted for crash recovery.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Persisted {
    pub interface: String,
    pub account: String,
    pub server_ips: Vec<IpAddr>,
    pub host_routes: Vec<TrackedRoute>,
    pub nm: Option<NmState>,
    pub script: Option<ScriptState>,
    pub killswitch: bool,
    /// The VPN dropped and the kill switch still blocks traffic.
    #[serde(default)]
    pub killswitch_held: bool,
    /// IPv6 leak protection table loaded.
    #[serde(default)]
    pub ipv6_leak: bool,
    /// Routes to local networks outside the VPN.
    #[serde(default)]
    pub local_routes: Vec<TrackedRoute>,
    /// Local networks let through by the kill switch and the IPv6 leak protection.
    #[serde(default)]
    pub local_nets: Vec<LocalNet>,
    /// Internet bypass: the network configuration is `Connection::bypassed()`.
    #[serde(default)]
    pub bypass: bool,
    /// Halves of the address space (0.0.0.0/1 and 128.0.0.0/1, ::/1 and 8000::/1) through the
    /// VPN while NetworkManager penalizes the VPN default route, see `update_default_pins`.
    #[serde(default)]
    pub pinned_routes: Vec<TrackedRoute>,
    pub connected_since: Option<u64>,
}

impl Persisted {
    /// Whether the kill switch must keep blocking when the VPN goes down without the user
    /// asking for it: it was up before. A first connect that fails blocks nothing.
    fn keeps_killswitch(&self) -> bool {
        self.killswitch && (self.killswitch_held || self.connected_since.is_some())
    }

    /// What is left when only the kill switch stays.
    fn held(&self) -> Persisted {
        Persisted {
            interface: self.interface.clone(),
            account: self.account.clone(),
            server_ips: self.server_ips.clone(),
            killswitch: true,
            killswitch_held: true,
            local_nets: self.local_nets.clone(),
            ..Default::default()
        }
    }
}

#[derive(Default)]
struct Runtime {
    state: ConnState,
    error: Option<ErrorInfo>,
    persisted: Persisted,
    session: SessionInfo,
    task: Option<AbortHandle>,
}

pub struct Manager {
    pub settings: Settings,
    /// The SoftEther VPN Client, once found; looked for again while it is not (see `vpn()`).
    vpn: OnceLock<VpnClient>,
    vpn_scanned: Mutex<Option<Instant>>,
    netlink: Netlink,
    backend: Backend,
    runtimes: Mutex<HashMap<String, Runtime>>,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    emitter: OnceLock<SignalEmitter<'static>>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Addresses of local networks: RFC 1918 and IPv6 ULA (fc00::/7).
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

fn err(code: ErrorCode, param: impl Into<String>) -> SevpnError {
    SevpnError::new(code, param)
}

/// How often a missing SoftEther VPN Client is looked for again.
const VPNCLIENT_RESCAN: Duration = Duration::from_secs(5);

/// Whether to look for the client again: never looked, or the last look is old enough.
fn rescan_due(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|t| now.saturating_duration_since(t) >= VPNCLIENT_RESCAN)
}

impl Manager {
    pub async fn new(settings: Settings, bus: zbus::Connection) -> anyhow::Result<Arc<Manager>> {
        std::fs::create_dir_all(&settings.state_dir)?;
        std::fs::create_dir_all(&settings.connections_dir)?;
        set_mode(&settings.state_dir, 0o700);
        set_mode(&settings.connections_dir, 0o700);

        let vpn = OnceLock::new();
        if let Some(paths) = settings.find_vpnclient() {
            info!("SoftEther VPN Client: {} (vpncmd {})", paths.home.display(), paths.vpncmd.display());
            let _ = vpn.set(VpnClient::new(paths, settings.vpncmd_host.clone(), settings.state_dir.clone()));
        } else {
            warn!(
                "SoftEther VPN Client (vpnclient + vpncmd) not found; looking again when it is needed \
                 (install it, or set vpnclient_dir in daemon.toml)"
            );
        }

        let netlink = Netlink::new()?;
        let nm = match settings.network_backend {
            NetworkBackend::Script => None,
            _ => NmBackend::detect(&bus, settings.nm_connection_type).await,
        };
        let backend = match (nm, settings.network_backend) {
            (Some(nm), _) => Backend::Nm(nm),
            (None, NetworkBackend::NetworkManager) => {
                anyhow::bail!("network_backend = networkmanager, but NetworkManager is not running")
            }
            (None, _) => {
                let dhclient = settings.find_dhcp_client();
                info!(
                    "Using built-in network backend (DHCP client: {})",
                    dhclient.as_ref().map(|p| p.display().to_string()).unwrap_or("none".into())
                );
                Backend::Script(ScriptBackend {
                    state_dir: settings.state_dir.clone(),
                    dhclient,
                    netlink: netlink.clone(),
                    bus: bus.clone(),
                })
            }
        };

        Ok(Arc::new(Manager {
            settings,
            vpn,
            vpn_scanned: Mutex::new(Some(Instant::now())),
            netlink,
            backend,
            runtimes: Mutex::new(HashMap::new()),
            locks: Mutex::new(HashMap::new()),
            emitter: OnceLock::new(),
        }))
    }

    pub fn set_emitter(&self, emitter: SignalEmitter<'static>) {
        let _ = self.emitter.set(emitter);
    }

    /// The SoftEther VPN Client. A client installed after sevpnd started (for example by a
    /// setup that installs sevpn first, which D-Bus activation starts at once) is found here,
    /// looking again at most every few seconds.
    fn vpn(&self) -> Result<&VpnClient, SevpnError> {
        if let Some(vpn) = self.vpn.get() {
            return Ok(vpn);
        }
        let not_found = || err(ErrorCode::VpnClient, "vpnclient not found");
        {
            let mut scanned = self.vpn_scanned.lock().unwrap();
            let now = Instant::now();
            if !rescan_due(*scanned, now) {
                return self.vpn.get().ok_or_else(not_found);
            }
            *scanned = Some(now);
        }
        if let Some(paths) = self.settings.find_vpnclient() {
            let client = VpnClient::new(paths, self.settings.vpncmd_host.clone(), self.settings.state_dir.clone());
            if self.vpn.set(client).is_ok()
                && let Some(vpn) = self.vpn.get()
            {
                info!("SoftEther VPN Client found: {} (vpncmd {})", vpn.home().display(), vpn.vpncmd().display());
            }
        }
        self.vpn.get().ok_or_else(not_found)
    }

    // ------------------------------------------------------------------
    // Configuration
    // ------------------------------------------------------------------

    fn config_path(&self, name: &str) -> PathBuf {
        self.settings.connections_dir.join(format!("{name}.toml"))
    }

    fn state_path(&self, name: &str) -> PathBuf {
        self.settings.state_dir.join(format!("{name}.json"))
    }

    fn check_name(name: &str) -> Result<(), SevpnError> {
        if valid_connection_name(name) {
            Ok(())
        } else {
            Err(err(ErrorCode::InvalidName, name))
        }
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.settings.connections_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                (p.extension()? == "toml").then(|| p.file_stem()?.to_str().map(String::from))?
            })
            .filter(|n| valid_connection_name(n))
            .collect();
        names.sort();
        names
    }

    pub fn load(&self, name: &str) -> Result<Connection, SevpnError> {
        Self::check_name(name)?;
        let text = std::fs::read_to_string(self.config_path(name))
            .map_err(|_| err(ErrorCode::NotFound, name))?;
        Ok(Connection::from_toml(&text)?)
    }

    pub fn load_text(&self, name: &str) -> Result<String, SevpnError> {
        self.load(name)?;
        std::fs::read_to_string(self.config_path(name)).map_err(|_| err(ErrorCode::NotFound, name))
    }

    pub fn save(&self, name: &str, conn: &Connection) -> Result<(), SevpnError> {
        Self::check_name(name)?;
        conn.validate()?;
        // NIC names must be unique among connections.
        for other in self.names() {
            if other != name
                && let Ok(o) = self.load(&other)
                && o.nic.eq_ignore_ascii_case(&conn.nic)
            {
                return Err(err(ErrorCode::InvalidConfig, format!("nic ({other})")));
            }
        }
        let path = self.config_path(name);
        let tmp = path.with_extension("toml.tmp");
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(conn.to_toml().as_bytes())?;
            std::fs::rename(&tmp, &path)
        };
        write().map_err(|e| err(ErrorCode::Failed, e.to_string()))?;
        info!("Saved connection {name}");
        Ok(())
    }

    pub fn save_text(&self, name: &str, text: &str) -> Result<(), SevpnError> {
        let conn = Connection::from_toml(text)?;
        self.save(name, &conn)
    }

    pub async fn delete(self: &Arc<Self>, name: &str) -> Result<(), SevpnError> {
        let conn = self.load(name)?;
        self.disconnect(name).await?;
        if let Ok(vpn) = self.vpn()
            && vpn.ensure_running().await.is_ok()
        {
            let _ = vpn.delete_account(conn.account_name(name)).await;
        }
        let _ = std::fs::remove_file(self.config_path(name));
        self.runtimes.lock().unwrap().remove(name);
        info!("Deleted connection {name}");
        Ok(())
    }

    fn unique_name(&self, wanted: &str) -> Result<String, SevpnError> {
        let base: String = wanted
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_lowercase();
        let base = if base.is_empty() { "vpn".to_string() } else { base };
        Self::check_name(&base)?;
        if !self.config_path(&base).exists() {
            return Ok(base);
        }
        Err(err(ErrorCode::AlreadyExists, base))
    }

    fn unique_nic(&self, wanted: &str) -> String {
        let used: Vec<String> = self
            .names()
            .iter()
            .filter_map(|n| self.load(n).ok())
            .map(|c| c.nic.to_lowercase())
            .collect();
        let base = import::sanitize_nic(wanted);
        if !used.contains(&base) {
            return base;
        }
        (2..100)
            .map(|i| {
                let suffix = i.to_string();
                format!("{}{}", &base[..base.len().min(11 - suffix.len())], suffix)
            })
            .find(|n| !used.contains(n))
            .unwrap_or(base)
    }

    /// Import a SoftEther `.vpn` file; all settings of the file are kept in the SoftEther account.
    pub async fn import_vpn(&self, name: &str, contents: &str) -> Result<String, SevpnError> {
        let parsed = import::parse_vpn_file(contents);
        if parsed.hostname.is_empty() || parsed.hub.is_empty() {
            return Err(err(ErrorCode::ImportFailed, "not a SoftEther .vpn file"));
        }
        let wanted = if name.is_empty() { &parsed.account_name } else { name };
        let name = self.unique_name(wanted)?;
        let nic = self.unique_nic(if parsed.device_name.is_empty() { &name } else { &parsed.device_name });

        let vpn = self.vpn()?;
        vpn.ensure_running().await?;
        if vpn.account_exists(&name).await? {
            return Err(err(ErrorCode::AlreadyExists, name));
        }
        vpn.ensure_nic(&nic).await?;

        let path = self.settings.state_dir.join(format!("import-{}.vpn", std::process::id()));
        let rewritten = import::rewrite_vpn_names(contents, &name, &nic);
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, rewritten.as_bytes()))
            .map_err(|e| err(ErrorCode::ImportFailed, e.to_string()))?;
        let res = vpn.import(&path).await;
        let _ = std::fs::remove_file(&path);
        res.map_err(|e| err(ErrorCode::ImportFailed, e.message))?;

        let mut conn = import::from_vpn_file(&parsed, &name);
        conn.nic = nic;
        if conn.username.is_empty() {
            conn.username = "user".into();
        }
        self.save(&name, &conn)?;
        info!("Imported {name} from .vpn file");
        Ok(name)
    }

    pub fn import_legacy(&self, name: &str, contents: &str) -> Result<String, SevpnError> {
        let mut conn = import::from_legacy(contents)?;
        let wanted = if name.is_empty() { conn.account_name("vpn").to_string() } else { name.to_string() };
        let name = self.unique_name(&wanted)?;
        // A SoftEther account belongs to one connection (an export imported next to its original).
        let taken = self
            .names()
            .iter()
            .filter_map(|n| self.load(n).ok().map(|c| c.account_name(n).to_string()))
            .any(|a| a == conn.account);
        if conn.account.is_empty() || taken {
            conn.account = name.clone();
        }
        conn.nic = self.unique_nic(&conn.nic);
        self.save(&name, &conn)?;
        Ok(name)
    }

    /// The SoftEther account of a connection as a `.vpn` file, without saved passwords.
    pub async fn export_vpn(&self, name: &str) -> Result<String, SevpnError> {
        let conn = self.load(name)?;
        // The account may not exist yet (legacy import) or may differ from the configuration.
        self.sync_account(name, &conn, &conn.server).await?;

        let path = self.settings.state_dir.join(format!("export-{}.vpn", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let res = self.vpn()?.export(conn.account_name(name), &path).await;
        let text = res
            .map_err(|e| err(ErrorCode::ExportFailed, e.message))
            .and_then(|()| std::fs::read(&path).map_err(|e| err(ErrorCode::ExportFailed, e.to_string())));
        let _ = std::fs::remove_file(&path);
        let text = String::from_utf8_lossy(&text?).trim_start_matches('\u{feff}').to_string();
        info!("Exported {name} as .vpn file");
        Ok(import::strip_vpn_secrets(&text))
    }

    /// `server`: the host name of the configuration, or an address of it.
    async fn sync_account(&self, name: &str, conn: &Connection, server: &str) -> Result<(), SevpnError> {
        let vpn = self.vpn()?;
        vpn.ensure_running().await?;
        vpn.sync_account(
            conn.account_name(name),
            server,
            conn.port,
            &conn.hub,
            &conn.username,
            &conn.nic,
            conn.retry_count,
            conn.retry_interval,
        )
        .await?;
        Ok(())
    }

    pub async fn set_password(&self, name: &str, password: &str) -> Result<(), SevpnError> {
        if password.contains(['"', '\n', '\r']) {
            return Err(err(ErrorCode::InvalidPassword, ""));
        }
        let conn = self.load(name)?;
        self.sync_account(name, &conn, &conn.server).await?;
        let vpn = self.vpn()?;
        if let Some(was) = vpn.auth_type(conn.account_name(name)).await
            && AuthType::from_account_get(&was).is_some_and(|t| t != conn.auth_type)
        {
            warn!("{name}: vpnclient had {was}; the configuration sets auth_type = {}", conn.auth_type.as_str());
        }
        vpn
            .set_password(conn.account_name(name), password, conn.auth_type.as_vpncmd())
            .await?;
        info!("Password set for {name}");
        Ok(())
    }

    // ------------------------------------------------------------------
    // State
    // ------------------------------------------------------------------

    fn lock_for(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .lock()
            .unwrap()
            .entry(name.to_string())
            .or_default()
            .clone()
    }

    fn state_of(&self, name: &str) -> ConnState {
        self.runtimes
            .lock()
            .unwrap()
            .get(name)
            .map(|r| r.state)
            .unwrap_or_default()
    }

    async fn set_state(&self, name: &str, state: ConnState, error: Option<ErrorInfo>) {
        let changed = {
            let mut rt = self.runtimes.lock().unwrap();
            let r = rt.entry(name.to_string()).or_default();
            let changed = r.state != state || r.error != error;
            r.state = state;
            r.error = error.clone();
            changed
        };
        if changed {
            match &error {
                Some(e) => warn!("{name}: {} ({:?}: {})", state.as_str(), e.code, e.param),
                None => info!("{name}: {}", state.as_str()),
            }
            self.emit(name).await;
        }
    }

    /// Send `ConnectionsChanged`: a connection was saved, deleted or imported.
    pub async fn connections_changed(&self) {
        let Some(em) = self.emitter.get() else { return };
        let _ = service::Service::connections_changed(em).await;
    }

    /// Send `StateChanged` with the current state, so clients refresh.
    async fn emit(&self, name: &str) {
        let Some(em) = self.emitter.get() else { return };
        let (state, error) = {
            let rt = self.runtimes.lock().unwrap();
            rt.get(name).map(|r| (r.state, r.error.clone())).unwrap_or_default()
        };
        let (code, param) = error
            .map(|e| (e.code.as_str().to_string(), e.param))
            .unwrap_or_default();
        let _ = service::Service::state_changed(em, name, state.as_str(), &code, &param).await;
    }

    /// The configuration the network backend applies: with the internet bypass on, the one
    /// without the VPN default route and DNS.
    fn effective(&self, name: &str, conn: &Connection) -> Connection {
        if self.persisted(name).bypass { conn.bypassed() } else { conn.clone() }
    }

    fn with_persisted<R>(&self, name: &str, f: impl FnOnce(&mut Persisted) -> R) -> R {
        let mut rt = self.runtimes.lock().unwrap();
        let r = rt.entry(name.to_string()).or_default();
        let res = f(&mut r.persisted);
        let data = serde_json::to_vec_pretty(&r.persisted).unwrap_or_default();
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(self.state_path(name))
            .and_then(|mut file| std::io::Write::write_all(&mut file, &data));
        res
    }

    fn persisted(&self, name: &str) -> Persisted {
        self.runtimes
            .lock()
            .unwrap()
            .get(name)
            .map(|r| r.persisted.clone())
            .unwrap_or_default()
    }

    // ------------------------------------------------------------------
    // Connect / disconnect
    // ------------------------------------------------------------------

    pub async fn connect(self: &Arc<Self>, name: &str) -> Result<(), SevpnError> {
        let conn = self.load(name)?;
        conn.validate()?;
        let state = self.state_of(name);
        if state.is_busy() {
            return Err(err(ErrorCode::Busy, name));
        }
        if matches!(state, ConnState::Connected | ConnState::Reconnecting) {
            return Ok(());
        }
        self.set_state(name, ConnState::Connecting, None).await;

        let me = self.clone();
        let name_owned = name.to_string();
        let handle = tokio::spawn(async move {
            let lock = me.lock_for(&name_owned);
            let _guard = lock.lock().await;
            match me.do_connect(&name_owned, &conn).await {
                Ok(()) => {
                    me.with_persisted(&name_owned, |p| {
                        p.connected_since = Some(now());
                        p.killswitch_held = false;
                    });
                    me.set_state(&name_owned, ConnState::Connected, None).await;
                }
                Err(e) => {
                    let (code, param) = e.code();
                    error!("{name_owned}: connect failed: {code:?} {param}");
                    me.dropped(&name_owned, &conn).await;
                    me.set_state(&name_owned, ConnState::Failed, Some(ErrorInfo { code, param })).await;
                }
            }
            if let Some(r) = me.runtimes.lock().unwrap().get_mut(&name_owned) {
                r.task = None;
            }
        });
        if let Some(r) = self.runtimes.lock().unwrap().get_mut(name) {
            r.task = Some(handle.abort_handle());
        }
        Ok(())
    }

    async fn do_connect(&self, name: &str, conn: &Connection) -> Result<(), SevpnError> {
        let account = conn.account_name(name).to_string();
        let iface = conn.interface();
        let vpn = self.vpn()?;

        // 1. VPN server addresses and host routes through the physical gateway.
        // IPv4 and IPv6 (A and AAAA): vpnclient may use either.
        let previous = self.persisted(name);
        let mut resolved: Vec<IpAddr> = Vec::new();
        if let Ok(ip) = conn.server_ip.parse::<IpAddr>() {
            resolved.push(ip);
        }
        // A held kill switch blocks DNS too: do not wait long, use the known addresses.
        let wait = Duration::from_secs(if previous.killswitch_held { 5 } else { 60 });
        let lookup = tokio::net::lookup_host((conn.server.as_str(), conn.port));
        if let Ok(Ok(addrs)) = tokio::time::timeout(wait, lookup).await {
            for a in addrs {
                let ip = a.ip().to_canonical();
                if !resolved.contains(&ip) {
                    resolved.push(ip);
                }
            }
        }
        if resolved.is_empty() && previous.killswitch_held {
            resolved = previous.server_ips.clone();
        }
        if resolved.is_empty() {
            return Err(err(ErrorCode::ServerResolve, &conn.server));
        }

        // Host routes through the current (physical) route of each address. An address
        // family without a route (e.g. no IPv6 here) is skipped.
        let mut host_routes = Vec::new();
        let mut server_ips = Vec::new();
        let mut last_problem = String::new();
        for ip in &resolved {
            match self.netlink.lookup(*ip).await {
                Some(route) if route.oif.starts_with("vpn_") => {
                    last_problem = format!("{ip} (via {})", route.oif);
                    warn!("{name}: server address {last_problem}");
                }
                Some(route) => {
                    info!(
                        "{name}: server {ip} via {} dev {}",
                        route.gateway.map(|g| g.to_string()).unwrap_or("-".into()),
                        route.oif
                    );
                    server_ips.push(*ip);
                    host_routes.push(TrackedRoute {
                        dest: *ip,
                        prefix: if ip.is_ipv4() { 32 } else { 128 },
                        gateway: route.gateway,
                        oif: route.oif,
                        metric: None,
                    });
                }
                None => {
                    info!("{name}: no route to server address {ip}, skipped");
                    if last_problem.is_empty() {
                        last_problem = ip.to_string();
                    }
                }
            }
        }
        if server_ips.is_empty() {
            return Err(err(ErrorCode::NoServerRoute, last_problem));
        }
        self.with_persisted(name, |p| {
            p.interface = iface.clone();
            p.account = account.clone();
            p.server_ips = server_ips.clone();
        });
        for r in host_routes {
            self.netlink
                .replace_route(&r)
                .await
                .map_err(|e| err(ErrorCode::Network, e.to_string()))?;
            self.with_persisted(name, |p| p.host_routes.push(r));
        }

        // 2. SoftEther account in line with the configuration. With the kill switch vpnclient
        // cannot resolve the host name, so it gets an address.
        let server = account_server(conn, &server_ips);
        self.sync_account(name, conn, &server).await?;
        if let Ok(vpn) = self.vpn()
            && let Some(in_client) = vpn.auth_type(conn.account_name(name)).await
            && AuthType::from_account_get(&in_client).is_some_and(|t| t != conn.auth_type)
        {
            // Set by hand in vpncmd: the next password from sevpn switches it back.
            warn!(
                "{name}: vpnclient uses {in_client} but auth_type = {} in the configuration; \
                 setting the password from sevpn will switch it",
                conn.auth_type.as_str()
            );
        }

        // 3. Kill switch.
        let local_nets = self.local_nets(conn).await;
        self.with_persisted(name, |p| p.local_nets = local_nets.clone());
        if conn.killswitch {
            killswitch::enable(name, &iface, &server_ips, conn.port, &local_nets)
                .await
                .map_err(|e| err(ErrorCode::Network, e.to_string()))?;
            self.with_persisted(name, |p| p.killswitch = true);
        } else if previous.killswitch {
            // Switched off in the configuration while it was holding.
            killswitch::disable(name).await;
            self.with_persisted(name, |p| {
                p.killswitch = false;
                p.killswitch_held = false;
            });
        }

        // 4. The virtual adapter, before trying a session that could not carry traffic.
        self.ensure_link(name, conn, true).await?;

        // 5. SoftEther session.
        let established = |items: &std::collections::BTreeMap<String, String>| {
            items.get("Session Status").map(|s| vpncmd::is_established(s)).unwrap_or(false)
        };
        // vpnclient reports why an attempt failed only in its log (the status says
        // "Retrying"): read what it writes from here on.
        let mark = vpn.log_mark();
        let already = vpn.status(&account).await.map(|i| established(&i)).unwrap_or(false);
        if !already {
            info!("{name}: connecting account {account}");
            vpn.connect(&account).await?;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(conn.connect_timeout));
        let mut last = String::new();
        let mut failure: Option<String> = None;
        loop {
            match vpn.status(&account).await {
                Ok(items) => {
                    last = items.get("Session Status").cloned().unwrap_or_default();
                    if established(&items) {
                        self.update_session(name, items);
                        break;
                    }
                    if let Some((code, cause)) = vpn.last_failure(Some(&mark), &account) {
                        if code == vpncmd::ERR_AUTH_FAILED {
                            // Trying again cannot help, and repeated failures can lock the account.
                            warn!("{name}: {cause} (code {code})");
                            let _ = vpn.disconnect(&account).await;
                            return Err(err(ErrorCode::AuthFailed, conn.username.clone()));
                        }
                        failure = Some(format!("{cause} (code {code})"));
                    }
                }
                Err(e) if e.code == ERR_ACCOUNT_INACTIVE => {
                    let cause = vpn.last_failure(Some(&mark), &account);
                    if let Some((vpncmd::ERR_AUTH_FAILED, _)) = cause {
                        return Err(err(ErrorCode::AuthFailed, conn.username.clone()));
                    }
                    let param = cause
                        .map(|(code, cause)| format!("{cause} (code {code})"))
                        .or(failure)
                        .unwrap_or(if last.is_empty() { e.message } else { last });
                    return Err(err(ErrorCode::SessionFailed, param));
                }
                Err(e) => return Err(e.into()),
            }
            if tokio::time::Instant::now() > deadline {
                let _ = vpn.disconnect(&account).await;
                return Err(err(ErrorCode::SessionTimeout, failure.unwrap_or(last)));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        info!("{name}: VPN session established");

        // 6. The tap device must still exist; vpnclient is not restarted now, the session is up.
        if !self.wait_link(&iface, 5).await {
            self.ensure_link(name, conn, false).await?;
        }

        // 7. IP configuration.
        self.set_state(name, ConnState::Configuring, None).await;
        self.backend_up(name, conn, &iface).await?;

        // 8. Local networks outside the VPN, IPv6 leak protection.
        self.update_default_pins(name, conn, &iface).await;
        self.update_local_access(name, conn, &iface).await;
        self.update_leak_protection(name, conn, &iface).await;
        Ok(())
    }

    /// Local networks allowed outside the VPN, with the physical interface of each: the
    /// configured ones and the directly connected private ones.
    async fn local_nets(&self, conn: &Connection) -> Vec<LocalNet> {
        let mut nets: Vec<LocalNet> = Vec::new();
        if !conn.allow_lan {
            return nets;
        }
        for ipv6 in [false, true] {
            let Some(phys) = self.netlink.physical_default(ipv6).await else { continue };
            for addr in self.netlink.addresses(&phys.oif).await {
                if let Some((ip, prefix)) = parse_cidr(&addr)
                    && is_private(ip)
                {
                    nets.push(LocalNet { iface: phys.oif.clone(), dest: network_address(ip, prefix), prefix });
                }
            }
        }
        for (dest, prefix) in conn.bypass_networks() {
            // On another local interface, or behind the local router.
            let iface = match self.netlink.lookup(dest).await {
                Some(r) if !r.oif.starts_with("vpn_") => Some(r.oif),
                _ => self.netlink.physical_default(dest.is_ipv6()).await.map(|r| r.oif),
            };
            if let Some(iface) = iface {
                nets.push(LocalNet { iface, dest, prefix });
            }
        }
        let mut unique: Vec<LocalNet> = Vec::new();
        for n in nets {
            if !unique.contains(&n) {
                unique.push(n);
            }
        }
        unique
    }

    /// Routes and firewall exceptions for local networks; called after configuration and
    /// by the monitor, so it follows configuration changes and changes of the local network.
    async fn update_local_access(&self, name: &str, conn: &Connection, iface: &str) {
        let wanted = conn.bypass_networks();

        // Routes that are no longer wanted.
        let old = self.persisted(name).local_routes;
        let (mut tracked, unwanted): (Vec<_>, Vec<_>) =
            old.iter().cloned().partition(|r| wanted.contains(&(r.dest, r.prefix)));
        for r in &unwanted {
            self.netlink.delete_route(r).await;
            info!("{name}: local route {r} removed");
        }

        for (dest, prefix) in wanted {
            let mut current = self.netlink.lookup(dest).await;
            let phys = self.netlink.physical_default(dest.is_ipv6()).await;
            let ours = tracked.iter().position(|r| (r.dest, r.prefix) == (dest, prefix));
            let previous = ours.map(|i| tracked[i].clone());
            if let Some(i) = ours {
                let route = RouteInfo { gateway: tracked[i].gateway, oif: tracked[i].oif.clone() };
                if current.as_ref() == Some(&route) && phys.as_ref() == Some(&route) {
                    continue;
                }
                // The local network changed (e.g. another Wi-Fi): start over.
                self.netlink.delete_route(&tracked.remove(i)).await;
                current = self.netlink.lookup(dest).await;
            }
            // Directly connected networks and the user's own routes need nothing.
            if !current.is_some_and(|r| r.oif.starts_with("vpn_")) {
                continue;
            }
            let Some(phys) = phys else { continue };
            let route = TrackedRoute { dest, prefix, gateway: phys.gateway, oif: phys.oif, metric: None };
            match self.netlink.replace_route(&route).await {
                Ok(()) => {
                    if previous.as_ref() != Some(&route) {
                        info!("{name}: local route {route}");
                    }
                    tracked.push(route);
                }
                Err(e) => warn!("{name}: local route {route}: {e}"),
            }
        }
        if tracked != old {
            self.with_persisted(name, |p| p.local_routes = tracked);
        }

        // Firewall exceptions.
        let nets = self.local_nets(conn).await;
        let p = self.persisted(name);
        if nets == p.local_nets {
            return;
        }
        let mut result = Ok(());
        if p.killswitch {
            result = killswitch::enable(name, iface, &p.server_ips, conn.port, &nets).await;
        }
        if result.is_ok() && p.ipv6_leak {
            result = leak::enable(name, iface, &p.server_ips, &nets).await;
        }
        match result {
            Ok(()) => self.with_persisted(name, |p| p.local_nets = nets),
            // Not stored: tried again by the monitor.
            Err(e) => warn!("{name}: local networks: {e}"),
        }
    }

    /// Keep internet traffic in the VPN while NetworkManager penalizes the VPN default route.
    ///
    /// When NM's connectivity check fails on the VPN interface (the check URL is blocked, or
    /// the interface had no default route during the internet bypass), NM adds 20000 to the
    /// metric of its default route until a check succeeds. The local default route then wins
    /// and internet traffic leaves outside the VPN. Two routes for the halves of the address
    /// space through the VPN gateway win over any default route, whatever its metric.
    async fn update_default_pins(&self, name: &str, conn: &Connection, iface: &str) {
        let p = self.persisted(name);
        let mut wanted = Vec::new();
        if matches!(self.backend, Backend::Nm(_)) && !p.bypass {
            for ipv6 in [false, true] {
                let Some((gateway, metric)) = self.netlink.default_route_on(iface, ipv6).await else { continue };
                if metric <= conn.default_metric {
                    continue;
                }
                let halves: [(IpAddr, u8); 2] = if ipv6 {
                    [("::".parse().unwrap(), 1), ("8000::".parse().unwrap(), 1)]
                } else {
                    [("0.0.0.0".parse().unwrap(), 1), ("128.0.0.0".parse().unwrap(), 1)]
                };
                for (dest, prefix) in halves {
                    wanted.push(TrackedRoute { dest, prefix, gateway, oif: iface.to_string(), metric: None });
                }
            }
        }
        if wanted == p.pinned_routes {
            return;
        }
        for r in p.pinned_routes.iter().filter(|r| !wanted.contains(r)) {
            self.netlink.delete_route(r).await;
        }
        let mut applied = Vec::new();
        for r in wanted {
            match self.netlink.replace_route(&r).await {
                Ok(()) => applied.push(r),
                Err(e) => warn!("{name}: route {r}: {e}"),
            }
        }
        if applied.is_empty() {
            info!("{name}: VPN default route metric is normal again");
        } else {
            warn!(
                "{name}: NetworkManager penalizes the VPN default route (failed connectivity check); \
                 keeping internet traffic in the VPN with {}",
                applied.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(", ")
            );
            if let Backend::Nm(nm) = &self.backend {
                nm.check_connectivity();
            }
        }
        self.with_persisted(name, |p| p.pinned_routes = applied);
    }

    /// Block IPv6 outside the VPN while the IPv4 default route goes through the VPN
    /// ("all traffic through the VPN"); called after configuration and by the monitor.
    async fn update_leak_protection(&self, name: &str, conn: &Connection, iface: &str) {
        let p = self.persisted(name);
        let full_tunnel = self.netlink.default_via(iface, false).await;
        let want = conn.block_ipv6_leak && full_tunnel;
        if want == p.ipv6_leak {
            return;
        }
        if want {
            match leak::enable(name, iface, &p.server_ips, &p.local_nets).await {
                Ok(()) => {
                    info!("{name}: IPv6 outside the VPN blocked");
                    self.with_persisted(name, |p| p.ipv6_leak = true);
                }
                Err(e) => warn!("{name}: IPv6 leak protection: {e}"),
            }
        } else {
            leak::disable(name).await;
            info!("{name}: IPv6 leak protection removed");
            self.with_persisted(name, |p| p.ipv6_leak = false);
        }
    }

    async fn wait_link(&self, iface: &str, seconds: u32) -> bool {
        for _ in 0..seconds * 4 {
            if self.netlink.link_exists(iface).await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        false
    }

    /// The tap device `vpn_<nic>` must exist: other tools can remove it, and vpnclient can
    /// lose it. Re-enable the adapter; if that does not help and `allow_restart` is set and no
    /// other session would end, restart vpnclient (as `vpnclient stop`/`start` by hand).
    async fn ensure_link(&self, name: &str, conn: &Connection, allow_restart: bool) -> Result<(), SevpnError> {
        let iface = conn.interface();
        if self.netlink.link_exists(&iface).await {
            return Ok(());
        }
        let vpn = self.vpn()?;
        warn!("{name}: {iface} missing, re-enabling the virtual adapter {}", conn.nic);
        vpn.ensure_nic(&conn.nic).await?;
        if let Err(e) = vpn.nic_reset(&conn.nic).await {
            warn!("{name}: re-enabling {} failed: {}", conn.nic, e.message);
        }
        if self.wait_link(&iface, 5).await {
            info!("{name}: {iface} is back");
            return Ok(());
        }
        if !allow_restart {
            return Err(err(ErrorCode::AdapterMissing, iface));
        }
        if vpn.others_active(conn.account_name(name)).await? {
            warn!("{name}: {iface} still missing; not restarting vpnclient, another connection is active");
            return Err(err(ErrorCode::AdapterMissing, iface));
        }
        warn!("{name}: {iface} still missing, restarting vpnclient");
        vpn.restart().await?;
        vpn.ensure_nic(&conn.nic).await?;
        if self.wait_link(&iface, 10).await {
            info!("{name}: {iface} is back after restarting vpnclient");
            return Ok(());
        }
        Err(err(ErrorCode::AdapterMissing, iface))
    }

    async fn backend_up(&self, name: &str, conn: &Connection, iface: &str) -> Result<(), SevpnError> {
        let conn = &self.effective(name, conn);
        match &self.backend {
            Backend::Nm(nm) => {
                let st = nm.up(name, conn, iface).await?;
                self.with_persisted(name, |p| p.nm = Some(st));
            }
            Backend::Script(sb) => {
                let st = sb.up(conn, iface).await?;
                self.with_persisted(name, |p| p.script = Some(st));
            }
        }
        Ok(())
    }

    async fn backend_down(&self, name: &str, iface: &str) {
        let p = self.persisted(name);
        match &self.backend {
            Backend::Nm(nm) => nm.down(iface, p.nm.as_ref()).await,
            Backend::Script(sb) => {
                let mut st = p.script.clone().unwrap_or_default();
                let others = self
                    .runtimes
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(n, r)| n != name && r.persisted.script.is_some());
                sb.down(iface, &mut st, !others).await;
            }
        }
        self.with_persisted(name, |p| {
            p.nm = None;
            p.script = None;
        });
    }

    async fn backend_is_up(&self, name: &str, conn: &Connection, iface: &str) -> bool {
        let conn = &self.effective(name, conn);
        match &self.backend {
            Backend::Nm(nm) => nm.is_up(iface).await,
            Backend::Script(sb) => {
                let Some(mut st) = self.persisted(name).script else { return false };
                let ok = match sb.refresh(conn, iface, &mut st).await {
                    Ok(_) => !self.netlink.addresses(iface).await.is_empty(),
                    Err(_) => false,
                };
                self.with_persisted(name, |p| p.script = Some(st));
                ok
            }
        }
    }

    /// Apply the effective configuration to the connected interface in place.
    async fn backend_reapply(&self, name: &str, conn: &Connection, iface: &str) -> Result<(), SevpnError> {
        let conn = &self.effective(name, conn);
        match &self.backend {
            Backend::Nm(nm) => nm.reapply(name, conn, iface).await,
            Backend::Script(sb) => {
                let mut st = self.persisted(name).script.unwrap_or_default();
                let others = self
                    .runtimes
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(n, r)| n != name && r.persisted.script.is_some());
                let res = sb.reapply(conn, iface, &mut st, !others).await;
                self.with_persisted(name, |p| p.script = Some(st));
                res
            }
        }
    }

    async fn backend_info(&self, name: &str, iface: &str) -> NetInfo {
        match &self.backend {
            Backend::Nm(nm) => nm.info(iface).await,
            Backend::Script(sb) => sb.info(iface, &self.persisted(name).script.unwrap_or_default()).await,
        }
    }

    /// Undo everything a (partial) connection changed.
    async fn cleanup(&self, name: &str, conn: &Connection) {
        self.teardown(name, conn, false).await;
    }

    /// The VPN went down without the user asking for it: like `cleanup`, but an active
    /// kill switch keeps blocking until the VPN is up again or the user disconnects.
    async fn dropped(&self, name: &str, conn: &Connection) {
        let hold = self.persisted(name).keeps_killswitch();
        self.teardown(name, conn, hold).await;
    }

    async fn teardown(&self, name: &str, conn: &Connection, hold: bool) {
        let p = self.persisted(name);
        let iface = if p.interface.is_empty() { conn.interface() } else { p.interface.clone() };
        let account = if p.account.is_empty() { conn.account_name(name).to_string() } else { p.account.clone() };

        self.backend_down(name, &iface).await;
        if let Ok(vpn) = self.vpn()
            && vpn.is_running().await
        {
            let _ = vpn.disconnect(&account).await;
        }
        for r in &p.host_routes {
            self.netlink.delete_route(r).await;
        }
        for r in p.local_routes.iter().chain(&p.pinned_routes) {
            self.netlink.delete_route(r).await;
        }
        if !hold && (p.killswitch || conn.killswitch) {
            killswitch::disable(name).await;
        }
        if p.ipv6_leak || conn.block_ipv6_leak {
            leak::disable(name).await;
        }
        if let Some(r) = self.runtimes.lock().unwrap().get_mut(name) {
            r.persisted = Persisted::default();
            r.session = SessionInfo::default();
        }
        if hold {
            warn!("{name}: the kill switch keeps blocking traffic outside the VPN");
            self.with_persisted(name, |x| *x = p.held());
        } else {
            let _ = std::fs::remove_file(self.state_path(name));
        }
    }

    pub async fn disconnect(self: &Arc<Self>, name: &str) -> Result<(), SevpnError> {
        let conn = self.load(name)?;
        // Abort a connect in progress.
        let task = self.runtimes.lock().unwrap().get_mut(name).and_then(|r| r.task.take());
        if let Some(t) = task {
            t.abort();
        }
        let lock = self.lock_for(name);
        let _guard = lock.lock().await;
        if self.state_of(name) == ConnState::Disconnected && !self.state_path(name).exists() {
            return Ok(());
        }
        self.set_state(name, ConnState::Disconnecting, None).await;
        self.cleanup(name, &conn).await;
        self.set_state(name, ConnState::Disconnected, None).await;
        Ok(())
    }

    /// Internet bypass on or off: internet traffic and DNS outside the VPN while the VPN stays
    /// up. Never with the kill switch, only where the connection allows it.
    pub async fn set_bypass(&self, name: &str, enabled: bool) -> Result<(), SevpnError> {
        let conn = self.load(name)?;
        let lock = self.lock_for(name);
        let _guard = lock.lock().await;
        if enabled {
            if conn.killswitch {
                return Err(err(ErrorCode::BypassNotAllowed, "killswitch"));
            }
            if !conn.allow_bypass {
                return Err(err(ErrorCode::BypassNotAllowed, "disabled"));
            }
            if self.state_of(name) != ConnState::Connected {
                return Err(err(ErrorCode::BypassNotAllowed, "not_connected"));
            }
        }
        if self.persisted(name).bypass == enabled {
            return Ok(());
        }
        self.apply_bypass(name, &conn, enabled).await
    }

    /// Switch the bypass and apply it; on failure the previous configuration is restored.
    async fn apply_bypass(&self, name: &str, conn: &Connection, enabled: bool) -> Result<(), SevpnError> {
        let iface = conn.interface();
        self.with_persisted(name, |p| p.bypass = enabled);
        if let Err(e) = self.backend_reapply(name, conn, &iface).await {
            warn!("{name}: internet bypass {}: {e:?}", if enabled { "on" } else { "off" });
            self.with_persisted(name, |p| p.bypass = !enabled);
            let _ = self.backend_reapply(name, conn, &iface).await;
            return Err(e);
        }
        if enabled {
            warn!("{name}: internet bypass on: internet traffic and DNS go outside the VPN");
        } else {
            info!("{name}: internet bypass off: internet traffic and DNS through the VPN again");
            // The default route comes back with the renewed lease.
            if conn.route_mode != RouteMode::Split {
                for _ in 0..20 {
                    if self.netlink.default_route_on(&iface, false).await.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
        self.update_default_pins(name, conn, &iface).await;
        self.update_local_access(name, conn, &iface).await;
        self.update_leak_protection(name, conn, &iface).await;
        self.emit(name).await;
        Ok(())
    }

    fn update_session(&self, name: &str, items: std::collections::BTreeMap<String, String>) {
        if let Some(r) = self.runtimes.lock().unwrap().get_mut(name) {
            r.session = vpncmd::session_info(items);
        }
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    pub fn list(&self) -> Vec<ConnectionSummary> {
        let rt = self.runtimes.lock().unwrap();
        self.names()
            .into_iter()
            .filter_map(|name| {
                let conn = self.load(&name).ok()?;
                let r = rt.get(&name);
                Some(ConnectionSummary {
                    server: conn.server.clone(),
                    port: conn.port,
                    hub: conn.hub.clone(),
                    username: conn.username.clone(),
                    interface: conn.interface(),
                    state: r.map(|r| r.state).unwrap_or_default(),
                    error: r.and_then(|r| r.error.clone()),
                    killswitch_held: r.is_some_and(|r| r.persisted.killswitch_held),
                    bypass_allowed: conn.allow_bypass,
                    bypass: r.is_some_and(|r| r.persisted.bypass),
                    name,
                })
            })
            .collect()
    }

    pub async fn status(&self, name: &str) -> Result<Status, SevpnError> {
        let conn = self.load(name)?;
        let iface = conn.interface();
        let (state, error, session, p) = {
            let rt = self.runtimes.lock().unwrap();
            match rt.get(name) {
                Some(r) => (r.state, r.error.clone(), r.session.clone(), r.persisted.clone()),
                None => Default::default(),
            }
        };
        let net = if state.is_active() {
            self.backend_info(name, &iface).await
        } else {
            NetInfo::default()
        };
        Ok(Status {
            name: name.to_string(),
            state,
            error,
            interface: iface,
            connected_since: p.connected_since,
            session,
            net,
            killswitch: p.killswitch,
            killswitch_held: p.killswitch_held,
            ipv6_leak_blocked: p.ipv6_leak,
            bypass: p.bypass,
        })
    }

    pub async fn log(&self, name: &str, lines: u32) -> Result<String, SevpnError> {
        self.load(name)?;
        let lines = lines.clamp(10, 2000).to_string();
        let out = tokio::process::Command::new("journalctl")
            .args(["-u", "sevpnd.service", "-n", &lines, "--no-pager", "-o", "short-iso"])
            .output()
            .await
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let mut text = out
            .lines()
            .filter(|l| l.contains(&format!("{name}:")) || l.contains(&format!(" {name} ")) || !l.contains(": "))
            .collect::<Vec<_>>()
            .join("\n");
        if let Ok(vpn) = self.vpn() {
            let dir = vpn.home().join("client_log");
            let latest = std::fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "log"))
                .max();
            if let Some(path) = latest
                && let Ok(log) = std::fs::read_to_string(&path)
            {
                let tail: Vec<&str> = log.lines().rev().take(40).collect();
                text.push_str(&format!("\n\n== {} ==\n", path.display()));
                text.push_str(&tail.into_iter().rev().collect::<Vec<_>>().join("\n"));
            }
        }
        Ok(text)
    }

    pub async fn diagnose(&self, name: &str) -> Result<String, SevpnError> {
        use std::fmt::Write;
        let conn = self.load(name)?;
        let st = self.status(name).await?;
        let p = self.persisted(name);
        let iface = conn.interface();
        let mut o = String::new();

        let _ = writeln!(o, "== Connection {name} ==");
        let _ = writeln!(o, "state: {}", st.state.as_str());
        if let Some(e) = &st.error {
            let _ = writeln!(o, "error: {} {}", e.code.as_str(), e.param);
        }
        let _ = writeln!(o, "server: {}:{} hub {} (account {})", conn.server, conn.port, conn.hub, conn.account_name(name));
        let _ = writeln!(o, "interface: {iface}, route mode: {:?}, kill switch: {}", conn.route_mode, conn.killswitch);
        let _ = writeln!(o, "internet bypass: {} (allowed: {})", p.bypass, conn.bypass_allowed());
        let _ = writeln!(
            o,
            "ipv6: {:?}, block ipv6 leak: {} (active: {}{})",
            conn.ipv6,
            conn.block_ipv6_leak,
            p.ipv6_leak,
            if leak::active(name).await { ", nft table present" } else { "" }
        );
        let _ = writeln!(
            o,
            "backend: {}",
            match self.backend {
                Backend::Nm(_) => "NetworkManager",
                Backend::Script(_) => "built-in (dhclient)",
            }
        );
        let _ = writeln!(o, "vpnclient: {}", self.vpn().map(|v| v.home().display().to_string()).unwrap_or("not found".into()));
        if let Ok(vpn) = self.vpn() {
            let account = conn.account_name(name);
            // The authentication type vpnclient has for the account, next to the configured one:
            // a mismatch, or a wrong password, makes the server reject the login.
            let in_client = vpn.auth_type(account).await;
            let mismatch = in_client
                .as_deref()
                .and_then(AuthType::from_account_get)
                .is_some_and(|t| t != conn.auth_type);
            let _ = writeln!(
                o,
                "auth: {} (vpnclient: {}){}",
                conn.auth_type.as_str(),
                in_client.as_deref().unwrap_or("-"),
                if mismatch { " MISMATCH: set auth_type in the configuration, then the password again" } else { "" }
            );
            match vpn.last_failure(None, account) {
                Some((code, cause)) => {
                    let _ = writeln!(o, "last failure: {cause} (code {code})");
                }
                None => {
                    let _ = writeln!(o, "last failure: -");
                }
            }
        }

        let _ = writeln!(o, "\n== SoftEther session ==");
        match self.vpn() {
            Ok(vpn) => match vpn.status(conn.account_name(name)).await {
                Ok(items) => {
                    for (k, v) in items {
                        let _ = writeln!(o, "{k}: {v}");
                    }
                }
                Err(e) => {
                    let _ = writeln!(o, "not connected ({}: {})", e.code, e.message);
                }
            },
            Err(_) => {
                let _ = writeln!(o, "vpnclient not found");
            }
        }

        if st.net.backend.is_empty() {
            let _ = writeln!(o, "\n== Network ==");
        } else {
            let _ = writeln!(o, "\n== Network ({}) ==", st.net.backend);
        }
        let _ = writeln!(o, "link {iface}: {}", if self.netlink.link_exists(&iface).await { "present" } else { "missing" });
        if let Ok(vpn) = self.vpn() {
            let adapter = match vpn.nics().await {
                Ok(nics) if nics.iter().any(|n| n.eq_ignore_ascii_case(&conn.nic)) => "known to vpnclient",
                Ok(_) => "not known to vpnclient",
                Err(_) => "unknown (vpnclient does not answer)",
            };
            let _ = writeln!(o, "virtual adapter {}: {adapter}", conn.nic);
        }
        let _ = writeln!(o, "addresses: {}", self.netlink.addresses(&iface).await.join(", "));
        let _ = writeln!(o, "gateway: {}", st.net.gateway);
        let _ = writeln!(o, "dns: {}", st.net.dns.join(", "));
        let _ = writeln!(o, "search: {}", st.net.search.join(", "));
        let _ = writeln!(o, "routes via {iface}:");
        for r in self.netlink.routes_via(&iface).await {
            let _ = writeln!(o, "  {r}");
        }
        let _ = writeln!(o, "internet via {iface}: {}", if self.netlink.default_via(&iface, false).await { "yes" } else { "no" });
        let _ = writeln!(o, "ipv6 internet via {iface}: {}", if self.netlink.default_via(&iface, true).await { "yes" } else { "no" });
        let _ = writeln!(o, "ipv6 router: {}", self.netlink.ipv6_router(&iface).await.map(|r| r.to_string()).unwrap_or("-".into()));
        for key in ["disable_ipv6", "accept_ra", "autoconf"] {
            let v = std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{iface}/{key}")).unwrap_or_default();
            let _ = writeln!(o, "sysctl {key}: {}", if v.trim().is_empty() { "-" } else { v.trim() });
        }
        let _ = writeln!(o, "host routes to the VPN server:");
        for r in &p.host_routes {
            let _ = writeln!(o, "  {r}");
        }
        if !p.pinned_routes.is_empty() {
            let _ = writeln!(o, "VPN default route penalized by NetworkManager; internet kept in the VPN by:");
            for r in &p.pinned_routes {
                let _ = writeln!(o, "  {r}");
            }
        }

        let _ = writeln!(o, "local networks outside the VPN: {}", if conn.allow_lan { "allowed" } else { "no" });
        for r in &p.local_routes {
            let _ = writeln!(o, "  {r}");
        }

        let _ = writeln!(o, "\n== Route lookups ==");
        let mut targets: Vec<String> = st.net.dns.clone();
        targets.extend(conn.dns_servers.iter().cloned());
        targets.extend(p.server_ips.iter().map(|i| i.to_string()));
        targets.extend(conn.bypass_networks().iter().map(|(ip, _)| ip.to_string()));
        targets.push("1.1.1.1".into());
        targets.push("2001:4860:4860::8888".into());
        targets.dedup();
        for t in targets {
            if let Ok(ip) = t.parse::<IpAddr>() {
                let r = self.netlink.lookup(ip).await;
                let _ = writeln!(
                    o,
                    "{ip:<24} -> {}",
                    r.map(|r| format!(
                        "dev {}{}",
                        r.oif,
                        r.gateway.map(|g| format!(" via {g}")).unwrap_or_default()
                    ))
                    .unwrap_or("no route".into())
                );
            }
        }

        let _ = writeln!(o, "\n== DNS ==");
        let resolv = std::fs::read_link("/etc/resolv.conf")
            .map(|t| format!("symlink -> {}", t.display()))
            .unwrap_or_else(|_| "regular file".into());
        let _ = writeln!(o, "/etc/resolv.conf: {resolv}");
        if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
            for l in text.lines().filter(|l| l.starts_with("nameserver") || l.starts_with("search")) {
                let _ = writeln!(o, "  {l}");
            }
        }
        for d in &st.net.search {
            let d = d.trim_start_matches('~');
            if d.is_empty() || d == "." {
                continue;
            }
            let res = tokio::net::lookup_host((d, 0)).await.map(|a| a.count()).unwrap_or(0);
            let _ = writeln!(o, "resolve {d}: {}", if res > 0 { "ok" } else { "failed" });
        }
        Ok(o)
    }

    // ------------------------------------------------------------------
    // Background work
    // ------------------------------------------------------------------

    /// Take over or clean up connections left from a previous daemon run.
    pub async fn recover(self: &Arc<Self>) {
        for name in self.names() {
            let path = self.state_path(&name);
            let Ok(data) = std::fs::read(&path) else {
                // Firewall tables without a state file block for no one.
                killswitch::disable(&name).await;
                leak::disable(&name).await;
                continue;
            };
            let Ok(p) = serde_json::from_slice::<Persisted>(&data) else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            let Ok(conn) = self.load(&name) else { continue };
            self.runtimes.lock().unwrap().entry(name.clone()).or_default().persisted = p.clone();

            let established = match self.vpn() {
                Ok(vpn) => vpn
                    .status(&p.account)
                    .await
                    .ok()
                    .and_then(|i| i.get("Session Status").map(|s| vpncmd::is_established(s)))
                    .unwrap_or(false),
                Err(_) => false,
            };
            if established && self.backend_is_up(&name, &conn, &p.interface).await {
                info!("{name}: still connected, taking over");
                self.with_persisted(&name, |p| p.killswitch_held = false);
                if p.bypass {
                    // The bypass does not outlive the daemon.
                    let _ = self.apply_bypass(&name, &conn, false).await;
                }
                self.set_state(&name, ConnState::Connected, None).await;
            } else {
                info!("{name}: cleaning up after previous run");
                self.dropped(&name, &conn).await;
                if self.persisted(&name).killswitch_held {
                    let info = ErrorInfo { code: ErrorCode::SessionFailed, param: String::new() };
                    self.set_state(&name, ConnState::Failed, Some(info)).await;
                }
            }
        }
    }

    pub async fn monitor(self: Arc<Self>) {
        let interval = Duration::from_secs(self.settings.monitor_interval.max(1));
        loop {
            tokio::time::sleep(interval).await;
            let active: Vec<(String, ConnState)> = self
                .runtimes
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, r)| matches!(r.state, ConnState::Connected | ConnState::Reconnecting))
                .map(|(n, r)| (n.clone(), r.state))
                .collect();
            for (name, state) in active {
                self.check(&name, state).await;
            }
        }
    }

    async fn check(self: &Arc<Self>, name: &str, state: ConnState) {
        let lock = self.lock_for(name);
        let Ok(_guard) = lock.try_lock() else { return };
        let Ok(conn) = self.load(name) else { return };
        let Ok(vpn) = self.vpn() else { return };
        let account = conn.account_name(name).to_string();
        let iface = conn.interface();

        match vpn.status(&account).await {
            Ok(items) => {
                let status = items.get("Session Status").cloned().unwrap_or_default();
                let established = vpncmd::is_established(&status);
                self.update_session(name, items);
                if !established {
                    if state != ConnState::Reconnecting {
                        self.set_state(name, ConnState::Reconnecting, None).await;
                    }
                    return;
                }
                // The bypass ends when the VPN came back after a drop, or when the
                // configuration no longer allows it (e.g. the kill switch was switched on).
                if self.persisted(name).bypass && (state == ConnState::Reconnecting || !conn.bypass_allowed()) {
                    info!("{name}: ending the internet bypass");
                    if self.apply_bypass(name, &conn, false).await.is_err() {
                        // Applied again from scratch below.
                        self.with_persisted(name, |p| {
                            p.bypass = false;
                            if let Some(st) = p.script.as_mut() {
                                st.lease_mtime = None;
                            }
                        });
                        if let Backend::Nm(_) = self.backend {
                            self.backend_down(name, &iface).await;
                        }
                    }
                }
                if !self.backend_is_up(name, &conn, &iface).await {
                    info!("{name}: re-applying network configuration");
                    let up = match self.ensure_link(name, &conn, false).await {
                        Ok(()) => self.backend_up(name, &conn, &iface).await,
                        Err(e) => Err(e),
                    };
                    if let Err(e) = up {
                        let (code, param) = e.code();
                        warn!("{name}: {code:?} {param}");
                        self.set_state(name, ConnState::Reconnecting, Some(ErrorInfo { code, param })).await;
                        return;
                    }
                }
                self.update_default_pins(name, &conn, &iface).await;
                self.update_local_access(name, &conn, &iface).await;
                self.update_leak_protection(name, &conn, &iface).await;
                if state != ConnState::Connected {
                    self.set_state(name, ConnState::Connected, None).await;
                }
            }
            Err(e) if e.code == ERR_ACCOUNT_INACTIVE => {
                // SoftEther gave up retrying; its log says why.
                let error = match vpn.last_failure(None, &account) {
                    Some((vpncmd::ERR_AUTH_FAILED, _)) => {
                        ErrorInfo { code: ErrorCode::AuthFailed, param: conn.username.clone() }
                    }
                    Some((code, cause)) => {
                        ErrorInfo { code: ErrorCode::SessionFailed, param: format!("{cause} (code {code})") }
                    }
                    None => {
                        let last = self
                            .runtimes
                            .lock()
                            .unwrap()
                            .get(name)
                            .map(|r| r.session.status.clone())
                            .unwrap_or_default();
                        ErrorInfo { code: ErrorCode::SessionFailed, param: last }
                    }
                };
                self.dropped(name, &conn).await;
                self.set_state(name, ConnState::Failed, Some(error)).await;
            }
            Err(e) => {
                warn!("{name}: vpncmd: {} ({})", e.message, e.code);
                if !vpn.is_running().await {
                    self.dropped(name, &conn).await;
                    self.set_state(
                        name,
                        ConnState::Failed,
                        Some(ErrorInfo { code: ErrorCode::VpnClient, param: e.message }),
                    )
                    .await;
                }
            }
        }
    }

    /// Disconnect everything (daemon shutdown).
    pub async fn shutdown(self: &Arc<Self>) {
        let active: Vec<String> = self
            .runtimes
            .lock()
            .unwrap()
            .iter()
            // Also a held kill switch: its state file does not outlive the service.
            .filter(|(_, r)| r.state.is_active() || r.persisted.killswitch)
            .map(|(n, _)| n.clone())
            .collect();
        for name in active {
            let _ = self.disconnect(&name).await;
        }
    }
}

/// Server for the SoftEther account: with the kill switch an IPv4 address instead of the name.
fn account_server(conn: &Connection, ips: &[IpAddr]) -> String {
    match ips.iter().find(|ip| ip.is_ipv4()) {
        Some(ip) if conn.killswitch => ip.to_string(),
        _ => conn.server.clone(),
    }
}

fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_vpnclient_is_looked_for_again_after_a_while() {
        let t = Instant::now();
        assert!(rescan_due(None, t));
        assert!(!rescan_due(Some(t), t));
        assert!(!rescan_due(Some(t), t + VPNCLIENT_RESCAN - Duration::from_millis(1)));
        assert!(rescan_due(Some(t), t + VPNCLIENT_RESCAN));
        // A clock that went backwards does not stop the rescan for good.
        assert!(!rescan_due(Some(t + Duration::from_secs(60)), t));
    }

    fn up() -> Persisted {
        Persisted {
            interface: "vpn_x".into(),
            server_ips: vec!["192.0.2.1".parse().unwrap()],
            killswitch: true,
            connected_since: Some(1),
            ipv6_leak: true,
            ..Default::default()
        }
    }

    #[test]
    fn killswitch_is_kept_only_after_a_connection() {
        assert!(up().keeps_killswitch());
        assert!(!Persisted { killswitch: false, ..up() }.keeps_killswitch());
        // The first connect failed: nothing to protect yet.
        assert!(!Persisted { connected_since: None, ..up() }.keeps_killswitch());
        // A failed reconnect keeps it, however often.
        let held = up().held();
        assert!(held.connected_since.is_none() && !held.ipv6_leak);
        assert!(held.keeps_killswitch() && held.held().keeps_killswitch());
        assert_eq!(held.server_ips, up().server_ips);
    }

    #[test]
    fn old_state_files_are_readable() {
        let old = r#"{"interface":"vpn_x","account":"x","server_ips":[],"host_routes":[],
            "nm":null,"script":null,"killswitch":true,"connected_since":5}"#;
        let p: Persisted = serde_json::from_str(old).unwrap();
        assert!(p.keeps_killswitch() && !p.killswitch_held && !p.bypass);
    }

    #[test]
    fn bypass_ends_with_the_connection() {
        assert!(!Persisted { bypass: true, ..up() }.held().bypass);
    }

    #[test]
    fn killswitch_connects_by_address() {
        let ips: Vec<IpAddr> = vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()];
        let mut c = Connection { server: "vpn.example.com".into(), ..Default::default() };
        assert_eq!(account_server(&c, &ips), "vpn.example.com");
        c.killswitch = true;
        assert_eq!(account_server(&c, &ips), "192.0.2.1");
        assert_eq!(account_server(&c, &ips[..1]), "vpn.example.com");
    }
}
