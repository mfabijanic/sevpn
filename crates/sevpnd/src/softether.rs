//! SoftEther VPN Client control through `vpncmd`.

use std::collections::BTreeMap;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sevpn_core::api::{ErrorCode, SevpnError};
use sevpn_core::vpncmd;
use tokio::process::Command;
use tracing::{debug, info};

use crate::settings::ClientPaths;

const VPNCMD_TIMEOUT: Duration = Duration::from_secs(60);

/// Error reported by vpncmd (exit code = SoftEther error code).
#[derive(Debug, Clone)]
pub struct VpnCmdError {
    pub code: i32,
    pub message: String,
}

impl From<VpnCmdError> for SevpnError {
    fn from(e: VpnCmdError) -> Self {
        SevpnError::new(ErrorCode::VpnClient, format!("{} (code {})", e.message, e.code))
    }
}

/// SoftEther error: the account is not connected.
pub const ERR_ACCOUNT_INACTIVE: i32 = 37;

#[derive(Debug, Clone, PartialEq)]
pub struct AccountRow {
    pub name: String,
    pub status: String,
    pub nic: String,
}

/// A position in the SoftEther client log.
#[derive(Debug, Clone, Default)]
pub struct LogMark {
    file: Option<PathBuf>,
    len: u64,
}

/// Most of a log file read at once: the end of it when it is longer.
const LOG_READ_MAX: u64 = 256 * 1024;

/// `path` from byte `offset` on, at most its last [`LOG_READ_MAX`] bytes; empty when unreadable.
fn read_from(path: &Path, offset: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return String::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = offset.min(len).max(len.saturating_sub(LOG_READ_MAX));
    let mut buf = Vec::new();
    if f.seek(SeekFrom::Start(start)).is_err() || f.take(LOG_READ_MAX).read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if start > offset {
        // Started inside a line: drop the partial first line.
        text = text.split_once('\n').map(|(_, rest)| rest.to_string()).unwrap_or_default();
    }
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

#[derive(Clone)]
pub struct VpnClient {
    paths: ClientPaths,
    host: String,
    state_dir: PathBuf,
}

impl VpnClient {
    pub fn new(paths: ClientPaths, host: String, state_dir: PathBuf) -> Self {
        VpnClient { paths, host, state_dir }
    }

    /// The `vpncmd` binary.
    pub fn vpncmd(&self) -> &Path {
        &self.paths.vpncmd
    }

    /// Directory of the `vpnclient` binary, with its configuration and `client_log`.
    pub fn home(&self) -> &Path {
        &self.paths.home
    }

    /// The client's daily logs (`client_log/client_YYYYMMDD.log`), oldest first.
    fn log_files(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(self.paths.home.join("client_log"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "log"))
            .collect();
        files.sort();
        files
    }

    /// The end of the client log now, to read later only what was written after it.
    pub fn log_mark(&self) -> LogMark {
        let file = self.log_files().pop();
        let len = file.as_ref().and_then(|f| std::fs::metadata(f).ok()).map(|m| m.len()).unwrap_or(0);
        LogMark { file, len }
    }

    /// The last failure the client log reports for `account` (SoftEther error code and cause):
    /// written after `mark`, or in the end of the latest log without one.
    pub fn last_failure(&self, mark: Option<&LogMark>, account: &str) -> Option<(u32, String)> {
        let files = self.log_files();
        let mut text = String::new();
        match mark {
            Some(LogMark { file: Some(marked), len }) => {
                // The marked log from the mark on, and the logs of the following days.
                for f in files.iter().filter(|f| *f >= marked) {
                    text.push_str(&read_from(f, if f == marked { *len } else { 0 }));
                }
            }
            Some(LogMark { file: None, .. }) => {
                for f in &files {
                    text.push_str(&read_from(f, 0));
                }
            }
            None => {
                if let Some(f) = files.last() {
                    text.push_str(&read_from(f, 0));
                }
            }
        }
        vpncmd::last_failure(&text, account)
    }

    async fn run_args(&self, args: &[String]) -> Result<String, VpnCmdError> {
        let mut cmd = Command::new(&self.paths.vpncmd);
        cmd.arg(&self.host)
            .arg("/CLIENT")
            .arg("/CSV")
            .args(args)
            .current_dir(&self.paths.home)
            .env("LANG", "C")
            .kill_on_drop(true)
            .stdin(std::process::Stdio::null());

        let out = tokio::time::timeout(VPNCMD_TIMEOUT, cmd.output())
            .await
            .map_err(|_| VpnCmdError { code: -1, message: "vpncmd timed out".into() })?
            .map_err(|e| VpnCmdError { code: -1, message: format!("vpncmd: {e}") })?;

        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() {
            Ok(stdout)
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let message = stdout
                .lines()
                .chain(stderr.lines())
                .map(str::trim)
                .rfind(|l| !l.is_empty() && !l.starts_with("Error occurred"))
                .unwrap_or("vpncmd failed")
                .to_string();
            let code = out.status.code().unwrap_or(-1);
            debug!("vpncmd {:?} failed: {code} {message}", args.first());
            Err(VpnCmdError { code, message })
        }
    }

    /// Run one vpncmd command (`/CMD <command> <args>`).
    pub async fn cmd(&self, command: &str, args: &[&str]) -> Result<String, VpnCmdError> {
        let mut all = vec!["/CMD".to_string(), command.to_string()];
        all.extend(args.iter().map(|s| s.to_string()));
        self.run_args(&all).await
    }

    /// Run commands from a private batch file (keeps secrets out of the process list).
    async fn batch(&self, lines: &[String]) -> Result<String, VpnCmdError> {
        let path = self.state_dir.join(format!("vpncmd-{}.in", std::process::id()));
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)?;
            for l in lines {
                writeln!(f, "{l}")?;
            }
            Ok(())
        };
        write().map_err(|e| VpnCmdError { code: -1, message: e.to_string() })?;
        let res = self.run_args(&[format!("/IN:{}", path.display())]).await;
        let _ = std::fs::remove_file(&path);
        res
    }

    pub async fn is_running(&self) -> bool {
        self.cmd("VersionGet", &[]).await.is_ok()
    }

    /// Start the SoftEther VPN Client service if it does not answer.
    pub async fn ensure_running(&self) -> Result<(), SevpnError> {
        if self.is_running().await {
            return Ok(());
        }
        info!("Starting SoftEther VPN Client ({})", self.paths.vpnclient.display());
        let status = Command::new(&self.paths.vpnclient)
            .arg("start")
            .current_dir(&self.paths.home)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()
            .await
            .map_err(|e| SevpnError::new(ErrorCode::VpnClient, e.to_string()))?;
        if !status.success() {
            return Err(SevpnError::new(ErrorCode::VpnClient, "vpnclient start failed"));
        }
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if self.is_running().await {
                return Ok(());
            }
        }
        Err(SevpnError::new(ErrorCode::VpnClient, "vpnclient does not respond"))
    }

    /// Stop and start the SoftEther VPN Client service; all its sessions end.
    pub async fn restart(&self) -> Result<(), SevpnError> {
        info!("Restarting SoftEther VPN Client ({})", self.paths.vpnclient.display());
        let status = Command::new(&self.paths.vpnclient)
            .arg("stop")
            .current_dir(&self.paths.home)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()
            .await
            .map_err(|e| SevpnError::new(ErrorCode::VpnClient, e.to_string()))?;
        if !status.success() {
            return Err(SevpnError::new(ErrorCode::VpnClient, "vpnclient stop failed"));
        }
        for _ in 0..20 {
            if !self.is_running().await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        self.ensure_running().await
    }

    /// Another account than `account` is connected or connecting.
    pub async fn others_active(&self, account: &str) -> Result<bool, VpnCmdError> {
        Ok(self
            .accounts()
            .await?
            .iter()
            .any(|a| !a.name.eq_ignore_ascii_case(account) && !a.status.eq_ignore_ascii_case("Offline")))
    }

    pub async fn accounts(&self) -> Result<Vec<AccountRow>, VpnCmdError> {
        let out = self.cmd("AccountList", &[]).await?;
        Ok(vpncmd::parse_records(&out)
            .into_iter()
            .map(|r| AccountRow {
                name: r.get("VPN Connection Setting Name").cloned().unwrap_or_default(),
                status: r.get("Status").cloned().unwrap_or_default(),
                nic: r.get("Virtual Network Adapter Name").cloned().unwrap_or_default(),
            })
            .collect())
    }

    pub async fn account_exists(&self, name: &str) -> Result<bool, VpnCmdError> {
        Ok(self
            .accounts()
            .await?
            .iter()
            .any(|a| a.name.eq_ignore_ascii_case(name)))
    }

    pub async fn nics(&self) -> Result<Vec<String>, VpnCmdError> {
        let out = self.cmd("NicList", &[]).await?;
        Ok(vpncmd::parse_records(&out)
            .into_iter()
            .filter_map(|r| r.get("Virtual Network Adapter Name").cloned())
            .collect())
    }

    pub async fn ensure_nic(&self, nic: &str) -> Result<(), VpnCmdError> {
        if !self.nics().await?.iter().any(|n| n.eq_ignore_ascii_case(nic)) {
            info!("Creating SoftEther virtual adapter {nic}");
            self.cmd("NicCreate", &[nic]).await?;
        }
        Ok(())
    }

    /// Recreate the Linux tap device of a NIC (after it was removed by someone else).
    pub async fn nic_reset(&self, nic: &str) -> Result<(), VpnCmdError> {
        let _ = self.cmd("NicDisable", &[nic]).await;
        self.cmd("NicEnable", &[nic]).await.map(|_| ())
    }

    /// Create the account or bring its settings in line with the configuration.
    #[allow(clippy::too_many_arguments)]
    pub async fn sync_account(
        &self,
        name: &str,
        server: &str,
        port: u16,
        hub: &str,
        username: &str,
        nic: &str,
        retry_count: u32,
        retry_interval: u32,
    ) -> Result<(), VpnCmdError> {
        let server_arg = format!("/SERVER:{server}:{port}");
        let hub_arg = format!("/HUB:{hub}");
        let user_arg = format!("/USERNAME:{username}");
        let nic_arg = format!("/NICNAME:{nic}");

        self.ensure_nic(nic).await?;

        if self.account_exists(name).await? {
            // Settings can only change while the account is offline.
            if !self.is_connected_or_connecting(name).await {
                self.cmd("AccountSet", &[name, &server_arg, &hub_arg]).await?;
                self.cmd("AccountUsernameSet", &[name, &user_arg]).await?;
                self.cmd("AccountNicSet", &[name, &nic_arg]).await?;
            }
        } else {
            info!("Creating SoftEther account {name}");
            self.cmd("AccountCreate", &[name, &server_arg, &hub_arg, &user_arg, &nic_arg])
                .await?;
        }
        self.cmd(
            "AccountRetrySet",
            &[name, &format!("/NUM:{retry_count}"), &format!("/INTERVAL:{retry_interval}")],
        )
        .await?;
        Ok(())
    }

    /// The "Authentication Type" vpnclient has for the account (`AccountGet`), as vpncmd words it.
    pub async fn auth_type(&self, name: &str) -> Option<String> {
        let out = self.cmd("AccountGet", &[name]).await.ok()?;
        vpncmd::parse_items(&out).get("Authentication Type").cloned()
    }

    pub async fn set_password(&self, name: &str, password: &str, auth_type: &str) -> Result<(), VpnCmdError> {
        self.batch(&[format!(
            "AccountPasswordSet {} /PASSWORD:{} /TYPE:{auth_type}",
            vpncmd::quote_arg(name),
            vpncmd::quote_arg(password)
        )])
        .await
        .map(|_| ())
    }

    pub async fn import(&self, path: &Path) -> Result<(), VpnCmdError> {
        let path = vpncmd::path_arg(&path.display().to_string());
        self.cmd("AccountImport", &[&path]).await.map(|_| ())
    }

    /// Write the account as a `.vpn` file (`AccountExport`).
    pub async fn export(&self, name: &str, path: &Path) -> Result<(), VpnCmdError> {
        let path = format!("/SAVEPATH:{}", path.display());
        self.cmd("AccountExport", &[name, &path]).await.map(|_| ())
    }

    pub async fn delete_account(&self, name: &str) -> Result<(), VpnCmdError> {
        self.cmd("AccountDelete", &[name]).await.map(|_| ())
    }

    pub async fn connect(&self, name: &str) -> Result<(), VpnCmdError> {
        self.cmd("AccountConnect", &[name]).await.map(|_| ())
    }

    pub async fn disconnect(&self, name: &str) -> Result<(), VpnCmdError> {
        match self.cmd("AccountDisconnect", &[name]).await {
            Err(e) if e.code == ERR_ACCOUNT_INACTIVE => Ok(()),
            r => r.map(|_| ()),
        }
    }

    /// `AccountStatusGet` items; `Err` with code 37 when the account is offline.
    pub async fn status(&self, name: &str) -> Result<BTreeMap<String, String>, VpnCmdError> {
        let out = self.cmd("AccountStatusGet", &[name]).await?;
        Ok(vpncmd::parse_items(&out))
    }

    async fn is_connected_or_connecting(&self, name: &str) -> bool {
        self.status(name).await.is_ok()
    }
}
