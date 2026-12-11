//! Per-user GUI settings (`~/.config/sevpn/gui.toml`) and autostart.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::APP_ID;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct GuiSettings {
    /// "system", "en" or "hr".
    pub language: String,
    /// Start hidden in the tray (also used by autostart).
    pub start_hidden: bool,
    /// Last selected connection.
    pub last_connection: String,
    /// Use the colors of the active Omarchy theme.
    pub omarchy_theme: bool,
}

impl Default for GuiSettings {
    fn default() -> Self {
        GuiSettings {
            language: "system".into(),
            start_hidden: false,
            last_connection: String::new(),
            omarchy_theme: true,
        }
    }
}

fn config_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|d| d.config_dir().to_path_buf())
}

fn settings_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("sevpn").join("gui.toml"))
}

fn autostart_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("autostart").join(format!("{APP_ID}.desktop")))
}

impl GuiSettings {
    pub fn load() -> GuiSettings {
        settings_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| toml::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        if let Some(p) = settings_path() {
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(p, toml::to_string_pretty(self).unwrap_or_default());
        }
    }
}

pub fn autostart_enabled() -> bool {
    autostart_path().is_some_and(|p| p.exists())
}

/// Program to start: the installed command, or this binary during development.
fn exec_command() -> String {
    match std::env::current_exe() {
        Ok(p) if !p.starts_with("/usr") => format!("\"{}\"", p.display()),
        _ => "sevpn-gui".into(),
    }
}

pub fn set_autostart(enabled: bool) -> std::io::Result<()> {
    let Some(path) = autostart_path() else { return Ok(()) };
    if enabled {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(
            &path,
            format!(
                "[Desktop Entry]\nType=Application\nName=SoftEther VPN Client\n\
                 Exec={} --hidden\nIcon={APP_ID}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
                exec_command()
            ),
        )
    } else {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}
