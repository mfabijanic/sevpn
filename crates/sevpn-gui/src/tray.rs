//! Tray icon (StatusNotifierItem) through ksni.

use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
use ksni::{MenuItem, ToolTip, TrayMethods};
use rust_i18n::t;
use sevpn_core::api::{ConnState, ConnectionSummary};

use crate::APP_ID;
use crate::app::AppMsg;

pub struct Tray {
    pub connections: Vec<ConnectionSummary>,
    pub sender: relm4::Sender<AppMsg>,
    /// Icon directory during development (icons not installed).
    pub icon_dir: String,
}

impl Tray {
    fn overall(&self) -> ConnState {
        let states: Vec<ConnState> = self.connections.iter().map(|c| c.state).collect();
        if states.contains(&ConnState::Connected) {
            ConnState::Connected
        } else if states.iter().any(|s| s.is_busy() || *s == ConnState::Reconnecting) {
            ConnState::Connecting
        } else if states.contains(&ConnState::Failed) {
            ConnState::Failed
        } else {
            ConnState::Disconnected
        }
    }
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        APP_ID.into()
    }

    fn title(&self) -> String {
        t!("gui.app_name").into_owned()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::Communications
    }

    fn icon_theme_path(&self) -> String {
        self.icon_dir.clone()
    }

    fn icon_name(&self) -> String {
        let suffix = match self.overall() {
            ConnState::Connected => "connected",
            ConnState::Connecting => "connecting",
            ConnState::Failed => "error",
            _ => "disconnected",
        };
        format!("{APP_ID}-{suffix}")
    }

    fn tool_tip(&self) -> ToolTip {
        let description = self
            .connections
            .iter()
            .map(|c| {
                if c.bypass {
                    format!("{}: {} · {}", c.name, c.state.label(), t!("label.bypass_on"))
                } else {
                    format!("{}: {}", c.name, c.state.label())
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        ToolTip {
            title: t!("gui.tray_tooltip").into_owned(),
            description,
            icon_name: self.icon_name(),
            icon_pixmap: Vec::new(),
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.sender.emit(AppMsg::ShowWindow);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();
        for c in &self.connections {
            let name = c.name.clone();
            let active = c.state.is_active();
            let label = format!("{} — {}", c.name, c.state.label());
            let mut submenu: Vec<MenuItem<Self>> = Vec::new();
            if c.killswitch_held && !active {
                let name = c.name.clone();
                submenu.push(
                    StandardItem {
                        label: t!("gui.killswitch_unblock").into_owned(),
                        activate: Box::new(move |this: &mut Self| {
                            this.sender.emit(AppMsg::Disconnect(name.clone()));
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            if c.state == ConnState::Connected && (c.bypass_allowed || c.bypass) {
                let name = c.name.clone();
                let on = c.bypass;
                submenu.push(
                    CheckmarkItem {
                        label: t!("gui.bypass").into_owned(),
                        checked: on,
                        activate: Box::new(move |this: &mut Self| {
                            this.sender.emit(AppMsg::SetBypass(name.clone(), !on));
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            let action_label = if active { t!("gui.disconnect") } else { t!("gui.connect") };
            submenu.push(
                StandardItem {
                    label: action_label.into_owned(),
                    enabled: !c.state.is_busy(),
                    activate: Box::new(move |this: &mut Self| {
                        let msg = if active {
                            AppMsg::Disconnect(name.clone())
                        } else {
                            AppMsg::Connect(name.clone())
                        };
                        this.sender.emit(msg);
                    }),
                    ..Default::default()
                }
                .into(),
            );
            items.push(SubMenu { label, submenu, ..Default::default() }.into());
        }
        if !items.is_empty() {
            items.push(MenuItem::Separator);
        }
        items.push(
            StandardItem {
                label: t!("gui.open").into_owned(),
                activate: Box::new(|this: &mut Self| this.sender.emit(AppMsg::ShowWindow)),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: t!("gui.quit").into_owned(),
                icon_name: "application-exit".into(),
                activate: Box::new(|this: &mut Self| this.sender.emit(AppMsg::Quit)),
                ..Default::default()
            }
            .into(),
        );
        items
    }
}

/// Start the tray; `None` when no StatusNotifier host is running.
pub async fn spawn(tray: Tray) -> Option<ksni::Handle<Tray>> {
    match tray.spawn().await {
        Ok(handle) => Some(handle),
        Err(e) => {
            eprintln!("Tray not available: {e}");
            None
        }
    }
}
