//! Main window.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use adw::prelude::*;
use futures_util::StreamExt;
use relm4::{Component, ComponentParts, ComponentSender, RelmWidgetExt, adw, gtk};
use rust_i18n::t;
use sevpn_core::api::{ConnState, ConnectionSummary, ErrorCode, ErrorInfo, SevpnError, Status};
use sevpn_core::config::Connection;

use crate::dialogs::{self, FileKind};
use crate::settings::{self, GuiSettings};
use crate::tray::{self, Tray};
use crate::style;
use crate::{APP_ID, client};

pub struct AppInit {
    pub hidden: bool,
    pub settings: GuiSettings,
    pub icon_dir: String,
}

pub struct App {
    connections: Vec<ConnectionSummary>,
    selected: Option<String>,
    status: Option<Status>,
    daemon_error: Option<String>,
    settings: GuiSettings,
    tray: Option<ksni::Handle<Tray>>,
    start_hidden: bool,
    icon_dir: String,
    list_box: gtk::ListBox,
    toasts: adw::ToastOverlay,
    split: adw::NavigationSplitView,
}

#[derive(Debug)]
pub enum AppMsg {
    Select(String),
    /// The connect switch of the selected connection.
    SetConnected(bool),
    SetOmarchyTheme(bool),
    Connect(String),
    Disconnect(String),
    NewConnection,
    EditSelected,
    SaveConnection { name: String, toml: String, password: Option<String> },
    PasswordSelected,
    SetPassword(String, String),
    /// Lift a held kill switch.
    Unblock,
    /// Internet bypass on or off.
    SetBypass(String, bool),
    DeleteSelected,
    Delete(String),
    DiagnoseSelected,
    LogSelected,
    Import(FileKind),
    ImportFile(FileKind, PathBuf),
    ExportSelected(FileKind),
    ExportFile(FileKind, String, PathBuf),
    Preferences,
    About,
    SetLanguage(String),
    SetAutostart(bool),
    SetStartHidden(bool),
    ShowWindow,
    CloseRequested,
    Quit,
    Restart,
}

impl std::fmt::Debug for FileKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FileKind::Vpn => "Vpn",
            FileKind::Legacy => "Legacy",
        })
    }
}

pub struct TrayHandle(Option<ksni::Handle<Tray>>);

impl std::fmt::Debug for TrayHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Tray" } else { "NoTray" })
    }
}

#[derive(Debug)]
pub enum CmdOut {
    Tick,
    Listed(Result<Vec<ConnectionSummary>, String>),
    Status(String, Result<Box<Status>, String>),
    StateChanged { name: String, state: ConnState, error: Option<ErrorInfo> },
    /// Ok(Some(toast text)) / Err(error text).
    Done(Result<Option<String>, String>),
    EditLoaded(String, Result<String, String>),
    Text(String, Result<String, String>),
    Tray(TrayHandle),
}

fn since(ts: u64) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(ts);
    let s = now.saturating_sub(ts);
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

fn notify(summary: String, body: String) {
    relm4::spawn(async move {
        let _ = notify_rust::Notification::new()
            .appname(&t!("gui.app_name"))
            .icon(APP_ID)
            .summary(&summary)
            .body(&body)
            .show_async()
            .await;
    });
}

impl App {
    fn current(&self) -> Option<&ConnectionSummary> {
        let name = self.selected.as_ref()?;
        self.connections.iter().find(|c| &c.name == name)
    }

    fn selected_state(&self) -> ConnState {
        self.current().map(|c| c.state).unwrap_or_default()
    }

    /// Text of a status field; empty when not available.
    fn st(&self, f: impl Fn(&Status) -> String) -> String {
        self.status
            .as_ref()
            .filter(|s| Some(&s.name) == self.selected.as_ref())
            .map(f)
            .unwrap_or_default()
    }

    /// Connection whose kill switch still blocks traffic although the VPN is down.
    fn held(&self) -> Option<&ConnectionSummary> {
        self.connections.iter().find(|c| c.killswitch_held && !c.state.is_active())
    }

    /// The kill switch of the selected connection is on (no internet bypass then).
    fn killswitch_on(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|s| s.killswitch && Some(&s.name) == self.selected.as_ref())
    }

    fn summary_field(&self, f: impl Fn(&ConnectionSummary) -> String) -> String {
        self.current().map(f).unwrap_or_default()
    }

    fn rebuild_list(&self) {
        while let Some(child) = self.list_box.first_child() {
            self.list_box.remove(&child);
        }
        for c in &self.connections {
            // The sidebar is narrow: a short state here, the full one in the tooltip.
            let (label, detail, class) = if c.killswitch_held && !c.state.is_active() {
                (t!("gui.list_blocked").into_owned(), Some(t!("label.killswitch_held")), Some("error"))
            } else if c.bypass {
                (t!("gui.list_bypass").into_owned(), Some(t!("label.bypass_on")), Some("warning"))
            } else {
                (c.state.label(), None, None)
            };
            let mut tooltip = format!("{}:{}", c.server, c.port);
            if let Some(detail) = detail {
                tooltip.push('\n');
                tooltip.push_str(&detail);
            }
            let row = adw::ActionRow::builder()
                .title(&c.name)
                .title_lines(1)
                .tooltip_text(tooltip)
                .activatable(true)
                .build();
            let state = gtk::Label::new(Some(&label));
            state.set_ellipsize(gtk::pango::EllipsizeMode::End);
            state.set_max_width_chars(14);
            state.add_css_class("caption");
            state.add_css_class("state");
            if let Some(class) = class {
                state.add_css_class(class);
            }
            row.add_suffix(&state);
            row.set_widget_name(&c.name);
            let icon = gtk::Image::from_icon_name(match c.state {
                ConnState::Connected => "network-vpn-symbolic",
                ConnState::Failed => "dialog-error-symbolic",
                s if s.is_busy() || s == ConnState::Reconnecting => "network-vpn-acquiring-symbolic",
                _ => "network-vpn-disabled-symbolic",
            });
            if c.state == ConnState::Connected {
                icon.add_css_class("success");
            } else if c.state == ConnState::Failed {
                icon.add_css_class("error");
            }
            row.add_prefix(&icon);
            self.list_box.append(&row);
            if Some(&c.name) == self.selected.as_ref() {
                self.list_box.select_row(Some(&row));
            }
        }
    }

    fn update_tray(&self) {
        if let Some(handle) = &self.tray {
            let conns = self.connections.clone();
            let handle = handle.clone();
            relm4::spawn(async move {
                handle.update(|t| t.connections = conns).await;
            });
        }
    }

    fn refresh(&self, sender: &ComponentSender<Self>) {
        sender.oneshot_command(async { CmdOut::Listed(client::list().await) });
        if let Some(name) = self.selected.clone() {
            sender.oneshot_command(async move {
                let r = client::status(name.clone()).await.map(Box::new);
                CmdOut::Status(name, r)
            });
        }
    }

    fn toast(&self, text: &str) {
        self.toasts.add_toast(adw::Toast::new(text));
    }
}

#[relm4::component(pub)]
impl Component for App {
    type Init = AppInit;
    type Input = AppMsg;
    type Output = ();
    type CommandOutput = CmdOut;

    view! {
        #[root]
        main_window = adw::ApplicationWindow {
            set_title: Some(&t!("gui.app_name")),
            set_default_size: (820, 560),
            set_icon_name: Some(APP_ID),
            connect_close_request[sender] => move |_| {
                sender.input(AppMsg::CloseRequested);
                gtk::glib::Propagation::Stop
            },

            #[local_ref]
            toasts -> adw::ToastOverlay {
                #[local_ref]
                split -> adw::NavigationSplitView {
                    set_min_sidebar_width: 220.0,
                    set_max_sidebar_width: 280.0,

                    #[wrap(Some)]
                    set_sidebar = &adw::NavigationPage {
                        set_title: &t!("gui.connections"),

                        #[wrap(Some)]
                        set_child = &adw::ToolbarView {
                            add_top_bar = &adw::HeaderBar {
                                pack_start = &gtk::MenuButton {
                                    set_icon_name: "list-add-symbolic",
                                    set_tooltip_text: Some(&t!("gui.new_connection")),
                                    #[wrap(Some)]
                                    set_popover = &gtk::Popover {
                                        gtk::Box {
                                            set_orientation: gtk::Orientation::Vertical,
                                            gtk::Button {
                                                set_label: &t!("gui.new_connection"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::NewConnection,
                                            },
                                            gtk::Button {
                                                set_label: &t!("gui.import_vpn"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::Import(FileKind::Vpn),
                                            },
                                            gtk::Button {
                                                set_label: &t!("gui.import_legacy"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::Import(FileKind::Legacy),
                                            },
                                        },
                                    },
                                },
                                pack_end = &gtk::MenuButton {
                                    set_icon_name: "open-menu-symbolic",
                                    #[wrap(Some)]
                                    set_popover = &gtk::Popover {
                                        gtk::Box {
                                            set_orientation: gtk::Orientation::Vertical,
                                            gtk::Button {
                                                set_label: &t!("gui.preferences"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::Preferences,
                                            },
                                            gtk::Button {
                                                set_label: &t!("gui.about"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::About,
                                            },
                                            gtk::Button {
                                                set_label: &t!("gui.quit"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::Quit,
                                            },
                                        },
                                    },
                                },
                            },

                            #[wrap(Some)]
                            set_content = &gtk::Stack {
                                add_named[Some("list")] = &gtk::ScrolledWindow {
                                    set_vexpand: true,
                                    set_hscrollbar_policy: gtk::PolicyType::Never,
                                    #[local_ref]
                                    list_box -> gtk::ListBox {
                                        add_css_class: "navigation-sidebar",
                                        add_css_class: "compact",
                                        connect_row_activated[sender] => move |_, row| {
                                            sender.input(AppMsg::Select(row.widget_name().to_string()));
                                        },
                                    },
                                },
                                add_named[Some("empty")] = &adw::StatusPage {
                                    set_icon_name: Some(APP_ID),
                                    set_title: &t!("gui.no_connections_title"),
                                    set_description: Some(&t!("gui.no_connections_body")),
                                    #[wrap(Some)]
                                    set_child = &gtk::Button {
                                        set_label: &t!("gui.import_vpn"),
                                        set_halign: gtk::Align::Center,
                                        add_css_class: "pill",
                                        add_css_class: "suggested-action",
                                        connect_clicked => AppMsg::Import(FileKind::Vpn),
                                    },
                                },
                                add_named[Some("daemon")] = &adw::StatusPage {
                                    set_icon_name: Some("dialog-warning-symbolic"),
                                    set_title: &t!("gui.daemon_unavailable"),
                                    #[watch]
                                    set_description: model.daemon_error.as_deref(),
                                },

                                #[watch]
                                set_visible_child_name: if model.daemon_error.is_some() {
                                    "daemon"
                                } else if model.connections.is_empty() {
                                    "empty"
                                } else {
                                    "list"
                                },
                            },
                        },
                    },

                    #[wrap(Some)]
                    set_content = &adw::NavigationPage {
                        set_title: &t!("gui.app_name"),
                        set_tag: Some("details"),

                        #[wrap(Some)]
                        set_child = &adw::ToolbarView {
                            add_top_bar = &adw::HeaderBar {
                                #[wrap(Some)]
                                set_title_widget = &adw::WindowTitle {
                                    #[watch]
                                    set_title: model.selected.as_deref().unwrap_or(""),
                                    #[watch]
                                    set_subtitle: &model.summary_field(|c| c.state.label()),
                                },
                                pack_end = &gtk::MenuButton {
                                    set_icon_name: "view-more-symbolic",
                                    set_tooltip_text: Some(&t!("gui.more")),
                                    #[watch]
                                    set_visible: model.selected.is_some(),
                                    #[wrap(Some)]
                                    set_popover = &gtk::Popover {
                                        gtk::Box {
                                            set_orientation: gtk::Orientation::Vertical,
                                            gtk::Button {
                                                set_label: &t!("gui.edit"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::EditSelected,
                                            },
                                            gtk::Button {
                                                set_label: &t!("gui.password"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::PasswordSelected,
                                            },
                                            gtk::Button {
                                                set_label: &t!("gui.diagnostics"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::DiagnoseSelected,
                                            },
                                            gtk::Button {
                                                set_label: &t!("gui.log"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::LogSelected,
                                            },
                                            gtk::Separator {},
                                            gtk::Button {
                                                set_label: &t!("gui.export_vpn"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::ExportSelected(FileKind::Vpn),
                                            },
                                            gtk::Button {
                                                set_label: &t!("gui.export_legacy"),
                                                add_css_class: "flat",
                                                connect_clicked => AppMsg::ExportSelected(FileKind::Legacy),
                                            },
                                            gtk::Separator {},
                                            gtk::Button {
                                                set_label: &t!("gui.delete"),
                                                add_css_class: "flat",
                                                add_css_class: "error",
                                                connect_clicked => AppMsg::DeleteSelected,
                                            },
                                        },
                                    },
                                },
                                pack_end = &gtk::Box {
                                    set_spacing: 8,
                                    #[watch]
                                    set_visible: model.selected.is_some(),
                                    adw::Spinner {
                                        #[watch]
                                        set_visible: model.selected_state().is_busy()
                                            || model.selected_state() == ConnState::Reconnecting,
                                    },
                                    gtk::Switch {
                                        set_valign: gtk::Align::Center,
                                        #[watch]
                                        set_active: model.selected_state().is_active(),
                                        #[watch]
                                        set_sensitive: !model.selected_state().is_busy(),
                                        #[watch]
                                        set_tooltip_text: Some(&if model.selected_state().is_active() {
                                            t!("gui.disconnect")
                                        } else {
                                            t!("gui.connect")
                                        }),
                                        connect_state_set[sender] => move |_, on| {
                                            sender.input(AppMsg::SetConnected(on));
                                            gtk::glib::Propagation::Proceed
                                        },
                                    },
                                },
                            },
                            add_top_bar = &adw::Banner {
                                set_button_label: Some(&t!("gui.killswitch_unblock")),
                                #[watch]
                                set_title: &model
                                    .held()
                                    .map(|c| t!("gui.killswitch_held", name = c.name).into_owned())
                                    .unwrap_or_default(),
                                #[watch]
                                set_revealed: model.held().is_some(),
                                connect_button_clicked => AppMsg::Unblock,
                            },

                            #[wrap(Some)]
                            set_content = &gtk::Stack {
                                add_named[Some("none")] = &adw::StatusPage {
                                    set_icon_name: Some("network-vpn-symbolic"),
                                    set_title: &t!("gui.select_connection"),
                                },
                                add_named[Some("details")] = &gtk::ScrolledWindow {
                                    set_hscrollbar_policy: gtk::PolicyType::Never,
                                    adw::Clamp {
                                        set_maximum_size: 1100,
                                        // Pixels: a small text scale must not narrow the content.
                                        set_unit: adw::LengthUnit::Px,
                                        set_tightening_threshold: 760,
                                        gtk::Box {
                                            set_orientation: gtk::Orientation::Vertical,
                                            add_css_class: "compact",
                                            set_spacing: 18,
                                            set_margin_all: 16,

                                            adw::PreferencesGroup {
                                                set_title: &t!("gui.group_status"),
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.state"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.summary_field(|c| c.state.label()),
                                                    },
                                                },
                                                adw::SwitchRow {
                                                    set_title: &t!("gui.bypass"),
                                                    #[watch]
                                                    set_subtitle: &if model.killswitch_on() {
                                                        t!("gui.bypass_killswitch_hint")
                                                    } else {
                                                        t!("gui.bypass_hint")
                                                    },
                                                    #[watch]
                                                    set_visible: model.current().is_some_and(|c| {
                                                        c.state == ConnState::Connected && (c.bypass_allowed || c.bypass)
                                                    }),
                                                    #[watch]
                                                    set_sensitive: !model.killswitch_on() || model.current().is_some_and(|c| c.bypass),
                                                    #[watch]
                                                    set_active: model.current().is_some_and(|c| c.bypass),
                                                    connect_active_notify[sender] => move |row| {
                                                        // Empty name: the selected connection.
                                                        sender.input(AppMsg::SetBypass(String::new(), row.is_active()));
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "property",
                                                    set_title: &t!("label.error"),
                                                    #[watch]
                                                    set_subtitle: &model.summary_field(|c| c.error.as_ref().map(|e| e.message()).unwrap_or_default()),
                                                    #[watch]
                                                    set_visible: model.current().is_some_and(|c| c.error.is_some()),
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.server"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.summary_field(|c| format!("{}:{}", c.server, c.port)),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.hub"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.summary_field(|c| c.hub.clone()),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.username"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.summary_field(|c| c.username.clone()),
                                                    },
                                                },
                                            },

                                            adw::PreferencesGroup {
                                                set_title: &t!("gui.group_session"),
                                                #[watch]
                                                set_visible: model.selected_state().is_active(),
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.session"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.session.status.clone()),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.connected_since"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.connected_since.map(since).unwrap_or_default()),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.protocol"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.session.protocol.clone()),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.udp_acceleration"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| {
                                                            s.session.udp_acceleration_state().text_key()
                                                                .map(|k| t!(k).into_owned())
                                                                .unwrap_or_else(|| s.session.udp_acceleration.clone())
                                                        }),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.sent"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.session.bytes_sent.clone()),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.received"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.session.bytes_received.clone()),
                                                    },
                                                },
                                            },

                                            adw::PreferencesGroup {
                                                set_title: &t!("gui.group_network"),
                                                #[watch]
                                                set_visible: model.selected_state().is_active(),
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.interface"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.interface.clone()),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.addresses"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.net.addresses.join("\n")),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.gateway"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.net.gateway.clone()),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.dns"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.net.dns.join("\n")),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.search"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.net.search.join("\n")),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.routes"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.net.routes.join("\n")),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.backend"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_selectable: true,
                                                        set_xalign: 1.0,
                                                        set_wrap: true,
                                                        set_wrap_mode: gtk::pango::WrapMode::Word,
                                                        set_justify: gtk::Justification::Right,
                                                        #[watch]
                                                        set_label: &model.st(|s| s.net.backend.clone()),
                                                    },
                                                },
                                                adw::ActionRow {
                                                    add_css_class: "info",
                                                    set_title: &t!("label.ipv6_leak"),
                                                    add_suffix = &gtk::Label {
                                                        add_css_class: "value",
                                                        set_label: &t!("label.blocked"),
                                                    },
                                                    #[watch]
                                                    set_visible: model.status.as_ref().is_some_and(|s| {
                                                        s.ipv6_leak_blocked && Some(&s.name) == model.selected.as_ref()
                                                    }),
                                                },
                                            },

                                        },
                                    },
                                },

                                #[watch]
                                set_visible_child_name: if model.current().is_some() { "details" } else { "none" },
                            },
                        },
                    },
                },
            },
        }
    }

    fn init(init: Self::Init, root: Self::Root, sender: ComponentSender<Self>) -> ComponentParts<Self> {
        let list_box = gtk::ListBox::new();
        let toasts = adw::ToastOverlay::new();
        let split = adw::NavigationSplitView::new();

        let model = App {
            connections: Vec::new(),
            selected: (!init.settings.last_connection.is_empty()).then(|| init.settings.last_connection.clone()),
            status: None,
            daemon_error: None,
            start_hidden: init.hidden || init.settings.start_hidden,
            settings: init.settings,
            tray: None,
            icon_dir: init.icon_dir,
            list_box: list_box.clone(),
            toasts: toasts.clone(),
            split: split.clone(),
        };
        let widgets = view_output!();
        style::init(model.settings.omarchy_theme);

        // Narrow windows: show one pane at a time.
        let bp = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
            adw::BreakpointConditionLengthType::MaxWidth,
            640.0,
            adw::LengthUnit::Sp,
        ));
        bp.add_setter(&split, "collapsed", Some(&true.to_value()));
        root.add_breakpoint(bp);

        // Later launches of the program show the window.
        {
            let sender = sender.clone();
            relm4::main_application().connect_activate(move |_| sender.input(AppMsg::ShowWindow));
        }

        // Tray icon.
        {
            let tray = Tray {
                connections: Vec::new(),
                sender: sender.input_sender().clone(),
                icon_dir: model.icon_dir.clone(),
            };
            sender.oneshot_command(async move { CmdOut::Tray(TrayHandle(tray::spawn(tray).await)) });
        }

        // Daemon state changes.
        sender.command(|out, shutdown| {
            shutdown
                .register(async move {
                    loop {
                        if let Ok(proxy) = client::proxy().await
                            && let Ok(mut stream) = proxy.receive_state_changed().await
                        {
                            while let Some(sig) = stream.next().await {
                                if let Ok(a) = sig.args() {
                                    let error = (!a.error_code.is_empty()).then(|| ErrorInfo {
                                        code: ErrorCode::parse(&a.error_code),
                                        param: a.error_param.clone(),
                                    });
                                    out.emit(CmdOut::StateChanged {
                                        name: a.name.clone(),
                                        state: ConnState::parse(&a.state),
                                        error,
                                    });
                                }
                            }
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                })
                .drop_on_shutdown()
        });

        // Periodic refresh (statistics, daemon restarts).
        sender.command(|out, shutdown| {
            shutdown
                .register(async move {
                    loop {
                        out.emit(CmdOut::Tick);
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                })
                .drop_on_shutdown()
        });

        // Development aid: open a dialog at start (screenshots without input devices).
        #[cfg(debug_assertions)]
        if let Ok(what) = std::env::var("SEVPN_GUI_DEBUG_OPEN") {
            let msg = match what.as_str() {
                "new" => Some(AppMsg::NewConnection),
                "edit" => Some(AppMsg::EditSelected),
                "password" => Some(AppMsg::PasswordSelected),
                "delete" => Some(AppMsg::DeleteSelected),
                "diag" => Some(AppMsg::DiagnoseSelected),
                "prefs" => Some(AppMsg::Preferences),
                "about" => Some(AppMsg::About),
                _ => None,
            };
            if let Some(msg) = msg {
                let sender = sender.clone();
                gtk::glib::timeout_add_local_once(Duration::from_millis(1500), move || sender.input(msg));
            }
        }

        ComponentParts { model, widgets }
    }

    fn update(&mut self, msg: AppMsg, sender: ComponentSender<Self>, root: &Self::Root) {
        let input = sender.input_sender().clone();
        match msg {
            AppMsg::Select(name) => {
                if self.selected.as_ref() != Some(&name) {
                    self.status = None;
                    self.selected = Some(name.clone());
                    self.settings.last_connection = name;
                    self.settings.save();
                }
                self.split.set_show_content(true);
                self.refresh(&sender);
            }
            AppMsg::SetConnected(on) => {
                // The switch also reports values set from the model.
                if let Some(c) = self.current()
                    && c.state.is_active() != on
                    && !c.state.is_busy()
                {
                    sender.input(if on { AppMsg::Connect(c.name.clone()) } else { AppMsg::Disconnect(c.name.clone()) });
                }
            }
            AppMsg::SetOmarchyTheme(on) => {
                self.settings.omarchy_theme = on;
                self.settings.save();
                style::set_follow_omarchy(on);
            }
            AppMsg::Connect(name) => {
                if let Some(c) = self.connections.iter_mut().find(|c| c.name == name) {
                    c.state = ConnState::Connecting;
                    c.error = None;
                }
                sender.oneshot_command(async move {
                    CmdOut::Done(client::call(|p| async move { p.connect(&name).await }).await.map(|_| None))
                });
            }
            AppMsg::Disconnect(name) => {
                if let Some(c) = self.connections.iter_mut().find(|c| c.name == name) {
                    c.state = ConnState::Disconnecting;
                }
                sender.oneshot_command(async move {
                    CmdOut::Done(client::call(|p| async move { p.disconnect(&name).await }).await.map(|_| None))
                });
            }
            AppMsg::NewConnection => {
                dialogs::connection_editor(root, None, Connection::default(), input);
            }
            AppMsg::EditSelected => {
                if let Some(name) = self.selected.clone() {
                    sender.oneshot_command(async move {
                        let r = client::call(|p| {
                            let name = name.clone();
                            async move { p.get_connection(&name).await }
                        })
                        .await;
                        CmdOut::EditLoaded(name, r)
                    });
                }
            }
            AppMsg::SaveConnection { name, toml, password } => {
                sender.oneshot_command(async move {
                    let r = client::call(|p| async move {
                        p.save_connection(&name, &toml).await?;
                        if let Some(pw) = password {
                            p.set_password(&name, &pw).await?;
                        }
                        Ok(())
                    })
                    .await;
                    CmdOut::Done(r.map(|_| Some(t!("gui.saved").into_owned())))
                });
            }
            AppMsg::PasswordSelected => {
                if let Some(name) = self.selected.clone() {
                    dialogs::password(root, name, input);
                }
            }
            AppMsg::SetPassword(name, pw) => {
                sender.oneshot_command(async move {
                    let r = client::call(|p| async move { p.set_password(&name, &pw).await }).await;
                    CmdOut::Done(r.map(|_| Some(t!("gui.password_saved").into_owned())))
                });
            }
            AppMsg::Unblock => {
                if let Some(c) = self.held() {
                    sender.input(AppMsg::Disconnect(c.name.clone()));
                }
            }
            AppMsg::SetBypass(name, on) => {
                // From the window: the selected connection.
                let name = if name.is_empty() { self.selected.clone().unwrap_or_default() } else { name };
                let Some(c) = self.connections.iter_mut().find(|c| c.name == name) else { return };
                // The switch also reports values set from the model.
                if c.bypass == on {
                    return;
                }
                c.bypass = on;
                let visible = root.is_visible();
                sender.oneshot_command(async move {
                    let r = client::call(|p| {
                        let name = name.clone();
                        async move { p.set_bypass(&name, on).await }
                    })
                    .await;
                    CmdOut::Done(r.map(|_| {
                        let text = if on {
                            t!("gui.bypass_on", name = name)
                        } else {
                            t!("gui.bypass_off", name = name)
                        }
                        .into_owned();
                        if !visible {
                            notify(text.clone(), String::new());
                        }
                        Some(text)
                    }))
                });
            }
            AppMsg::DeleteSelected => {
                if let Some(name) = self.selected.clone() {
                    dialogs::confirm_delete(root, name, input);
                }
            }
            AppMsg::Delete(name) => {
                if self.selected.as_ref() == Some(&name) {
                    self.selected = None;
                    self.status = None;
                }
                sender.oneshot_command(async move {
                    let r = client::call(|p| async move { p.delete_connection(&name).await }).await;
                    CmdOut::Done(r.map(|_| Some(t!("gui.deleted").into_owned())))
                });
            }
            AppMsg::DiagnoseSelected => {
                if let Some(name) = self.selected.clone() {
                    sender.oneshot_command(async move {
                        let r = client::call(|p| {
                            let name = name.clone();
                            async move { p.diagnose(&name).await }
                        })
                        .await;
                        CmdOut::Text(t!("gui.diagnostics_title", name = name).into_owned(), r)
                    });
                }
            }
            AppMsg::LogSelected => {
                if let Some(name) = self.selected.clone() {
                    sender.oneshot_command(async move {
                        let r = client::call(|p| {
                            let name = name.clone();
                            async move { p.get_log(&name, 300).await }
                        })
                        .await;
                        CmdOut::Text(t!("gui.log_title", name = name).into_owned(), r)
                    });
                }
            }
            AppMsg::Import(kind) => {
                dialogs::choose_import_file(root.upcast_ref(), kind, input);
            }
            AppMsg::ImportFile(kind, path) => {
                let contents = match std::fs::read_to_string(&path) {
                    Ok(c) => c,
                    Err(e) => {
                        self.toast(&format!("{}: {e}", path.display()));
                        return;
                    }
                };
                let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                sender.oneshot_command(async move {
                    let r = client::call(|p| async move {
                        match kind {
                            FileKind::Vpn => p.import_vpn_file("", &contents).await,
                            FileKind::Legacy => p.import_legacy(&stem, &contents).await,
                        }
                    })
                    .await;
                    CmdOut::Done(r.map(|name| Some(t!("gui.imported", name = name).into_owned())))
                });
            }
            AppMsg::ExportSelected(kind) => {
                if let Some(name) = self.selected.clone() {
                    dialogs::choose_export_file(root.upcast_ref(), kind, name, input);
                }
            }
            AppMsg::ExportFile(kind, name, path) => {
                sender.oneshot_command(async move {
                    let r = client::call(|p| {
                        let name = name.clone();
                        async move {
                            match kind {
                                FileKind::Vpn => p.export_vpn_file(&name).await,
                                FileKind::Legacy => {
                                    let toml = p.get_connection(&name).await?;
                                    let conn = Connection::from_toml(&toml)
                                        .map_err(|e| SevpnError::new(e.code, e.field))?;
                                    Ok(sevpn_core::import::to_legacy(&name, &conn))
                                }
                            }
                        }
                    })
                    .await
                    .and_then(|text| {
                        use std::os::unix::fs::OpenOptionsExt;
                        std::fs::OpenOptions::new()
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .mode(0o600)
                            .open(&path)
                            .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()))
                            .map_err(|e| format!("{}: {e}", path.display()))
                    });
                    CmdOut::Done(r.map(|()| {
                        Some(t!("gui.exported", name = name, path = path.display()).into_owned())
                    }))
                });
            }
            AppMsg::Preferences => dialogs::preferences(root, &self.settings, input),
            AppMsg::About => dialogs::about(root),
            AppMsg::SetLanguage(lang) => {
                if self.settings.language != lang {
                    self.settings.language = lang;
                    self.settings.save();
                    let toast = adw::Toast::builder()
                        .title(t!("gui.pref_restart").as_ref())
                        .button_label(t!("gui.restart").as_ref())
                        .timeout(0)
                        .build();
                    let input = input.clone();
                    toast.connect_button_clicked(move |_| input.emit(AppMsg::Restart));
                    self.toasts.add_toast(toast);
                }
            }
            AppMsg::SetAutostart(on) => {
                if let Err(e) = settings::set_autostart(on) {
                    self.toast(&e.to_string());
                }
            }
            AppMsg::SetStartHidden(on) => {
                self.settings.start_hidden = on;
                self.settings.save();
            }
            AppMsg::ShowWindow => {
                root.set_visible(true);
                root.present();
            }
            AppMsg::CloseRequested => {
                if self.tray.is_some() {
                    root.set_visible(false);
                } else {
                    relm4::main_application().quit();
                }
            }
            AppMsg::Quit => relm4::main_application().quit(),
            AppMsg::Restart => {
                use std::os::unix::process::CommandExt;
                if let Ok(exe) = std::env::current_exe() {
                    // exec releases the single-instance name (D-Bus fds are close-on-exec).
                    let err = std::process::Command::new(exe).exec();
                    self.toast(&err.to_string());
                }
            }
        }
    }

    fn update_cmd(&mut self, msg: CmdOut, sender: ComponentSender<Self>, root: &Self::Root) {
        match msg {
            CmdOut::Tick => {
                if root.is_visible() || self.tray.is_some() {
                    self.refresh(&sender);
                }
            }
            CmdOut::Listed(Ok(list)) => {
                self.daemon_error = None;
                let changed = list != self.connections;
                self.connections = list;
                if self.selected.is_none() && self.connections.len() == 1 {
                    self.selected = Some(self.connections[0].name.clone());
                }
                if let Some(sel) = &self.selected
                    && !self.connections.iter().any(|c| &c.name == sel)
                {
                    self.selected = None;
                }
                if changed {
                    self.rebuild_list();
                    self.update_tray();
                }
            }
            CmdOut::Listed(Err(e)) => {
                if self.daemon_error.as_ref() != Some(&e) {
                    self.daemon_error = Some(e);
                    self.connections.clear();
                    self.rebuild_list();
                    self.update_tray();
                }
            }
            CmdOut::Status(name, Ok(st)) => {
                if self.selected.as_ref() == Some(&name) {
                    self.status = Some(*st);
                }
            }
            CmdOut::Status(_, Err(_)) => {}
            CmdOut::StateChanged { name, state, error } => {
                let previous = self.connections.iter().find(|c| c.name == name).map(|c| c.state);
                match state {
                    ConnState::Connected if previous != Some(ConnState::Connected) => {
                        notify(t!("gui.notify_connected", name = name).into_owned(), String::new());
                    }
                    ConnState::Failed => {
                        let body = error.as_ref().map(|e| e.message()).unwrap_or_default();
                        notify(t!("gui.notify_failed", name = name).into_owned(), body);
                    }
                    ConnState::Reconnecting if previous == Some(ConnState::Connected) => {
                        notify(t!("gui.notify_reconnecting", name = name).into_owned(), String::new());
                    }
                    ConnState::Disconnected if previous == Some(ConnState::Disconnecting) => {
                        notify(t!("gui.notify_disconnected", name = name).into_owned(), String::new());
                    }
                    _ => {}
                }
                if let Some(c) = self.connections.iter_mut().find(|c| c.name == name) {
                    c.state = state;
                    c.error = error;
                }
                self.rebuild_list();
                self.update_tray();
                self.refresh(&sender);
            }
            CmdOut::Done(Ok(toast)) => {
                if let Some(t) = toast {
                    self.toast(&t);
                }
                self.refresh(&sender);
            }
            CmdOut::Done(Err(e)) => {
                self.toast(&e);
                self.refresh(&sender);
            }
            CmdOut::EditLoaded(name, Ok(text)) => match Connection::from_toml(&text) {
                Ok(conn) => dialogs::connection_editor(root, Some(name), conn, sender.input_sender().clone()),
                Err(e) => self.toast(&e.code.message(&e.field)),
            },
            CmdOut::EditLoaded(_, Err(e)) => self.toast(&e),
            CmdOut::Text(title, Ok(text)) => dialogs::text(root, &title, &text),
            CmdOut::Text(_, Err(e)) => self.toast(&e),
            CmdOut::Tray(TrayHandle(handle)) => {
                self.tray = handle;
                self.update_tray();
                // Without a tray the window is the only way to use the program.
                if !self.start_hidden || self.tray.is_none() {
                    root.present();
                }
            }
        }
    }
}
