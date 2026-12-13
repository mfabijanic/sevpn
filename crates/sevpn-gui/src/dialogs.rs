//! Dialogs built with libadwaita widgets.


use adw::prelude::*;
use relm4::{Sender, adw, gtk};
use rust_i18n::t;
use sevpn_core::config::{AuthType, Connection, Ipv6Mode, RouteMode};
use sevpn_core::import::sanitize_nic;

use crate::APP_ID;
use crate::app::AppMsg;
use crate::settings;

fn split_list(text: &str) -> Vec<String> {
    text.split([',', ' ', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// A row with the title on the left and `control` on the right, as in the main window.
fn field_row(title: &str, control: &impl IsA<gtk::Widget>) -> adw::ActionRow {
    control.set_valign(gtk::Align::Center);
    let row = adw::ActionRow::builder().title(title).build();
    row.add_css_class("field");
    row.add_suffix(control);
    row.set_activatable_widget(Some(control));
    row
}

fn entry(title: &str, value: &str) -> (adw::ActionRow, gtk::Entry) {
    let entry = gtk::Entry::builder().text(value).width_request(240).build();
    (field_row(title, &entry), entry)
}

fn spin(title: &str, value: f64, min: f64, max: f64) -> (adw::ActionRow, gtk::SpinButton) {
    let spin = gtk::SpinButton::with_range(min, max, 1.0);
    spin.set_numeric(true);
    spin.set_width_chars(6);
    spin.set_value(value);
    (field_row(title, &spin), spin)
}

fn switch(title: &str, subtitle: Option<&str>, active: bool) -> adw::SwitchRow {
    let row = adw::SwitchRow::builder().title(title).active(active).build();
    if let Some(s) = subtitle {
        row.set_subtitle(s);
    }
    row
}

fn combo(title: &str, items: &[String], selected: u32) -> adw::ComboRow {
    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
    let row = adw::ComboRow::builder()
        .title(title)
        .model(&gtk::StringList::new(&refs))
        .build();
    row.set_selected(selected);
    row
}

fn group(title: &str, rows: &[&gtk::Widget]) -> adw::PreferencesGroup {
    let g = adw::PreferencesGroup::builder().title(title).build();
    for r in rows {
        g.add(*r);
    }
    g
}

/// Dialog with a header bar (Cancel / primary button) around `content`.
fn framed_dialog(
    title: &str,
    content: &impl IsA<gtk::Widget>,
    primary: Option<&gtk::Button>,
) -> (adw::Dialog, adw::ToastOverlay, adw::HeaderBar) {
    let dialog = adw::Dialog::builder()
        .title(title)
        .content_width(620)
        .content_height(640)
        .css_classes(["compact"])
        .build();
    let header = adw::HeaderBar::new();
    if let Some(btn) = primary {
        header.set_show_end_title_buttons(false);
        header.set_show_start_title_buttons(false);
        let cancel = gtk::Button::with_label(&t!("gui.cancel"));
        let d = dialog.clone();
        cancel.connect_clicked(move |_| {
            d.close();
        });
        header.pack_start(&cancel);
        header.pack_end(btn);
    }
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(content));
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&toasts));
    dialog.set_child(Some(&view));
    (dialog, toasts, header)
}

/// Create (`name == None`) or edit a connection.
pub fn connection_editor(parent: &impl IsA<gtk::Widget>, name: Option<String>, conn: Connection, sender: Sender<AppMsg>) {
    let is_new = name.is_none();

    let (name_field, name_row) = entry(&t!("gui.field_name"), name.as_deref().unwrap_or(""));
    name_field.set_sensitive(is_new);
    let (server_field, server) = entry(&t!("gui.field_server"), &conn.server);
    let (server_ip_field, server_ip) = entry(&t!("gui.field_server_ip"), &conn.server_ip);
    server_ip.set_placeholder_text(Some(&t!("gui.optional")));
    let (port_field, port) = spin(&t!("gui.field_port"), f64::from(conn.port), 1.0, 65535.0);
    let (hub_field, hub) = entry(&t!("gui.field_hub"), &conn.hub);

    let (username_field, username) = entry(&t!("gui.field_username"), &conn.username);
    let password = gtk::PasswordEntry::builder().show_peek_icon(true).width_request(240).build();
    let password_field = field_row(&t!("gui.field_password"), &password);
    password_field.set_visible(is_new);
    let auth = combo(
        &t!("gui.field_auth_type"),
        &[t!("gui.auth_standard").into_owned(), t!("gui.auth_radius").into_owned()],
        if conn.auth_type == AuthType::Radius { 1 } else { 0 },
    );

    let (nic_field, nic) = entry(&t!("gui.field_nic"), &conn.nic);
    nic_field.set_tooltip_text(Some(&t!("gui.field_nic_hint")));

    let route_mode = combo(
        &t!("gui.field_route_mode"),
        &[
            t!("gui.route_auto").into_owned(),
            t!("gui.route_full").into_owned(),
            t!("gui.route_split").into_owned(),
        ],
        match conn.route_mode {
            RouteMode::Auto => 0,
            RouteMode::Full => 1,
            RouteMode::Split => 2,
        },
    );
    let (routes_field, routes) = entry(&t!("gui.field_routes"), &conn.routes.join(", "));
    routes_field.set_tooltip_text(Some(&t!("gui.field_routes_hint")));
    let allow_lan = switch(&t!("gui.field_allow_lan"), Some(&t!("gui.field_allow_lan_hint")), conn.allow_lan);
    let (local_networks_field, local_networks) =
        entry(&t!("gui.field_local_networks"), &conn.local_networks.join(", "));
    local_networks_field.set_tooltip_text(Some(&t!("gui.field_local_networks_hint")));
    local_networks_field.set_sensitive(conn.allow_lan);
    {
        let networks = local_networks_field.clone();
        allow_lan.connect_active_notify(move |row| networks.set_sensitive(row.is_active()));
    }
    let (metric_field, metric) = spin(&t!("gui.field_metric"), f64::from(conn.default_metric), 1.0, 9999.0);
    let ipv6 = combo(
        &t!("gui.field_ipv6"),
        &[t!("gui.ipv6_auto").into_owned(), t!("gui.ipv6_disabled").into_owned()],
        if conn.ipv6 == Ipv6Mode::Disabled { 1 } else { 0 },
    );
    let block_ipv6_leak = switch(
        &t!("gui.field_block_ipv6_leak"),
        Some(&t!("gui.field_block_ipv6_leak_hint")),
        conn.block_ipv6_leak,
    );
    // Only meaningful when the default route can go through the VPN.
    block_ipv6_leak.set_sensitive(conn.route_mode != RouteMode::Split);
    {
        let leak = block_ipv6_leak.clone();
        route_mode.connect_selected_notify(move |row| leak.set_sensitive(row.selected() != 2));
    }

    let use_dhcp_dns = switch(&t!("gui.field_use_dhcp_dns"), None, conn.use_dhcp_dns);
    let (dns_servers_field, dns_servers) = entry(&t!("gui.field_dns_servers"), &conn.dns_servers.join(", "));
    dns_servers_field.set_tooltip_text(Some(&t!("gui.list_hint")));
    let (dns_search_field, dns_search) = entry(&t!("gui.field_dns_search"), &conn.dns_search.join(", "));
    dns_search_field.set_tooltip_text(Some(&t!("gui.list_hint")));
    let dns_default = switch(&t!("gui.field_dns_default_route"), None, conn.dns_default_route);

    let killswitch = switch(&t!("gui.field_killswitch"), Some(&t!("gui.field_killswitch_hint")), conn.killswitch);
    let allow_bypass = switch(&t!("gui.field_allow_bypass"), Some(&t!("gui.field_allow_bypass_hint")), conn.allow_bypass);
    // Never together with the kill switch.
    allow_bypass.set_sensitive(!conn.killswitch);
    {
        let bypass = allow_bypass.clone();
        killswitch.connect_active_notify(move |row| bypass.set_sensitive(!row.is_active()));
    }
    let (connect_timeout_field, connect_timeout) =
        spin(&t!("gui.field_connect_timeout"), f64::from(conn.connect_timeout), 5.0, 600.0);
    let (dhcp_timeout_field, dhcp_timeout) =
        spin(&t!("gui.field_dhcp_timeout"), f64::from(conn.dhcp_timeout), 5.0, 600.0);
    let (retry_count_field, retry_count) = spin(&t!("gui.field_retry_count"), f64::from(conn.retry_count), 0.0, 9999.0);
    let (retry_interval_field, retry_interval) =
        spin(&t!("gui.field_retry_interval"), f64::from(conn.retry_interval), 1.0, 3600.0);

    // Suggest the adapter name from the connection name.
    if is_new {
        let nic = nic.clone();
        name_row.connect_changed(move |e| {
            nic.set_text(&sanitize_nic(&e.text()));
        });
    }

    let page = adw::PreferencesPage::new();
    page.add(&group(
        &t!("gui.group_server"),
        &[
            name_field.upcast_ref(),
            server_field.upcast_ref(),
            port_field.upcast_ref(),
            hub_field.upcast_ref(),
            server_ip_field.upcast_ref(),
        ],
    ));
    page.add(&group(
        &t!("gui.group_auth"),
        &[username_field.upcast_ref(), password_field.upcast_ref(), auth.upcast_ref()],
    ));
    page.add(&group(
        &t!("gui.group_routing"),
        &[
            nic_field.upcast_ref(),
            route_mode.upcast_ref(),
            routes_field.upcast_ref(),
            allow_lan.upcast_ref(),
            local_networks_field.upcast_ref(),
            metric_field.upcast_ref(),
            ipv6.upcast_ref(),
            block_ipv6_leak.upcast_ref(),
        ],
    ));
    page.add(&group(
        &t!("gui.group_dns"),
        &[
            use_dhcp_dns.upcast_ref(),
            dns_servers_field.upcast_ref(),
            dns_search_field.upcast_ref(),
            dns_default.upcast_ref(),
        ],
    ));
    page.add(&group(
        &t!("gui.group_advanced"),
        &[
            killswitch.upcast_ref(),
            allow_bypass.upcast_ref(),
            connect_timeout_field.upcast_ref(),
            dhcp_timeout_field.upcast_ref(),
            retry_count_field.upcast_ref(),
            retry_interval_field.upcast_ref(),
        ],
    ));

    let save = gtk::Button::with_label(&t!("gui.save"));
    save.add_css_class("suggested-action");
    let title = name.clone().unwrap_or_else(|| t!("gui.new_connection").into_owned());
    let (dialog, toasts, _) = framed_dialog(&title, &page, Some(&save));

    let base = conn;
    let d = dialog.clone();
    save.connect_clicked(move |_| {
        let conn_name = name_row.text().trim().to_string();
        let conn = Connection {
            server: server.text().trim().to_string(),
            server_ip: server_ip.text().trim().to_string(),
            port: port.value() as u16,
            hub: hub.text().trim().to_string(),
            username: username.text().trim().to_string(),
            auth_type: if auth.selected() == 1 { AuthType::Radius } else { AuthType::Standard },
            nic: nic.text().trim().to_string(),
            route_mode: match route_mode.selected() {
                1 => RouteMode::Full,
                2 => RouteMode::Split,
                _ => RouteMode::Auto,
            },
            routes: split_list(&routes.text()),
            allow_lan: allow_lan.is_active(),
            local_networks: split_list(&local_networks.text()),
            default_metric: metric.value() as u32,
            ipv6: if ipv6.selected() == 1 { Ipv6Mode::Disabled } else { Ipv6Mode::Auto },
            block_ipv6_leak: block_ipv6_leak.is_active(),
            use_dhcp_dns: use_dhcp_dns.is_active(),
            dns_servers: split_list(&dns_servers.text()),
            dns_search: split_list(&dns_search.text()),
            dns_default_route: dns_default.is_active(),
            killswitch: killswitch.is_active(),
            allow_bypass: allow_bypass.is_active(),
            connect_timeout: connect_timeout.value() as u32,
            dhcp_timeout: dhcp_timeout.value() as u32,
            retry_count: retry_count.value() as u32,
            retry_interval: retry_interval.value() as u32,
            ..base.clone()
        };
        if !sevpn_core::config::valid_connection_name(&conn_name) {
            toasts.add_toast(adw::Toast::new(&sevpn_core::api::ErrorCode::InvalidName.message(&conn_name)));
            return;
        }
        if let Err(e) = conn.validate() {
            toasts.add_toast(adw::Toast::new(&e.code.message(&e.field)));
            return;
        }
        let pw = password.text().to_string();
        sender.emit(AppMsg::SaveConnection {
            name: conn_name,
            toml: conn.to_toml(),
            password: (is_new && !pw.is_empty()).then_some(pw),
        });
        d.close();
    });
    dialog.present(Some(parent));
}

pub fn password(parent: &impl IsA<gtk::Widget>, name: String, sender: Sender<AppMsg>) {
    let dialog = adw::AlertDialog::new(
        Some(&t!("gui.password_title", name = name)),
        Some(&t!("gui.password_body")),
    );
    let entry = gtk::PasswordEntry::builder().show_peek_icon(true).activates_default(true).build();
    dialog.set_extra_child(Some(&entry));
    dialog.add_responses(&[("cancel", &t!("gui.cancel")), ("save", &t!("gui.save"))]);
    dialog.set_response_appearance("save", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("save"));
    dialog.set_close_response("cancel");
    dialog.connect_response(None, move |_, resp| {
        if resp == "save" {
            sender.emit(AppMsg::SetPassword(name.clone(), entry.text().to_string()));
        }
    });
    dialog.present(Some(parent));
}

pub fn confirm_delete(parent: &impl IsA<gtk::Widget>, name: String, sender: Sender<AppMsg>) {
    let dialog = adw::AlertDialog::new(Some(&t!("gui.delete_title", name = name)), Some(&t!("gui.delete_body")));
    dialog.add_responses(&[("cancel", &t!("gui.cancel")), ("delete", &t!("gui.delete"))]);
    dialog.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
    dialog.set_close_response("cancel");
    dialog.connect_response(None, move |_, resp| {
        if resp == "delete" {
            sender.emit(AppMsg::Delete(name.clone()));
        }
    });
    dialog.present(Some(parent));
}

/// Read-only monospace text (log, diagnostics) with a copy button.
pub fn text(parent: &impl IsA<gtk::Widget>, title: &str, text: &str) {
    let view = gtk::TextView::builder()
        .editable(false)
        .monospace(true)
        .wrap_mode(gtk::WrapMode::WordChar)
        .top_margin(12)
        .bottom_margin(12)
        .left_margin(12)
        .right_margin(12)
        .build();
    view.buffer().set_text(text);
    let scrolled = gtk::ScrolledWindow::builder().child(&view).vexpand(true).build();

    let (dialog, toasts, header) = framed_dialog(title, &scrolled, None);
    dialog.set_content_width(860);
    dialog.set_content_height(640);
    let copy = gtk::Button::from_icon_name("edit-copy-symbolic");
    copy.set_tooltip_text(Some(&t!("gui.copy")));
    let text = text.to_string();
    copy.connect_clicked(move |b| {
        b.clipboard().set_text(&text);
        toasts.add_toast(adw::Toast::new(&t!("gui.copied")));
    });
    header.pack_start(&copy);
    dialog.present(Some(parent));
}

pub fn preferences(parent: &impl IsA<gtk::Widget>, current: &settings::GuiSettings, sender: Sender<AppMsg>) {
    let dialog = adw::PreferencesDialog::new();
    dialog.set_title(&t!("gui.preferences"));
    dialog.add_css_class("compact");
    let page = adw::PreferencesPage::new();

    let languages = ["system", "en", "hr"];
    let language = combo(
        &t!("gui.pref_language"),
        &[t!("gui.pref_language_system").into_owned(), "English".into(), "Hrvatski".into()],
        languages.iter().position(|l| *l == current.language).unwrap_or(0) as u32,
    );
    let autostart = switch(&t!("gui.pref_autostart"), None, settings::autostart_enabled());
    let hidden = switch(&t!("gui.pref_start_hidden"), None, current.start_hidden);

    {
        let sender = sender.clone();
        language.connect_selected_notify(move |row| {
            let lang = languages.get(row.selected() as usize).copied().unwrap_or("system");
            sender.emit(AppMsg::SetLanguage(lang.to_string()));
        });
    }
    {
        let sender = sender.clone();
        autostart.connect_active_notify(move |row| sender.emit(AppMsg::SetAutostart(row.is_active())));
    }
    {
        let sender = sender.clone();
        hidden.connect_active_notify(move |row| sender.emit(AppMsg::SetStartHidden(row.is_active())));
    }
    let omarchy = switch(&t!("gui.pref_omarchy_theme"), Some(&t!("gui.pref_omarchy_theme_hint")), current.omarchy_theme);
    omarchy.set_visible(crate::style::omarchy_available());
    omarchy.connect_active_notify(move |row| sender.emit(AppMsg::SetOmarchyTheme(row.is_active())));

    page.add(&group(
        &t!("gui.group_general"),
        &[language.upcast_ref(), autostart.upcast_ref(), hidden.upcast_ref(), omarchy.upcast_ref()],
    ));
    dialog.add(&page);
    dialog.present(Some(parent));
}

pub fn about(parent: &impl IsA<gtk::Widget>) {
    let about = adw::AboutDialog::builder()
        .application_name(t!("gui.app_name").as_ref())
        .application_icon(APP_ID)
        .version(env!("CARGO_PKG_VERSION"))
        .license_type(gtk::License::Gpl30)
        .comments(t!("gui.no_connections_body").as_ref())
        .build();
    about.present(Some(parent));
}

/// Kind of file to import or export.
#[derive(Clone, Copy)]
pub enum FileKind {
    Vpn,
    Legacy,
}

impl FileKind {
    fn extension(self) -> &'static str {
        match self {
            FileKind::Vpn => "vpn",
            FileKind::Legacy => "conf",
        }
    }

    /// The file type filter and an "all files" filter, the first one selected.
    fn filters(self) -> (gtk::gio::ListStore, gtk::FileFilter) {
        let filters = gtk::gio::ListStore::new::<gtk::FileFilter>();
        let main = gtk::FileFilter::new();
        main.set_name(Some(&match self {
            FileKind::Vpn => t!("gui.filter_vpn"),
            FileKind::Legacy => t!("gui.filter_conf"),
        }));
        main.add_pattern(&format!("*.{}", self.extension()));
        let all = gtk::FileFilter::new();
        all.set_name(Some(&t!("gui.filter_all")));
        all.add_pattern("*");
        filters.append(&main);
        filters.append(&all);
        (filters, main)
    }
}

pub fn choose_import_file(window: &gtk::Window, kind: FileKind, sender: Sender<AppMsg>) {
    let (filters, main) = kind.filters();
    let title = match kind {
        FileKind::Vpn => t!("gui.import_vpn"),
        FileKind::Legacy => t!("gui.import_legacy"),
    };
    let dialog = gtk::FileDialog::builder()
        .title(title.trim_end_matches('…'))
        .modal(true)
        .filters(&filters)
        .default_filter(&main)
        .build();
    dialog.open(Some(window), None::<&gtk::gio::Cancellable>, move |res| {
        if let Ok(file) = res
            && let Some(path) = file.path()
        {
            sender.emit(AppMsg::ImportFile(kind, path));
        }
    });
}

pub fn choose_export_file(window: &gtk::Window, kind: FileKind, name: String, sender: Sender<AppMsg>) {
    let (filters, main) = kind.filters();
    let title = match kind {
        FileKind::Vpn => t!("gui.export_vpn"),
        FileKind::Legacy => t!("gui.export_legacy"),
    };
    let dialog = gtk::FileDialog::builder()
        .title(title.trim_end_matches('…'))
        .modal(true)
        .filters(&filters)
        .default_filter(&main)
        .initial_name(format!("{name}.{}", kind.extension()))
        .build();
    dialog.save(Some(window), None::<&gtk::gio::Cancellable>, move |res| {
        if let Ok(file) = res
            && let Some(path) = file.path()
        {
            sender.emit(AppMsg::ExportFile(kind, name.clone(), path));
        }
    });
}
