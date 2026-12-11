//! SoftEther VPN Client GUI.

mod app;
mod client;
mod dialogs;
mod settings;
mod style;
mod tray;

use std::path::PathBuf;

use relm4::{RelmApp, gtk};

rust_i18n::i18n!("../sevpn-core/locales", fallback = "en");

pub const APP_ID: &str = "net.sevpn.Client";

/// Icons of an uninstalled build (`cargo run`): `<workspace>/data/icons`.
fn dev_icon_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    if exe.starts_with("/usr") {
        return None;
    }
    exe.ancestors()
        .map(|a| a.join("data/icons"))
        .find(|p| p.join("hicolor").is_dir())
}

fn main() {
    let hidden = std::env::args().skip(1).any(|a| a == "--hidden");
    let settings = settings::GuiSettings::load();

    let lang = sevpn_core::i18n::apply(&settings.language);
    if settings.language != "system" {
        // SAFETY: no other threads exist yet.
        unsafe { std::env::set_var("LANGUAGE", lang) };
    }

    let icon_dir = dev_icon_dir();
    // A development build talking to the session-bus daemon runs next to an installed GUI.
    let flags = if cfg!(debug_assertions) && std::env::var("SEVPN_BUS").as_deref() == Ok("session") {
        gtk::gio::ApplicationFlags::NON_UNIQUE
    } else {
        gtk::gio::ApplicationFlags::default()
    };
    let application = relm4::adw::Application::builder().application_id(APP_ID).flags(flags).build();
    let app = RelmApp::from_app(application).with_args(Vec::new()).visible_on_activate(false);
    if let Some(dir) = &icon_dir
        && let Some(display) = gtk::gdk::Display::default()
    {
        gtk::IconTheme::for_display(&display).add_search_path(dir);
    }

    app.run::<app::App>(app::AppInit {
        hidden,
        settings,
        icon_dir: icon_dir.map(|d| d.display().to_string()).unwrap_or_default(),
    });
}
