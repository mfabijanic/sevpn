//! Application stylesheet and the colors of the active Omarchy theme.
//!
//! The Omarchy theme (`$XDG_STATE_HOME/omarchy/current/theme/colors.toml`) is followed live
//! when it exists; elsewhere the system libadwaita look stays.

use std::cell::RefCell;
use std::path::PathBuf;
use std::time::Duration;

use relm4::adw;
use relm4::gtk::{self, gdk, gio, glib, prelude::*};

const BASE_CSS: &str = include_str!("style.css");

/// Colors of an Omarchy theme as libadwaita CSS, and whether it is dark.
#[derive(Debug, PartialEq)]
pub struct ThemeCss {
    pub css: String,
    pub dark: Option<bool>,
}

/// Translate an Omarchy `colors.toml`; `None` when the required colors are missing.
/// Only `#rrggbb` values are taken, so nothing else reaches the stylesheet.
pub fn theme_css(text: &str) -> Option<ThemeCss> {
    let table: toml::Table = toml::from_str(text).ok()?;
    let color = |key: &str| -> Option<String> {
        let v = table.get(key)?.as_str()?;
        let hex = v.strip_prefix('#')?;
        (hex.len() == 6 && hex.chars().all(|c| c.is_ascii_hexdigit())).then(|| format!("#{}", hex.to_ascii_lowercase()))
    };
    let bg = color("background")?;
    let fg = color("foreground")?;
    let accent = color("accent")?;
    let dark_bg = color("dark_background").unwrap_or_else(|| bg.clone());
    let light_bg = color("lighter_background").unwrap_or_else(|| bg.clone());
    let red = color("red").unwrap_or_else(|| "#e01b24".into());
    let green = color("green").unwrap_or_else(|| "#2ec27e".into());
    let yellow = color("yellow").unwrap_or_else(|| "#e5a50a".into());
    let dark = match table.get("mode").and_then(|m| m.as_str()) {
        Some("dark") => Some(true),
        Some("light") => Some(false),
        _ => None,
    };
    // Text on colored backgrounds: white or the dark background, whichever contrasts more.
    let on = |c: &str| {
        let l = luminance(c);
        let white = 1.05 / (l + 0.05);
        let dark = (l + 0.05) / (luminance(&dark_bg) + 0.05);
        if dark > white { dark_bg.clone() } else { "#ffffff".to_string() }
    };

    let vars = [
        ("window-bg-color", bg.clone()),
        ("window-fg-color", fg.clone()),
        ("view-bg-color", bg.clone()),
        ("view-fg-color", fg.clone()),
        ("headerbar-bg-color", bg.clone()),
        ("headerbar-fg-color", fg.clone()),
        ("sidebar-bg-color", dark_bg.clone()),
        ("sidebar-fg-color", fg.clone()),
        ("secondary-sidebar-bg-color", dark_bg.clone()),
        ("secondary-sidebar-fg-color", fg.clone()),
        ("card-bg-color", light_bg.clone()),
        ("card-fg-color", fg.clone()),
        ("popover-bg-color", light_bg.clone()),
        ("popover-fg-color", fg.clone()),
        ("dialog-bg-color", bg.clone()),
        ("dialog-fg-color", fg.clone()),
        ("accent-bg-color", accent.clone()),
        ("accent-fg-color", on(&accent)),
        ("accent-color", accent.clone()),
        ("destructive-bg-color", red.clone()),
        ("destructive-fg-color", on(&red)),
        ("destructive-color", red.clone()),
        ("error-bg-color", red.clone()),
        ("error-fg-color", on(&red)),
        ("error-color", red.clone()),
        ("success-bg-color", green.clone()),
        ("success-fg-color", on(&green)),
        ("success-color", green.clone()),
        ("warning-bg-color", yellow.clone()),
        ("warning-fg-color", on(&yellow)),
        ("warning-color", yellow.clone()),
    ];
    let mut css = String::from(":root {\n");
    for (name, value) in &vars {
        css.push_str(&format!("  --{name}: {value};\n"));
    }
    css.push_str("}\n");
    // Named colors as well, for libadwaita versions and widgets that still use them.
    for (name, value) in &vars {
        css.push_str(&format!("@define-color {} {value};\n", name.replace('-', "_")));
    }
    Some(ThemeCss { css, dark })
}

/// Relative luminance of `#rrggbb`, 0 to 1.
fn luminance(hex: &str) -> f64 {
    let channel = |i: usize| {
        let v = u8::from_str_radix(&hex[1 + 2 * i..3 + 2 * i], 16).unwrap_or(0) as f64 / 255.0;
        if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * channel(0) + 0.7152 * channel(1) + 0.0722 * channel(2)
}

/// `$XDG_STATE_HOME/omarchy/current`.
fn omarchy_dir() -> Option<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| directories::BaseDirs::new().map(|d| d.home_dir().join(".local/state")))?;
    Some(state.join("omarchy").join("current"))
}

fn colors_path() -> Option<PathBuf> {
    omarchy_dir().map(|d| d.join("theme").join("colors.toml"))
}

/// An Omarchy theme is installed.
pub fn omarchy_available() -> bool {
    colors_path().is_some_and(|p| p.is_file())
}

struct State {
    theme: gtk::CssProvider,
    loaded: bool,
    follow: bool,
    pending: bool,
    _monitor: Option<gio::FileMonitor>,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// Load the stylesheet; follow the Omarchy theme when `follow_omarchy` is set.
pub fn init(follow_omarchy: bool) {
    let Some(display) = gdk::Display::default() else { return };
    let base = gtk::CssProvider::new();
    base.load_from_string(BASE_CSS);
    gtk::style_context_add_provider_for_display(&display, &base, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);

    let monitor = omarchy_dir().and_then(|dir| {
        let monitor = gio::File::for_path(dir)
            .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
            .ok()?;
        monitor.connect_changed(|_, _, _, _| schedule_reload());
        Some(monitor)
    });
    STATE.with_borrow_mut(|s| {
        *s = Some(State {
            theme: gtk::CssProvider::new(),
            loaded: false,
            follow: follow_omarchy,
            pending: false,
            _monitor: monitor,
        })
    });
    reload();
}

/// Switch following the Omarchy theme on or off.
pub fn set_follow_omarchy(follow: bool) {
    STATE.with_borrow_mut(|s| {
        if let Some(s) = s {
            s.follow = follow;
        }
    });
    reload();
}

/// A theme switch changes several files: reload once they are written.
fn schedule_reload() {
    let start = STATE.with_borrow_mut(|s| match s {
        Some(s) if !s.pending => {
            s.pending = true;
            true
        }
        _ => false,
    });
    if start {
        glib::timeout_add_local_once(Duration::from_millis(300), || {
            STATE.with_borrow_mut(|s| {
                if let Some(s) = s {
                    s.pending = false;
                }
            });
            reload();
        });
    }
}

fn reload() {
    let Some(display) = gdk::Display::default() else { return };
    STATE.with_borrow_mut(|s| {
        let Some(s) = s else { return };
        let theme = s
            .follow
            .then(colors_path)
            .flatten()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|text| theme_css(&text));
        let manager = adw::StyleManager::default();
        match theme {
            Some(t) => {
                s.theme.load_from_string(&t.css);
                if !s.loaded {
                    // Above the application stylesheet, so the theme wins over it.
                    gtk::style_context_add_provider_for_display(
                        &display,
                        &s.theme,
                        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION + 1,
                    );
                    s.loaded = true;
                }
                manager.set_color_scheme(match t.dark {
                    Some(true) => adw::ColorScheme::ForceDark,
                    Some(false) => adw::ColorScheme::ForceLight,
                    None => adw::ColorScheme::Default,
                });
            }
            None if s.loaded => {
                gtk::style_context_remove_provider_for_display(&display, &s.theme);
                s.loaded = false;
                manager.set_color_scheme(adw::ColorScheme::Default);
            }
            None => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKYO: &str = r##"mode = "dark"
accent = "#7aa2f7"
background = "#1a1b26"
dark_background = "#13141c"
lighter_background = "#24283b"
foreground = "#a9b1d6"
red = "#f7768e"
green = "#9ece6a"
yellow = "#e0af68"
"##;

    #[test]
    fn omarchy_colors() {
        let t = theme_css(TOKYO).unwrap();
        assert_eq!(t.dark, Some(true));
        assert!(t.css.contains("--window-bg-color: #1a1b26;"));
        assert!(t.css.contains("--sidebar-bg-color: #13141c;"));
        assert!(t.css.contains("--card-bg-color: #24283b;"));
        assert!(t.css.contains("--accent-bg-color: #7aa2f7;"));
        // Light accent: dark text on it.
        assert!(t.css.contains("--accent-fg-color: #13141c;"));
        assert!(t.css.contains("--success-color: #9ece6a;"));
        assert!(t.css.contains("@define-color window_bg_color #1a1b26;"));
    }

    #[test]
    fn rejects_anything_but_colors() {
        assert!(theme_css("background = \"#000000\"\nforeground = \"#ffffff\"\n").is_none());
        let bad = TOKYO.replace("#7aa2f7", "red; } * { color: red");
        assert!(theme_css(&bad).is_none());
        assert!(theme_css("not toml [").is_none());
        // Optional colors that are not valid fall back.
        let t = theme_css(&TOKYO.replace("#f7768e", "#zzzzzz")).unwrap();
        assert!(t.css.contains("--error-color: #e01b24;"));
        let light = theme_css(&TOKYO.replace("mode = \"dark\"", "mode = \"light\"")).unwrap();
        assert_eq!(light.dark, Some(false));
        assert_eq!(theme_css(&TOKYO.replace("mode = \"dark\"\n", "")).unwrap().dark, None);
    }
}
