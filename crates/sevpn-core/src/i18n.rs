//! User interface language.
//!
//! The default follows the system locale; unsupported languages fall back to English.

/// Languages with translations. English is the source language.
pub const SUPPORTED: &[&str] = &["en", "hr"];

/// Language preference: `"system"` or one of [`SUPPORTED`].
pub fn resolve(preference: &str) -> &'static str {
    if let Some(lang) = SUPPORTED.iter().find(|l| **l == preference) {
        return lang;
    }
    system_language()
}

/// Supported language of the system locale (LANGUAGE/LC_ALL/LC_MESSAGES/LANG), else English.
pub fn system_language() -> &'static str {
    // LANGUAGE may hold a priority list, e.g. "hr:en".
    let from_env = std::env::var("LANGUAGE")
        .ok()
        .into_iter()
        .flat_map(|v| v.split(':').map(str::to_string).collect::<Vec<_>>());
    let from_locale = sys_locale::get_locales();

    for loc in from_env.chain(from_locale) {
        if let Some(lang) = match_language(&loc) {
            return lang;
        }
    }
    "en"
}

fn match_language(locale: &str) -> Option<&'static str> {
    let code = locale
        .split(['_', '-', '.', '@'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if code == "c" || code == "posix" || code.is_empty() {
        return None;
    }
    SUPPORTED.iter().find(|l| **l == code).copied()
}

/// Apply a language preference to translations; returns the language in use.
pub fn apply(preference: &str) -> &'static str {
    let lang = resolve(preference);
    rust_i18n::set_locale(lang);
    lang
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching() {
        assert_eq!(match_language("hr_HR.UTF-8"), Some("hr"));
        assert_eq!(match_language("en-US"), Some("en"));
        assert_eq!(match_language("de_DE.UTF-8"), None);
        assert_eq!(match_language("C.UTF-8"), None);
        assert_eq!(resolve("hr"), "hr");
        assert_eq!(resolve("en"), "en");
    }

    /// Every key of the English source must be translated.
    #[test]
    fn croatian_is_complete() {
        let keys = |text: &str| -> std::collections::BTreeSet<String> {
            text.lines()
                .filter(|l| !l.starts_with(char::is_whitespace) && !l.starts_with('#'))
                .filter_map(|l| l.split_once(':').map(|(k, _)| k.trim().to_string()))
                .filter(|k| k != "_version")
                .collect()
        };
        let en = keys(include_str!("../locales/en.yml"));
        let hr = keys(include_str!("../locales/hr.yml"));
        let missing: Vec<_> = en.difference(&hr).collect();
        let extra: Vec<_> = hr.difference(&en).collect();
        assert!(missing.is_empty(), "missing in hr.yml: {missing:?}");
        assert!(extra.is_empty(), "unknown in hr.yml: {extra:?}");
    }
}
