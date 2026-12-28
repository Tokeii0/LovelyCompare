//! Live Chinese / English localization helper wired to `lc_core::tr`.

use lc_core::{Locale, tr, tr_or_key};

/// Thin runtime localization handle held by views and panels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18n {
    locale: Locale,
}

impl Default for I18n {
    fn default() -> Self {
        Self {
            locale: Locale::ZhCn,
        }
    }
}

impl I18n {
    pub const fn new(locale: Locale) -> Self {
        Self { locale }
    }

    pub const fn locale(self) -> Locale {
        self.locale
    }

    pub fn set_locale(&mut self, locale: Locale) {
        self.locale = locale;
    }

    pub fn toggle(&mut self) -> Locale {
        self.locale = self.locale.toggle();
        self.locale
    }

    /// Look up a translation key from `lc_core::tr`.
    #[inline]
    pub fn t(self, key: &str) -> &'static str {
        tr(self.locale, key)
    }

    /// Look up a translation key, falling back to the key string if missing.
    #[inline]
    pub fn t_or_key(self, key: &str) -> String {
        tr_or_key(self.locale, key)
    }

    /// Inline bilingual selector for shell-specific descriptive copy not stored in `lc-core`.
    #[inline]
    pub const fn pick(self, zh: &'static str, en: &'static str) -> &'static str {
        match self.locale {
            Locale::ZhCn => zh,
            Locale::EnUs => en,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn i18n_switches_between_zh_and_en() {
        let mut i18n = I18n::new(Locale::ZhCn);
        assert_eq!(i18n.t("session.folder_compare"), "文件夹对比");
        assert_eq!(i18n.pick("中文", "English"), "中文");

        i18n.toggle();
        assert_eq!(i18n.locale(), Locale::EnUs);
        assert_eq!(i18n.t("session.folder_compare"), "Folder Compare");
        assert_eq!(i18n.pick("中文", "English"), "English");
    }
}
