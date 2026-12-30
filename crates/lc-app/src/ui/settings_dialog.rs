//! Tabbed Settings modal dialog (`Appearance`, `Rules & Grammar`, `AI BYOK`, `SFTP Profiles`)
//! persisting directly through `lc_core::ConfigStore`.

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable as _, Sizable as _, h_flex, v_flex};
use gpui_kit::*;
use lc_ai::{AiClient, ConnectionStatus, CredentialSource, ManualInvocation, resolve_credential};
use lc_core::{
    AiConfig, AiProviderPreset, AppConfig, ComparisonMode, DiffAlgorithmKind, FileFormatRule,
    GrammarElementKind, GrammarRule, Locale, SftpAuthKind, SftpProfile, ThemeId,
};
use uuid::Uuid;

use crate::i18n::I18n;
use crate::state::WorkspaceState;
use crate::theme::{DiffThemeColors, rgba_to_hsla};
use crate::ui::{LcButtonExt as _, hairline_h, hairline_v, icon_14, icon_16, icon_18, status_dot};

/// Navigation tab inside the Settings modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    Appearance,
    RulesAndGrammar,
    AiByok,
    SftpProfiles,
}

/// Auth selector choice for editing an SFTP profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SftpAuthChoice {
    #[default]
    Agent,
    PrivateKey,
    Password,
}

/// Live status of the manual "Test Connection" button in AI BYOK settings.
#[derive(Debug, Clone, Default)]
pub enum AiConnectionCheckState {
    #[default]
    Idle,
    Testing,
    Success(ConnectionStatus),
    Failed(String),
}

/// Lazily constructed input entities for the Settings modal so startup does not allocate
/// 12 unused `InputState` entities before the user opens Settings.
pub struct SettingsDialogInputs {
    // AI BYOK inputs
    pub ai_base_url: Entity<InputState>,
    pub ai_model: Entity<InputState>,
    pub ai_api_key: Entity<InputState>,

    // Custom Grammar regex inputs
    pub grammar_name: Entity<InputState>,
    pub grammar_pattern: Entity<InputState>,
    pub grammar_end_pattern: Entity<InputState>,

    // SFTP Profile editor inputs
    pub sftp_name: Entity<InputState>,
    pub sftp_host: Entity<InputState>,
    pub sftp_port: Entity<InputState>,
    pub sftp_username: Entity<InputState>,
    pub sftp_path: Entity<InputState>,
    pub sftp_secret_ref: Entity<InputState>,
}

impl SettingsDialogInputs {
    fn new(window: &mut Window, cx: &mut App) -> Self {
        Self {
            ai_base_url: cx
                .new(|cx| InputState::new(window, cx).placeholder("https://api.openai.com/v1")),
            ai_model: cx.new(|cx| InputState::new(window, cx).placeholder("gpt-4o-mini")),
            ai_api_key: cx.new(|cx| InputState::new(window, cx).placeholder("sk-...")),
            grammar_name: cx.new(|cx| {
                InputState::new(window, cx).placeholder("Rule name (e.g. Doc Comment)")
            }),
            grammar_pattern: cx.new(|cx| {
                InputState::new(window, cx).placeholder("Regex or start token (e.g. ^//!)")
            }),
            grammar_end_pattern: cx
                .new(|cx| InputState::new(window, cx).placeholder("Optional end token")),
            sftp_name: cx.new(|cx| InputState::new(window, cx).placeholder("Production Server")),
            sftp_host: cx.new(|cx| InputState::new(window, cx).placeholder("host.example.com")),
            sftp_port: cx.new(|cx| InputState::new(window, cx).placeholder("22")),
            sftp_username: cx.new(|cx| InputState::new(window, cx).placeholder("deploy")),
            sftp_path: cx.new(|cx| InputState::new(window, cx).placeholder("/var/www")),
            sftp_secret_ref: cx.new(|cx| {
                InputState::new(window, cx).placeholder("~/.ssh/id_ed25519 or ENV_VAR")
            }),
        }
    }
}

/// Persistent interactive state for the tabbed Settings modal.
pub struct SettingsDialogState {
    pub is_open: bool,
    pub active_tab: SettingsTab,
    pub draft_config: AppConfig,
    pub draft_rules: Vec<FileFormatRule>,
    pub selected_format_ix: usize,

    // Lazily allocated input widgets (initialized on first `open_from`)
    pub inputs: Option<SettingsDialogInputs>,
    pub show_api_key: bool,
    pub ai_test_state: AiConnectionCheckState,
    pub local_models: Vec<String>,
    pub local_models_loading: bool,
    pub local_models_error: Option<String>,
    pub local_models_generation: u64,

    // SFTP Profile editor metadata
    pub editing_sftp_id: Option<String>,
    pub sftp_auth_choice: SftpAuthChoice,
    pub sftp_use_ssh_config: bool,
}

impl Default for SettingsDialogState {
    fn default() -> Self {
        Self::new()
    }
}

impl SettingsDialogState {
    /// Construct an initially closed Settings modal without allocating any GPUI `InputState`
    /// entities until the first time the dialog is opened (`open_from`).
    pub fn new() -> Self {
        Self {
            is_open: false,
            active_tab: SettingsTab::Appearance,
            draft_config: AppConfig::default(),
            draft_rules: Vec::new(),
            selected_format_ix: 0,
            inputs: None,
            show_api_key: false,
            ai_test_state: AiConnectionCheckState::Idle,
            local_models: Vec::new(),
            local_models_loading: false,
            local_models_error: None,
            local_models_generation: 0,
            editing_sftp_id: None,
            sftp_auth_choice: SftpAuthChoice::Agent,
            sftp_use_ssh_config: true,
        }
    }

    fn ensure_inputs(&mut self, window: &mut Window, cx: &mut App) -> &SettingsDialogInputs {
        self.inputs
            .get_or_insert_with(|| SettingsDialogInputs::new(window, cx))
    }

    /// Populate draft state and input widgets from the active workspace configuration.
    pub fn open_from(&mut self, workspace: &WorkspaceState, window: &mut Window, cx: &mut App) {
        self.is_open = true;
        self.draft_config = workspace.config.clone();
        self.draft_rules = workspace.format_rules.clone();
        if self.draft_rules.is_empty() {
            self.draft_rules = FileFormatRule::builtin_defaults();
        }
        self.selected_format_ix = self.selected_format_ix.min(self.draft_rules.len().saturating_sub(1));
        self.show_api_key = false;
        self.ai_test_state = AiConnectionCheckState::Idle;
        self.local_models.clear();
        self.local_models_loading = false;
        self.local_models_error = None;
        self.local_models_generation += 1;

        let base_url = self.draft_config.ai.base_url.clone();
        let model = self.draft_config.ai.model.clone();
        let api_key = self.draft_config.ai.api_key.clone().unwrap_or_default();

        let inputs = self.ensure_inputs(window, cx);
        inputs.ai_base_url.update(cx, |s, cx| s.set_value(base_url, window, cx));
        inputs.ai_model.update(cx, |s, cx| s.set_value(model, window, cx));
        inputs.ai_api_key.update(cx, |s, cx| s.set_value(api_key, window, cx));
        self.reset_sftp_form(window, cx);
    }

    pub fn close(&mut self) {
        self.is_open = false;
    }

    /// Flush live text inputs into `draft_config` before saving.
    pub fn sync_inputs_to_draft(&mut self, cx: &App) {
        let Some(inputs) = &self.inputs else {
            return;
        };
        let base_url = inputs.ai_base_url.read(cx).value().trim().to_string();
        if !base_url.is_empty() {
            self.draft_config.ai.base_url = base_url;
        }
        let model = inputs.ai_model.read(cx).value().trim().to_string();
        if !model.is_empty() {
            self.draft_config.ai.model = model;
        }
        let key = inputs.ai_api_key.read(cx).value().trim().to_string();
        self.draft_config.ai.api_key = if key.is_empty() { None } else { Some(key) };
    }

    pub fn reset_defaults(&mut self, window: &mut Window, cx: &mut App) {
        self.draft_config = AppConfig::default();
        self.draft_rules = FileFormatRule::builtin_defaults();
        self.selected_format_ix = 0;
        self.ai_test_state = AiConnectionCheckState::Idle;
        self.local_models.clear();
        self.local_models_loading = false;
        self.local_models_error = None;
        self.local_models_generation += 1;
        let base_url = self.draft_config.ai.base_url.clone();
        let model = self.draft_config.ai.model.clone();
        let inputs = self.ensure_inputs(window, cx);
        inputs.ai_base_url.update(cx, |s, cx| s.set_value(base_url, window, cx));
        inputs.ai_model.update(cx, |s, cx| s.set_value(model, window, cx));
        inputs.ai_api_key.update(cx, |s, cx| s.set_value("", window, cx));
    }

    /// Apply a one-click AI provider preset (`OpenAI Compatible`, `Ollama Local`, `LM Studio Local`),
    /// updating `draft_config.ai` and synchronizing the live input boxes immediately.
    pub fn apply_ai_preset(
        &mut self,
        preset: AiProviderPreset,
        window: &mut Window,
        cx: &mut App,
    ) {
        let prev = &self.draft_config.ai;
        let mut next = match preset {
            AiProviderPreset::OpenAiCompatible => {
                let mut cfg = AiConfig::default();
                cfg.api_key = prev.api_key.clone();
                cfg
            }
            AiProviderPreset::OllamaLocal => AiConfig::ollama_default(),
            AiProviderPreset::LmStudioLocal => AiConfig::lm_studio_default(),
        };
        next.enabled = prev.enabled;
        next.max_context_chars = prev.max_context_chars;
        next.timeout_secs = prev.timeout_secs;

        let base_url = next.base_url.clone();
        let model = next.model.clone();
        let api_key = next.api_key.clone().unwrap_or_default();
        self.draft_config.ai = next;
        self.ai_test_state = AiConnectionCheckState::Idle;
        self.local_models.clear();
        self.local_models_loading = false;
        self.local_models_error = None;
        self.local_models_generation += 1;

        let inputs = self.ensure_inputs(window, cx);
        inputs.ai_base_url.update(cx, |s, cx| s.set_value(base_url, window, cx));
        inputs.ai_model.update(cx, |s, cx| s.set_value(model, window, cx));
        inputs.ai_api_key.update(cx, |s, cx| s.set_value(api_key, window, cx));
    }

    /// Update the active AI model draft and synchronize the model input box.
    pub fn set_ai_model(&mut self, model: String, window: &mut Window, cx: &mut App) {
        self.draft_config.ai.model = model.clone();
        let inputs = self.ensure_inputs(window, cx);
        inputs.ai_model.update(cx, |s, cx| s.set_value(model, window, cx));
    }

    /// Add a custom regex grammar rule to the selected `FileFormatRule`.
    pub fn add_custom_grammar_rule(&mut self, window: &mut Window, cx: &mut App) -> bool {
        let Some(inputs) = &self.inputs else {
            return false;
        };
        let name = inputs.grammar_name.read(cx).value().trim().to_string();
        let pattern = inputs.grammar_pattern.read(cx).value().trim().to_string();
        let end_raw = inputs.grammar_end_pattern.read(cx).value().trim().to_string();
        if name.is_empty() || pattern.is_empty() {
            return false;
        }
        if let Some(fmt) = self.draft_rules.get_mut(self.selected_format_ix) {
            fmt.grammars.push(GrammarRule {
                name,
                kind: GrammarElementKind::Custom("regex".into()),
                pattern,
                end_pattern: if end_raw.is_empty() { None } else { Some(end_raw) },
                important: false,
                case_sensitive: true,
                multiline: false,
            });
            inputs.grammar_name.update(cx, |s, cx| s.set_value("", window, cx));
            inputs.grammar_pattern.update(cx, |s, cx| s.set_value("", window, cx));
            inputs.grammar_end_pattern.update(cx, |s, cx| s.set_value("", window, cx));
            return true;
        }
        false
    }

    pub fn delete_grammar_rule(&mut self, rule_ix: usize) {
        if let Some(fmt) = self.draft_rules.get_mut(self.selected_format_ix) {
            if rule_ix < fmt.grammars.len() {
                fmt.grammars.remove(rule_ix);
            }
        }
    }

    pub fn reset_sftp_form(&mut self, window: &mut Window, cx: &mut App) {
        self.editing_sftp_id = None;
        self.sftp_auth_choice = SftpAuthChoice::Agent;
        self.sftp_use_ssh_config = true;
        let inputs = self.ensure_inputs(window, cx);
        inputs.sftp_name.update(cx, |s, cx| s.set_value("", window, cx));
        inputs.sftp_host.update(cx, |s, cx| s.set_value("", window, cx));
        inputs.sftp_port.update(cx, |s, cx| s.set_value("22", window, cx));
        inputs.sftp_username.update(cx, |s, cx| s.set_value("", window, cx));
        inputs.sftp_path.update(cx, |s, cx| s.set_value("/", window, cx));
        inputs.sftp_secret_ref.update(cx, |s, cx| s.set_value("", window, cx));
    }

    pub fn load_sftp_profile_into_form(&mut self, profile: &SftpProfile, window: &mut Window, cx: &mut App) {
        self.editing_sftp_id = Some(profile.id.clone());
        self.sftp_use_ssh_config = profile.use_ssh_config;
        let (choice, secret_ref) = match &profile.auth {
            SftpAuthKind::Agent => (SftpAuthChoice::Agent, String::new()),
            SftpAuthKind::PrivateKey { key_path, .. } => (
                SftpAuthChoice::PrivateKey,
                key_path.to_string_lossy().into_owned(),
            ),
            SftpAuthKind::Password { password_env } => (
                SftpAuthChoice::Password,
                password_env.clone().unwrap_or_default(),
            ),
        };
        self.sftp_auth_choice = choice;
        let inputs = self.ensure_inputs(window, cx);
        inputs.sftp_name.update(cx, |s, cx| s.set_value(profile.name.clone(), window, cx));
        inputs.sftp_host.update(cx, |s, cx| s.set_value(profile.host.clone(), window, cx));
        inputs.sftp_port.update(cx, |s, cx| s.set_value(profile.port.to_string(), window, cx));
        inputs.sftp_username.update(cx, |s, cx| s.set_value(profile.username.clone(), window, cx));
        inputs.sftp_path.update(cx, |s, cx| s.set_value(profile.default_path.clone(), window, cx));
        inputs.sftp_secret_ref.update(cx, |s, cx| s.set_value(secret_ref, window, cx));
    }

    pub fn save_sftp_form(&mut self, window: &mut Window, cx: &mut App) -> bool {
        let Some(inputs) = &self.inputs else {
            return false;
        };
        let host = inputs.sftp_host.read(cx).value().trim().to_string();
        if host.is_empty() {
            return false;
        }
        let name_raw = inputs.sftp_name.read(cx).value().trim().to_string();
        let name = if name_raw.is_empty() { host.clone() } else { name_raw };
        let port = inputs
            .sftp_port
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .unwrap_or(22);
        let username = inputs.sftp_username.read(cx).value().trim().to_string();
        let path_raw = inputs.sftp_path.read(cx).value().trim().to_string();
        let default_path = if path_raw.is_empty() { "/".into() } else { path_raw };
        let secret = inputs.sftp_secret_ref.read(cx).value().trim().to_string();

        let auth = match self.sftp_auth_choice {
            SftpAuthChoice::Agent => SftpAuthKind::Agent,
            SftpAuthChoice::PrivateKey => SftpAuthKind::PrivateKey {
                key_path: secret.into(),
                passphrase_env: None,
            },
            SftpAuthChoice::Password => SftpAuthKind::Password {
                password_env: if secret.is_empty() { None } else { Some(secret) },
            },
        };

        let profile = SftpProfile {
            id: self
                .editing_sftp_id
                .clone()
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            name,
            host,
            port,
            username,
            default_path,
            auth,
            use_ssh_config: self.sftp_use_ssh_config,
        };

        if let Some(existing) = self
            .draft_config
            .sftp_profiles
            .iter_mut()
            .find(|p| p.id == profile.id)
        {
            *existing = profile;
        } else {
            self.draft_config.sftp_profiles.push(profile);
        }
        self.reset_sftp_form(window, cx);
        true
    }

    pub fn delete_sftp_profile(&mut self, id: &str) {
        self.draft_config.sftp_profiles.retain(|p| p.id != id);
        if self.editing_sftp_id.as_deref() == Some(id) {
            self.editing_sftp_id = None;
        }
    }
}

/// Actions emitted by the Settings modal back to the shell entity.
pub enum SettingsAction {
    Close,
    Save,
    ResetDefaults,
    TestAiConnection,
    Mutate(Box<dyn FnOnce(&mut SettingsDialogState, &mut Window, &mut App)>),
}

fn masked_key_preview(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "*".repeat(chars.len());
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}••••••••{suffix}")
}

/// Render the floating tabbed Settings modal.
pub fn render_settings_dialog<V: 'static>(
    state: &SettingsDialogState,
    colors: &DiffThemeColors,
    i18n: I18n,
    on_action: impl Fn(SettingsAction, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    cx: &mut Context<V>,
) -> impl IntoElement {
    let on_scrim_close = on_action.clone();
    let on_close_btn = on_action.clone();
    let on_cancel_btn = on_action.clone();
    let on_reset_btn = on_action.clone();
    let on_save_btn = on_action.clone();

    let nav_items = [
        (SettingsTab::Appearance, IconName::Palette, i18n.t("settings.appearance")),
        (SettingsTab::RulesAndGrammar, IconName::SlidersHorizontal, i18n.t("settings.rules")),
        (SettingsTab::AiByok, IconName::Sparkles, i18n.t("settings.ai")),
        (SettingsTab::SftpProfiles, IconName::Server, i18n.t("settings.sftp")),
    ];

    let active_body: AnyElement = match state.active_tab {
        SettingsTab::Appearance => {
            render_appearance_tab(state, colors, i18n, on_action.clone(), cx).into_any_element()
        }
        SettingsTab::RulesAndGrammar => state
            .inputs
            .as_ref()
            .map(|inputs| {
                render_rules_tab(state, inputs, colors, i18n, on_action.clone(), cx)
                    .into_any_element()
            })
            .unwrap_or_else(|| div().into_any_element()),
        SettingsTab::AiByok => state
            .inputs
            .as_ref()
            .map(|inputs| {
                render_ai_tab(state, inputs, colors, i18n, on_action.clone(), cx)
                    .into_any_element()
            })
            .unwrap_or_else(|| div().into_any_element()),
        SettingsTab::SftpProfiles => state
            .inputs
            .as_ref()
            .map(|inputs| {
                render_sftp_tab(state, inputs, colors, i18n, on_action.clone(), cx)
                    .into_any_element()
            })
            .unwrap_or_else(|| div().into_any_element()),
    };

    div()
        .id("settings-modal-backdrop")
        .absolute()
        .inset_0()
        .bg(colors.modal_scrim())
        .flex()
        .items_center()
        .justify_center()
        .occlude()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                on_scrim_close(SettingsAction::Close, this, window, cx);
            }),
        )
        .child(
            v_flex()
                .id("settings-modal-card")
                .w(px(780.))
                .h(px(620.))
                .rounded(px(10.))
                .bg(colors.surface_elevated)
                .border_1()
                .border_color(colors.border_strong)
                .overflow_hidden()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                // Header
                .child(
                    h_flex()
                        .h(px(46.))
                        .px(px(16.))
                        .bg(colors.surface_titlebar)
                        .items_center()
                        .justify_between()
                        .child(
                            h_flex()
                                .gap(px(8.))
                                .items_center()
                                .child(icon_18(IconName::Settings, colors.text_secondary))
                                .child(
                                    div()
                                        .text_base()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(colors.text_primary)
                                        .child(i18n.t("settings.title")),
                                ),
                        )
                        .child(
                            Button::new("settings-close-x")
                                .ghost()
                                .lc_icon()
                                .icon(IconName::X)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    on_close_btn(SettingsAction::Close, this, window, cx);
                                })),
                        ),
                )
                .child(hairline_h(colors))
                // Body: Left nav + Right pane
                .child(
                    h_flex()
                        .flex_1()
                        .overflow_hidden()
                        // Left Navigation
                        .child(
                            v_flex()
                                .w(px(196.))
                                .h_full()
                                .bg(colors.surface_sidebar)
                                .p(px(8.))
                                .gap(px(4.))
                                .children(nav_items.into_iter().enumerate().map(|(ix, (tab, icon, label))| {
                                    let active = state.active_tab == tab;
                                    let dispatch = on_action.clone();
                                    h_flex()
                                        .id(("settings-nav", ix))
                                        .h(px(34.))
                                        .px(px(10.))
                                        .rounded(px(6.))
                                        .gap(px(8.))
                                        .items_center()
                                        .bg(if active {
                                            colors.surface_active
                                        } else {
                                            rgba(0x0000_0000).into()
                                        })
                                        .hover(|s| s.bg(colors.surface_hover))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            dispatch(
                                                SettingsAction::Mutate(Box::new(move |st, _, _| {
                                                    st.active_tab = tab;
                                                })),
                                                this,
                                                window,
                                                cx,
                                            );
                                        }))
                                        .child(icon_16(
                                            icon,
                                            if active { colors.accent } else { colors.text_secondary },
                                        ))
                                        .child(
                                            div()
                                                .text_sm()
                                                .text_color(if active {
                                                    colors.text_primary
                                                } else {
                                                    colors.text_secondary
                                                })
                                                .child(label),
                                        )
                                })),
                        )
                        .child(hairline_v(colors))
                        // Right content scroll area
                        .child(
                            div()
                                .id("settings-content-scroll")
                                .flex_1()
                                .min_w_0()
                                .h_full()
                                .overflow_y_scroll()
                                .bg(colors.surface_panel)
                                .p(px(20.))
                                .child(active_body),
                        ),
                )
                .child(hairline_h(colors))
                // Footer bar
                .child(
                    h_flex()
                        .h(px(52.))
                        .px(px(16.))
                        .bg(colors.surface_titlebar)
                        .items_center()
                        .justify_between()
                        .child(
                            Button::new("settings-reset")
                                .ghost()
                                .lc_toolbar()
                                .label(i18n.t("settings.reset"))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    on_reset_btn(SettingsAction::ResetDefaults, this, window, cx);
                                })),
                        )
                        .child(
                            h_flex()
                                .gap(px(8.))
                                .items_center()
                                .child(
                                    Button::new("settings-cancel")
                                        .ghost()
                                        .lc_toolbar()
                                        .label(i18n.t("common.cancel"))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            on_cancel_btn(SettingsAction::Close, this, window, cx);
                                        })),
                                )
                                .child(
                                    Button::new("settings-save")
                                        .primary()
                                        .lc_action()
                                        .icon(IconName::Save)
                                        .label(i18n.t("settings.save"))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            on_save_btn(SettingsAction::Save, this, window, cx);
                                        })),
                                ),
                        ),
                ),
        )
}

fn render_appearance_tab<V: 'static>(
    state: &SettingsDialogState,
    colors: &DiffThemeColors,
    i18n: I18n,
    on_action: impl Fn(SettingsAction, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    cx: &mut Context<V>,
) -> impl IntoElement {
    let cfg = &state.draft_config;
    let font_size = cfg.font_size;

    v_flex()
        .w_full()
        .min_w_0()
        .gap(px(20.))
        // 4 Theme swatch cards
        .child(
            v_flex()
                .gap(px(8.))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(colors.text_primary)
                        .child(i18n.t("shell.theme")),
                )
                .child(
                    v_flex()
                        .gap(px(8.))
                        .children(ThemeId::ALL.chunks(2).enumerate().map(|(row_ix, pair)| {
                            h_flex()
                                .id(("theme-row", row_ix))
                                .gap(px(8.))
                                .children(pair.iter().copied().enumerate().map(|(col_ix, tid)| {
                                    let pal = tid.palette();
                                    let selected = cfg.theme == tid;
                                    let dispatch = on_action.clone();
                                    v_flex()
                                        .id(("theme-card", row_ix * 2 + col_ix))
                                        .flex_1()
                                        .p(px(12.))
                                        .gap(px(8.))
                                        .rounded(px(8.))
                                        .bg(colors.surface_editor)
                                        .border_1()
                                        .border_color(if selected {
                                            colors.accent
                                        } else {
                                            colors.border_default
                                        })
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            dispatch(
                                                SettingsAction::Mutate(Box::new(move |st, _, _| {
                                                    st.draft_config.theme = tid;
                                                })),
                                                this,
                                                window,
                                                cx,
                                            );
                                        }))
                                        // Mini palette preview bar
                                        .child(
                                            h_flex()
                                                .h(px(28.))
                                                .rounded(px(4.))
                                                .overflow_hidden()
                                                .border_1()
                                                .border_color(rgba_to_hsla(pal.border))
                                                .child(div().w(px(32.)).h_full().bg(rgba_to_hsla(pal.sidebar_bg)))
                                                .child(
                                                    h_flex()
                                                        .flex_1()
                                                        .h_full()
                                                        .bg(rgba_to_hsla(pal.editor_bg))
                                                        .px(px(6.))
                                                        .gap(px(4.))
                                                        .items_center()
                                                        .child(div().w(px(28.)).h(px(6.)).rounded(px(2.)).bg(rgba_to_hsla(pal.diff_del_gutter)))
                                                        .child(div().w(px(28.)).h(px(6.)).rounded(px(2.)).bg(rgba_to_hsla(pal.diff_add_gutter)))
                                                        .child(div().w(px(20.)).h(px(6.)).rounded(px(2.)).bg(rgba_to_hsla(pal.accent))),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .items_center()
                                                .justify_between()
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(colors.text_primary)
                                                        .child(tid.display_name(i18n.locale())),
                                                )
                                                .child(status_dot(if selected {
                                                    colors.accent
                                                } else {
                                                    colors.border_strong
                                                })),
                                        )
                                }))
                        })),
                ),
        )
        .child(hairline_h(colors))
        // Language & Font Size
        .child(
            h_flex()
                .gap(px(16.))
                .items_center()
                .justify_between()
                .child(
                    v_flex()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(colors.text_secondary)
                                .child(i18n.t("shell.language")),
                        )
                        .child(
                            h_flex()
                                .gap(px(6.))
                                .children(Locale::ALL.into_iter().enumerate().map(|(ix, loc)| {
                                    let active = cfg.locale == loc;
                                    let dispatch = on_action.clone();
                                    let mut btn = Button::new(("set-locale", ix))
                                        .lc_toolbar()
                                        .label(loc.native_name())
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            dispatch(
                                                SettingsAction::Mutate(Box::new(move |st, _, _| {
                                                    st.draft_config.locale = loc;
                                                })),
                                                this,
                                                window,
                                                cx,
                                            );
                                        }));
                                    btn = if active { btn.primary() } else { btn.secondary() };
                                    btn
                                })),
                        ),
                )
                .child(
                    v_flex()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(colors.text_secondary)
                                .child(i18n.pick("字号 (px)", "Font size (px)")),
                        )
                        .child(
                            h_flex()
                                .gap(px(6.))
                                .items_center()
                                .child(
                                    Button::new("font-dec")
                                        .secondary()
                                        .lc_icon()
                                        .label("-")
                                        .on_click({
                                            let dispatch = on_action.clone();
                                            cx.listener(move |this, _, window, cx| {
                                                dispatch(
                                                    SettingsAction::Mutate(Box::new(|st, _, _| {
                                                        st.draft_config.font_size =
                                                            (st.draft_config.font_size - 1.0).clamp(11.0, 18.0);
                                                    })),
                                                    this,
                                                    window,
                                                    cx,
                                                );
                                            })
                                        }),
                                )
                                .child(
                                    div()
                                        .w(px(44.))
                                        .text_center()
                                        .text_sm()
                                        .text_color(colors.text_primary)
                                        .child(format!("{font_size:.0} px")),
                                )
                                .child(
                                    Button::new("font-inc")
                                        .secondary()
                                        .lc_icon()
                                        .label("+")
                                        .on_click({
                                            let dispatch = on_action.clone();
                                            cx.listener(move |this, _, window, cx| {
                                                dispatch(
                                                    SettingsAction::Mutate(Box::new(|st, _, _| {
                                                        st.draft_config.font_size =
                                                            (st.draft_config.font_size + 1.0).clamp(11.0, 18.0);
                                                    })),
                                                    this,
                                                    window,
                                                    cx,
                                                );
                                            })
                                        }),
                                ),
                        ),
                ),
        )
        .child(hairline_h(colors))
        // Visual workspace toggles
        .child(
            v_flex()
                .gap(px(10.))
                .child(render_toggle_row(
                    "toggle-line-numbers",
                    i18n.pick("显示行号", "Show line numbers"),
                    cfg.show_line_numbers,
                    colors,
                    on_action.clone(),
                    |st, v| st.draft_config.show_line_numbers = v,
                    cx,
                ))
                .child(render_toggle_row(
                    "toggle-minimap",
                    i18n.t("shell.toggle_minimap"),
                    cfg.show_minimap,
                    colors,
                    on_action.clone(),
                    |st, v| st.draft_config.show_minimap = v,
                    cx,
                ))
                .child(render_toggle_row(
                    "toggle-line-strip",
                    i18n.t("text.line_detail_strip"),
                    cfg.show_line_detail_strip,
                    colors,
                    on_action.clone(),
                    |st, v| st.draft_config.show_line_detail_strip = v,
                    cx,
                ))
                .child(render_toggle_row(
                    "toggle-bezier",
                    i18n.t("text.bezier_ribbons"),
                    cfg.show_bezier_ribbons,
                    colors,
                    on_action,
                    |st, v| st.draft_config.show_bezier_ribbons = v,
                    cx,
                )),
        )
}

fn render_rules_tab<V: 'static>(
    state: &SettingsDialogState,
    inputs: &SettingsDialogInputs,
    colors: &DiffThemeColors,
    i18n: I18n,
    on_action: impl Fn(SettingsAction, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    cx: &mut Context<V>,
) -> impl IntoElement {
    let rules = &state.draft_config.default_rules;
    let modes = [
        (ComparisonMode::TimestampSize, i18n.t("folder.compare_timestamp")),
        (ComparisonMode::BinaryBlake3, i18n.t("folder.compare_binary")),
        (ComparisonMode::RulesBasedText, i18n.t("folder.compare_rules")),
    ];
    let algos = [
        (DiffAlgorithmKind::Myers, i18n.t("text.algo_myers")),
        (DiffAlgorithmKind::Patience, i18n.t("text.algo_patience")),
        (DiffAlgorithmKind::Histogram, i18n.t("text.algo_histogram")),
    ];
    let current_format = state.draft_rules.get(state.selected_format_ix);

    v_flex()
        .w_full()
        .min_w_0()
        .gap(px(16.))
        // Comparison strategy & diff algorithm
        .child(
            v_flex()
                .gap(px(8.))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(colors.text_secondary)
                        .child(i18n.t("toolbar.rules")),
                )
                .child(
                    h_flex()
                        .gap(px(6.))
                        .children(modes.into_iter().enumerate().map(|(ix, (mode, label))| {
                            let active = rules.mode == mode;
                            let dispatch = on_action.clone();
                            let mut btn = Button::new(("cmp-mode", ix))
                                .lc_chip()
                                .label(label)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    dispatch(
                                        SettingsAction::Mutate(Box::new(move |st, _, _| {
                                            st.draft_config.default_rules.mode = mode;
                                        })),
                                        this,
                                        window,
                                        cx,
                                    );
                                }));
                            btn = if active { btn.primary() } else { btn.secondary() };
                            btn
                        })),
                )
                .child(
                    h_flex()
                        .gap(px(6.))
                        .items_center()
                        .child(
                            div()
                                .text_xs()
                                .text_color(colors.text_muted)
                                .child(i18n.t("text.algorithm")),
                        )
                        .children(algos.into_iter().enumerate().map(|(ix, (algo, label))| {
                            let active = rules.algorithm == algo;
                            let dispatch = on_action.clone();
                            let mut btn = Button::new(("diff-algo", ix))
                                .lc_chip()
                                .label(label)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    dispatch(
                                        SettingsAction::Mutate(Box::new(move |st, _, _| {
                                            st.draft_config.default_rules.algorithm = algo;
                                        })),
                                        this,
                                        window,
                                        cx,
                                    );
                                }));
                            btn = if active { btn.primary() } else { btn.secondary() };
                            btn
                        })),
                ),
        )
        .child(hairline_h(colors))
        // Ignore toggles
        .child(
            v_flex()
                .gap(px(8.))
                .child(render_toggle_row(
                    "rule-ign-ws",
                    i18n.t("text.ignore_whitespace"),
                    rules.ignore_whitespace,
                    colors,
                    on_action.clone(),
                    |st, v| st.draft_config.default_rules.ignore_whitespace = v,
                    cx,
                ))
                .child(render_toggle_row(
                    "rule-ign-comments",
                    i18n.t("text.ignore_comments"),
                    rules.ignore_comments,
                    colors,
                    on_action.clone(),
                    |st, v| st.draft_config.default_rules.ignore_comments = v,
                    cx,
                ))
                .child(render_toggle_row(
                    "rule-ign-case",
                    i18n.t("text.ignore_case"),
                    rules.ignore_case,
                    colors,
                    on_action.clone(),
                    |st, v| st.draft_config.default_rules.ignore_case = v,
                    cx,
                ))
                .child(render_toggle_row(
                    "rule-ign-eol",
                    i18n.t("text.ignore_eol"),
                    rules.ignore_eol,
                    colors,
                    on_action.clone(),
                    |st, v| st.draft_config.default_rules.ignore_eol = v,
                    cx,
                ))
                .child(render_toggle_row(
                    "rule-ast",
                    i18n.t("text.ast_semantic"),
                    rules.use_ast_semantics,
                    colors,
                    on_action.clone(),
                    |st, v| st.draft_config.default_rules.use_ast_semantics = v,
                    cx,
                ))
                .child(render_toggle_row(
                    "rule-moves",
                    i18n.t("text.move_detection"),
                    rules.detect_moves,
                    colors,
                    on_action.clone(),
                    |st, v| st.draft_config.default_rules.detect_moves = v,
                    cx,
                ))
                .child(render_toggle_row(
                    "rule-gitignore",
                    i18n.t("folder.gitignore"),
                    rules.respect_gitignore,
                    colors,
                    on_action.clone(),
                    |st, v| st.draft_config.default_rules.respect_gitignore = v,
                    cx,
                )),
        )
        .child(hairline_h(colors))
        // Custom Grammar Regex Rules per FileFormatRule
        .child(
            v_flex()
                .gap(px(8.))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(colors.text_secondary)
                        .child(i18n.pick("文件格式与自定义语法正则规则", "File format & custom grammar regex rules")),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .gap(px(4.))
                        .children(state.draft_rules.iter().enumerate().map(|(ix, fmt)| {
                            let active = ix == state.selected_format_ix;
                            let dispatch = on_action.clone();
                            let mut btn = Button::new(("fmt-select", ix))
                                .lc_chip()
                                .label(fmt.name.clone())
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    dispatch(
                                        SettingsAction::Mutate(Box::new(move |st, _, _| {
                                            st.selected_format_ix = ix;
                                        })),
                                        this,
                                        window,
                                        cx,
                                    );
                                }));
                            btn = if active { btn.primary() } else { btn.ghost() };
                            btn
                        })),
                )
                .child(
                    v_flex()
                        .p(px(10.))
                        .gap(px(6.))
                        .rounded(px(6.))
                        .bg(colors.surface_editor)
                        .border_1()
                        .border_color(colors.border_default)
                        .children(
                            current_format
                                .map(|fmt| {
                                    fmt.grammars
                                        .iter()
                                        .enumerate()
                                        .map(|(rix, rule)| {
                                            let dispatch = on_action.clone();
                                            h_flex()
                                                .id(("grammar-row", rix))
                                                .h(px(28.))
                                                .px(px(6.))
                                                .rounded(px(4.))
                                                .bg(colors.surface_panel)
                                                .items_center()
                                                .justify_between()
                                                .gap(px(8.))
                                                .child(
                                                    h_flex()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .overflow_hidden()
                                                        .gap(px(8.))
                                                        .items_center()
                                                        .child(
                                                            div()
                                                                .flex_shrink_0()
                                                                .text_xs()
                                                                .text_color(colors.text_primary)
                                                                .child(rule.name.clone()),
                                                        )
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w_0()
                                                                .truncate()
                                                                .text_xs()
                                                                .text_color(colors.text_muted)
                                                                .child(format!(
                                                                    "{}{}",
                                                                    rule.pattern,
                                                                    rule.end_pattern
                                                                        .as_deref()
                                                                        .map(|e| format!(" .. {e}"))
                                                                        .unwrap_or_default()
                                                                )),
                                                        ),
                                                )
                                                .child(
                                                    Button::new(("del-grammar", rix))
                                                        .ghost()
                                                        .lc_icon_sm()
                                                        .icon(IconName::X)
                                                        .on_click(cx.listener(
                                                            move |this, _, window, cx| {
                                                                dispatch(
                                                                    SettingsAction::Mutate(Box::new(
                                                                        move |st, _, _| {
                                                                            st.delete_grammar_rule(rix);
                                                                        },
                                                                    )),
                                                                    this,
                                                                    window,
                                                                    cx,
                                                                );
                                                            },
                                                        )),
                                                )
                                                .into_any_element()
                                        })
                                        .collect::<Vec<_>>()
                                })
                                .unwrap_or_default(),
                        )
                        // Add new custom regex grammar rule row
                        .child(
                            h_flex()
                                .gap(px(6.))
                                .pt(px(4.))
                                .items_center()
                                .child(div().flex_1().child(Input::new(&inputs.grammar_name).small()))
                                .child(div().flex_1().child(Input::new(&inputs.grammar_pattern).small()))
                                .child(div().w(px(110.)).child(Input::new(&inputs.grammar_end_pattern).small()))
                                .child(
                                    Button::new("add-grammar-rule")
                                        .secondary()
                                        .lc_toolbar()
                                        .icon(IconName::Plus)
                                        .label(i18n.pick("添加", "Add"))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            on_action(
                                                SettingsAction::Mutate(Box::new(|st, window, cx| {
                                                    st.add_custom_grammar_rule(window, cx);
                                                })),
                                                this,
                                                window,
                                                cx,
                                            );
                                        })),
                                ),
                        ),
                ),
        )
}

fn render_ai_tab<V: 'static>(
    state: &SettingsDialogState,
    inputs: &SettingsDialogInputs,
    colors: &DiffThemeColors,
    i18n: I18n,
    on_action: impl Fn(SettingsAction, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    cx: &mut Context<V>,
) -> impl IntoElement {
    let raw_base_url = inputs.ai_base_url.read(cx).value().trim().to_string();
    let raw_model = inputs.ai_model.read(cx).value().trim().to_string();
    let raw_key = inputs.ai_api_key.read(cx).value().to_string();
    let probe_cfg = AiConfig {
        base_url: if raw_base_url.is_empty() {
            state.draft_config.ai.base_url.clone()
        } else {
            raw_base_url
        },
        model: if raw_model.is_empty() {
            state.draft_config.ai.model.clone()
        } else {
            raw_model.clone()
        },
        api_key: if raw_key.trim().is_empty() {
            None
        } else {
            Some(raw_key.clone())
        },
        ..state.draft_config.ai.clone()
    };
    let is_local_offline = probe_cfg.is_local_offline();
    let active_preset = probe_cfg.provider_preset;

    let (status_color, status_text) = match resolve_credential(&probe_cfg) {
        Ok((key, CredentialSource::Config)) if key.trim().is_empty() && is_local_offline => (
            colors.success,
            i18n.pick(
                "本地离线模式已就绪（API Key 为可选项）",
                "Local offline mode ready (API key optional)",
            ),
        ),
        Ok((_, CredentialSource::Config)) => (
            colors.success,
            i18n.pick("已使用设置中的 API Key", "Active: API Key from Settings"),
        ),
        Ok((_, CredentialSource::EnvLovelyCompare)) => (
            colors.success,
            i18n.pick(
                "已回退读取环境变量 LOVELYCOMPARE_AI_KEY",
                "Active: Fallback to LOVELYCOMPARE_AI_KEY",
            ),
        ),
        Ok((_, CredentialSource::EnvOpenAi)) => (
            colors.success,
            i18n.pick(
                "已回退读取环境变量 OPENAI_API_KEY",
                "Active: Fallback to OPENAI_API_KEY",
            ),
        ),
        Err(_) if is_local_offline => (
            colors.success,
            i18n.pick(
                "本地离线模式已就绪（API Key 为可选项）",
                "Local offline mode ready (API key optional)",
            ),
        ),
        Err(_) => (colors.warning, i18n.t("ai.not_configured")),
    };

    let on_preset_click = on_action.clone();
    let on_refresh_models = on_action.clone();
    let on_pick_model = on_action.clone();
    let on_toggle_mask = on_action.clone();
    let on_test_conn = on_action;
    let is_testing = matches!(state.ai_test_state, AiConnectionCheckState::Testing);
    let expected_models_gen = state.local_models_generation + 1;
    let fetch_cfg = probe_cfg.clone();

    let preset_button = |id: &'static str, preset: AiProviderPreset, icon: IconName, label: &'static str| {
        let selected = active_preset == preset;
        let dispatch = on_preset_click.clone();
        let mut btn = Button::new(id)
            .lc_toolbar()
            .icon(icon)
            .label(label)
            .on_click(cx.listener(move |this, _, window, cx| {
                dispatch(
                    SettingsAction::Mutate(Box::new(move |st, window, cx| {
                        st.apply_ai_preset(preset, window, cx);
                    })),
                    this,
                    window,
                    cx,
                );
            }));
        btn = if selected { btn.primary() } else { btn.secondary() };
        btn
    };

    v_flex()
        .w_full()
        .min_w_0()
        .gap(px(10.))
        // Privacy guarantee callout
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .p(px(10.))
                .gap(px(10.))
                .rounded(px(6.))
                .bg(colors.surface_editor)
                .border_1()
                .border_color(colors.border_default)
                .items_start()
                .child(icon_16(IconName::ShieldCheck, colors.success))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(colors.text_primary)
                                .child(i18n.pick("严格手动触发隐私策略", "Strict Manual-Trigger Privacy Policy")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(colors.text_secondary)
                                .child(i18n.t("ai.manual_only_notice")),
                        ),
                ),
        )
        // One-click provider presets
        .child(
            v_flex()
                .gap(px(6.))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(colors.text_secondary)
                        .child(i18n.pick("一键推理服务预设", "Provider Presets")),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .gap(px(6.))
                        .child(preset_button(
                            "ai-preset-openai",
                            AiProviderPreset::OpenAiCompatible,
                            IconName::Globe,
                            i18n.pick("OpenAI 兼容云端", "OpenAI Cloud"),
                        ))
                        .child(preset_button(
                            "ai-preset-ollama",
                            AiProviderPreset::OllamaLocal,
                            IconName::Cpu,
                            i18n.pick("Ollama 本地离线", "Ollama Local"),
                        ))
                        .child(preset_button(
                            "ai-preset-lmstudio",
                            AiProviderPreset::LmStudioLocal,
                            IconName::Server,
                            i18n.pick("LM Studio 本地离线", "LM Studio Local"),
                        )),
                )
                .children(if is_local_offline {
                    vec![
                        h_flex()
                            .w_full()
                            .min_w_0()
                            .px(px(10.))
                            .py(px(8.))
                            .gap(px(8.))
                            .rounded(px(6.))
                            .bg(colors.add_bg)
                            .border_1()
                            .border_color(colors.add_gutter)
                            .items_start()
                            .child(icon_14(IconName::ShieldCheck, colors.success))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(px(2.))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(colors.add_fg)
                                            .child(i18n.pick(
                                                "100% 离线本地推理 · 零外发 (仅限 localhost)",
                                                "100% Offline Local Inference · Zero Cloud (localhost only)",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(colors.text_secondary)
                                            .child(i18n.pick(
                                                "API Key 为可选项（可留空），所有代码与差异仅在本机回环地址处理。",
                                                "API Key is optional (may stay blank); all code & diff context stays on localhost.",
                                            )),
                                    ),
                            )
                            .into_any_element(),
                    ]
                } else {
                    Vec::new()
                }),
        )
        // Base URL
        .child(
            v_flex()
                .gap(px(6.))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(colors.text_secondary)
                        .child(i18n.t("ai.base_url")),
                )
                .child(Input::new(&inputs.ai_base_url).small()),
        )
        // Model + Local Model Refresh & Clickable Chips
        .child(
            v_flex()
                .gap(px(6.))
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(colors.text_secondary)
                                .child(i18n.t("ai.model")),
                        )
                        .child(
                            Button::new("ai-refresh-local-models")
                                .secondary()
                                .lc_chip()
                                .icon(IconName::RefreshCw)
                                .disabled(state.local_models_loading)
                                .label(if state.local_models_loading {
                                    i18n.pick("拉取本地模型中...", "Loading models...")
                                } else {
                                    i18n.pick("刷新本地模型", "Refresh Local Models")
                                })
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let dispatch_start = on_refresh_models.clone();
                                    let dispatch_done = on_refresh_models.clone();
                                    let cfg = fetch_cfg.clone();
                                    dispatch_start(
                                        SettingsAction::Mutate(Box::new(|st, _, _| {
                                            st.local_models_loading = true;
                                            st.local_models_error = None;
                                            st.local_models_generation += 1;
                                        })),
                                        this,
                                        window,
                                        cx,
                                    );
                                    let bg = cx.background_executor().spawn(async move {
                                        let client = AiClient::new(cfg);
                                        client.list_local_models(ManualInvocation::ui_click(
                                            "settings-list-local-models",
                                        ))
                                    });
                                    cx.spawn_in(window, async move |this, cx| {
                                        let outcome = bg.await;
                                        let _ = this.update_in(cx, |view, window, cx| {
                                            let res = outcome.map_err(|e| e.to_string());
                                            dispatch_done(
                                                SettingsAction::Mutate(Box::new(
                                                    move |st, _, _| {
                                                        if st.local_models_generation
                                                            != expected_models_gen
                                                        {
                                                            return;
                                                        }
                                                        st.local_models_loading = false;
                                                        match res {
                                                            Ok(models) => {
                                                                st.local_models = models;
                                                                st.local_models_error = None;
                                                            }
                                                            Err(err) => {
                                                                st.local_models_error = Some(err);
                                                            }
                                                        }
                                                    },
                                                )),
                                                view,
                                                window,
                                                cx,
                                            );
                                        });
                                    })
                                    .detach();
                                })),
                        ),
                )
                .child(Input::new(&inputs.ai_model).small())
                .children(if !state.local_models.is_empty() {
                    vec![
                        h_flex()
                            .flex_wrap()
                            .gap(px(4.))
                            .children(state.local_models.iter().enumerate().map(|(ix, m)| {
                                let is_active = raw_model == *m;
                                let model_name = m.clone();
                                let dispatch = on_pick_model.clone();
                                let mut chip = Button::new(("ai-local-model-chip", ix))
                                    .lc_chip()
                                    .label(m.clone())
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let chosen = model_name.clone();
                                        dispatch(
                                            SettingsAction::Mutate(Box::new(
                                                move |st, window, cx| {
                                                    st.set_ai_model(chosen.clone(), window, cx);
                                                },
                                            )),
                                            this,
                                            window,
                                            cx,
                                        );
                                    }));
                                chip = if is_active {
                                    chip.primary()
                                } else {
                                    chip.ghost()
                                };
                                chip
                            }))
                            .into_any_element(),
                    ]
                } else {
                    Vec::new()
                })
                .children(state.local_models_error.as_ref().map(|err| {
                    div()
                        .text_xs()
                        .text_color(colors.danger)
                        .child(err.clone())
                        .into_any_element()
                })),
        )
        // API Key with masked preview & show/hide toggle
        .child(
            v_flex()
                .gap(px(6.))
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(colors.text_secondary)
                                .child(if is_local_offline {
                                    i18n.pick("API Key (本地离线可选)", "API Key (Optional for Local)")
                                } else {
                                    i18n.t("ai.api_key")
                                }),
                        )
                        .child(
                            Button::new("toggle-key-mask")
                                .ghost()
                                .lc_chip()
                                .icon(if state.show_api_key {
                                    IconName::EyeOff
                                } else {
                                    IconName::Eye
                                })
                                .label(if state.show_api_key {
                                    i18n.pick("隐藏密钥", "Mask key")
                                } else {
                                    i18n.pick("编辑 / 显示明文", "Edit / Reveal")
                                })
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    on_toggle_mask(
                                        SettingsAction::Mutate(Box::new(|st, _, _| {
                                            st.show_api_key = !st.show_api_key;
                                        })),
                                        this,
                                        window,
                                        cx,
                                    );
                                })),
                        ),
                )
                .child(if state.show_api_key || raw_key.trim().is_empty() {
                    Input::new(&inputs.ai_api_key).small().cleanable(true).into_any_element()
                } else {
                    h_flex()
                        .h(px(30.))
                        .px(px(10.))
                        .rounded(px(6.))
                        .bg(colors.surface_editor)
                        .border_1()
                        .border_color(colors.border_default)
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .text_color(colors.text_primary)
                                .child(masked_key_preview(&raw_key)),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(colors.text_muted)
                                .child(i18n.pick("已脱敏隐藏", "Masked")),
                        )
                        .into_any_element()
                })
                .child(
                    div()
                        .text_xs()
                        .text_color(colors.text_muted)
                        .child(i18n.t("ai.env_fallback_hint")),
                ),
        )
        // Live Key Resolution + Manual Connection Test
        .child(
            v_flex()
                .w_full()
                .min_w_0()
                .gap(px(8.))
                .child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .px(px(10.))
                        .py(px(8.))
                        .gap(px(8.))
                        .rounded(px(6.))
                        .bg(colors.surface_editor)
                        .border_1()
                        .border_color(colors.border_default)
                        .items_center()
                        .justify_between()
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(8.))
                                .items_center()
                                .child(status_dot(status_color))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(colors.text_secondary)
                                        .child(status_text),
                                ),
                        )
                        .child(
                            Button::new("ai-test-connection")
                                .secondary()
                                .lc_toolbar()
                                .icon(IconName::Zap)
                                .disabled(is_testing)
                                .label(if is_testing {
                                    i18n.pick("测试连接中...", "Testing...")
                                } else {
                                    i18n.pick("测试连接", "Test Connection")
                                })
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    on_test_conn(SettingsAction::TestAiConnection, this, window, cx);
                                })),
                        ),
                )
                .children(match &state.ai_test_state {
                    AiConnectionCheckState::Idle => Vec::new(),
                    AiConnectionCheckState::Testing => vec![
                        h_flex()
                            .px(px(10.))
                            .py(px(8.))
                            .gap(px(8.))
                            .rounded(px(6.))
                            .bg(colors.surface_editor)
                            .border_1()
                            .border_color(colors.border_default)
                            .items_center()
                            .child(status_dot(colors.info))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(colors.text_secondary)
                                    .child(i18n.pick(
                                        "正在后台向 OpenAI 兼容接口发起单次手动连通性测试...",
                                        "Running manual background connection test...",
                                    )),
                            )
                            .into_any_element(),
                    ],
                    AiConnectionCheckState::Success(st) => {
                        let source_label = match st.credential_source {
                            CredentialSource::Config => i18n.pick("设置密钥", "Config key"),
                            CredentialSource::EnvLovelyCompare => "LOVELYCOMPARE_AI_KEY",
                            CredentialSource::EnvOpenAi => "OPENAI_API_KEY",
                        };
                        vec![
                            v_flex()
                                .px(px(10.))
                                .py(px(8.))
                                .gap(px(4.))
                                .rounded(px(6.))
                                .bg(colors.add_bg)
                                .border_1()
                                .border_color(colors.add_gutter)
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            h_flex()
                                                .gap(px(6.))
                                                .items_center()
                                                .child(status_dot(colors.success))
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(colors.add_fg)
                                                        .child(format!(
                                                            "{} · {} · {} ms",
                                                            i18n.pick("连接成功", "Connected"),
                                                            st.model,
                                                            st.latency_ms
                                                        )),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(colors.text_muted)
                                                .child(source_label),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(colors.text_secondary)
                                        .child(format!("{} — {}", st.endpoint, st.message)),
                                )
                                .into_any_element(),
                        ]
                    }
                    AiConnectionCheckState::Failed(err) => vec![
                        h_flex()
                            .px(px(10.))
                            .py(px(8.))
                            .gap(px(8.))
                            .rounded(px(6.))
                            .bg(colors.del_bg)
                            .border_1()
                            .border_color(colors.del_gutter)
                            .items_start()
                            .child(status_dot(colors.danger))
                            .child(
                                div()
                                    .flex_1()
                                    .text_xs()
                                    .text_color(colors.del_fg)
                                    .child(err.clone()),
                            )
                            .into_any_element(),
                    ],
                }),
        )
}

fn render_sftp_tab<V: 'static>(
    state: &SettingsDialogState,
    inputs: &SettingsDialogInputs,
    colors: &DiffThemeColors,
    i18n: I18n,
    on_action: impl Fn(SettingsAction, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    cx: &mut Context<V>,
) -> impl IntoElement {
    let auth_choices = [
        (SftpAuthChoice::Agent, i18n.pick("SSH Agent", "SSH Agent")),
        (SftpAuthChoice::PrivateKey, i18n.pick("SSH 私钥", "Private Key")),
        (SftpAuthChoice::Password, i18n.pick("密码 / 环境变量", "Password / Env")),
    ];

    v_flex()
        .w_full()
        .min_w_0()
        .gap(px(14.))
        // Saved SFTP profiles list
        .child(
            v_flex()
                .gap(px(6.))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(colors.text_secondary)
                        .child(format!(
                            "{} ({})",
                            i18n.t("settings.sftp"),
                            state.draft_config.sftp_profiles.len()
                        )),
                )
                .child(
                    v_flex()
                        .p(px(8.))
                        .gap(px(4.))
                        .rounded(px(6.))
                        .bg(colors.surface_editor)
                        .border_1()
                        .border_color(colors.border_default)
                        .children(if state.draft_config.sftp_profiles.is_empty() {
                            vec![
                                div()
                                    .py(px(10.))
                                    .px(px(6.))
                                    .text_xs()
                                    .text_color(colors.text_muted)
                                    .child(i18n.pick(
                                        "暂无 SFTP 远程配置，可在下方添加",
                                        "No SFTP profiles configured yet",
                                    ))
                                    .into_any_element(),
                            ]
                        } else {
                            state
                                .draft_config
                                .sftp_profiles
                                .iter()
                                .enumerate()
                                .map(|(ix, prof)| {
                                    let prof_clone = prof.clone();
                                    let del_id = prof.id.clone();
                                    let edit_action = on_action.clone();
                                    let del_action = on_action.clone();
                                    let editing = state.editing_sftp_id.as_deref() == Some(prof.id.as_str());

                                    h_flex()
                                        .id(("sftp-prof", ix))
                                        .h(px(32.))
                                        .px(px(8.))
                                        .rounded(px(4.))
                                        .bg(if editing {
                                            colors.surface_active
                                        } else {
                                            colors.surface_panel
                                        })
                                        .items_center()
                                        .justify_between()
                                        .gap(px(8.))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            let p = prof_clone.clone();
                                            edit_action(
                                                SettingsAction::Mutate(Box::new(move |st, window, cx| {
                                                    st.load_sftp_profile_into_form(&p, window, cx);
                                                })),
                                                this,
                                                window,
                                                cx,
                                            );
                                        }))
                                        .child(
                                            h_flex()
                                                .flex_1()
                                                .min_w_0()
                                                .overflow_hidden()
                                                .gap(px(8.))
                                                .items_center()
                                                .child(icon_14(IconName::Server, colors.text_secondary))
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(colors.text_primary)
                                                        .child(prof.name.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .truncate()
                                                        .text_xs()
                                                        .text_color(colors.text_muted)
                                                        .child(format!(
                                                            "{}@{}:{}{}",
                                                            prof.username, prof.host, prof.port, prof.default_path
                                                        )),
                                                ),
                                        )
                                        .child(
                                            Button::new(("del-sftp", ix))
                                                .ghost()
                                                .lc_icon_sm()
                                                .icon(IconName::X)
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    cx.stop_propagation();
                                                    let id = del_id.clone();
                                                    del_action(
                                                        SettingsAction::Mutate(Box::new(move |st, _, _| {
                                                            st.delete_sftp_profile(&id);
                                                        })),
                                                        this,
                                                        window,
                                                        cx,
                                                    );
                                                })),
                                        )
                                        .into_any_element()
                                })
                                .collect()
                        }),
                ),
        )
        .child(hairline_h(colors))
        // Add / Edit SFTP form
        .child(
            v_flex()
                .gap(px(10.))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(colors.text_secondary)
                        .child(if state.editing_sftp_id.is_some() {
                            i18n.pick("编辑 SFTP 配置", "Edit SFTP Profile")
                        } else {
                            i18n.pick("添加 SFTP 配置", "Add SFTP Profile")
                        }),
                )
                .child(
                    h_flex()
                        .gap(px(8.))
                        .child(div().flex_1().child(Input::new(&inputs.sftp_name).small()))
                        .child(div().flex_1().child(Input::new(&inputs.sftp_host).small()))
                        .child(div().w(px(72.)).child(Input::new(&inputs.sftp_port).small())),
                )
                .child(
                    h_flex()
                        .gap(px(8.))
                        .child(div().flex_1().child(Input::new(&inputs.sftp_username).small()))
                        .child(div().flex_1().child(Input::new(&inputs.sftp_path).small())),
                )
                .child(
                    h_flex()
                        .gap(px(6.))
                        .items_center()
                        .children(auth_choices.into_iter().enumerate().map(|(ix, (choice, label))| {
                            let active = state.sftp_auth_choice == choice;
                            let dispatch = on_action.clone();
                            let mut btn = Button::new(("sftp-auth", ix))
                                .lc_chip()
                                .label(label)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    dispatch(
                                        SettingsAction::Mutate(Box::new(move |st, _, _| {
                                            st.sftp_auth_choice = choice;
                                        })),
                                        this,
                                        window,
                                        cx,
                                    );
                                }));
                            btn = if active { btn.primary() } else { btn.secondary() };
                            btn
                        })),
                )
                .child(Input::new(&inputs.sftp_secret_ref).small())
                .child(render_toggle_row(
                    "sftp-ssh-cfg",
                    i18n.pick("读取 ~/.ssh/config", "Read ~/.ssh/config"),
                    state.sftp_use_ssh_config,
                    colors,
                    on_action.clone(),
                    |st, v| st.sftp_use_ssh_config = v,
                    cx,
                ))
                .child(
                    h_flex()
                        .gap(px(8.))
                        .justify_end()
                        .child(
                            Button::new("sftp-clear-form")
                                .ghost()
                                .lc_toolbar()
                                .label(i18n.pick("清空", "Clear"))
                                .on_click({
                                    let dispatch = on_action.clone();
                                    cx.listener(move |this, _, window, cx| {
                                        dispatch(
                                            SettingsAction::Mutate(Box::new(|st, window, cx| {
                                                st.reset_sftp_form(window, cx);
                                            })),
                                            this,
                                            window,
                                            cx,
                                        );
                                    })
                                }),
                        )
                        .child(
                            Button::new("sftp-save-profile")
                                .secondary()
                                .lc_action()
                                .icon(IconName::Plus)
                                .label(if state.editing_sftp_id.is_some() {
                                    i18n.pick("更新配置", "Update Profile")
                                } else {
                                    i18n.pick("保存配置", "Add Profile")
                                })
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    on_action(
                                        SettingsAction::Mutate(Box::new(|st, window, cx| {
                                            st.save_sftp_form(window, cx);
                                        })),
                                        this,
                                        window,
                                        cx,
                                    );
                                })),
                        ),
                ),
        )
}

fn render_toggle_row<V: 'static>(
    id: &'static str,
    label: &'static str,
    checked: bool,
    colors: &DiffThemeColors,
    on_action: impl Fn(SettingsAction, &mut V, &mut Window, &mut Context<V>) + Clone + 'static,
    setter: fn(&mut SettingsDialogState, bool),
    cx: &mut Context<V>,
) -> impl IntoElement {
    h_flex()
        .w_full()
        .h(px(28.))
        .items_center()
        .justify_between()
        .child(
            div()
                .text_xs()
                .text_color(colors.text_primary)
                .child(label),
        )
        .child(
            Switch::new(id)
                .small()
                .checked(checked)
                .on_change(cx.listener(move |this, next: &bool, window, cx| {
                    let val = *next;
                    on_action(
                        SettingsAction::Mutate(Box::new(move |st, _, _| setter(st, val))),
                        this,
                        window,
                        cx,
                    );
                })),
        )
}

#[cfg(test)]
mod tests {
    use super::masked_key_preview;

    #[test]
    fn api_key_masking_never_exposes_middle_characters() {
        assert_eq!(masked_key_preview(""), "");
        assert_eq!(masked_key_preview("short"), "*****");
        let masked = masked_key_preview("sk-proj-1234567890abcdef");
        assert!(masked.starts_with("sk-p"));
        assert!(masked.ends_with("cdef"));
        assert!(!masked.contains("1234567890"));
    }
}
