//! Cross-OS HID hotkey remapping engine (built-in profiles + user custom rules).

use lanx_proto::hid::{self, KeyChord, ModifierMask};
use lanx_proto::{HotkeyRuleConfig, LanxConfig, NodeId, PlatformKind};

#[derive(Clone, Debug)]
struct CompiledRule {
    id: String,
    target: String,
    from: KeyChord,
    to: KeyChord,
}

/// Outcome of evaluating a key chord against custom rules and built-in OS profiles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemapOutcome {
    pub hid_page_out: u16,
    pub hid_usage_out: u16,
    pub mods_out: ModifierMask,
    pub key_name_out: String,
    pub matched_rule_id: Option<String>,
}

/// Evaluates custom and built-in cross-OS hotkey rules for a target device.
#[derive(Clone, Debug, Default)]
pub struct HotkeyRemapper {
    custom_rules: Vec<CompiledRule>,
}

impl HotkeyRemapper {
    pub fn from_config(config: &LanxConfig) -> Self {
        Self::from_rule_configs(&config.kvm.custom_hotkey_rules)
    }

    pub fn from_rule_configs(rules: &[HotkeyRuleConfig]) -> Self {
        let mut custom_rules = Vec::with_capacity(rules.len());
        for rule in rules {
            if let (Ok(from), Ok(to)) = (hid::parse_chord(&rule.from), hid::parse_chord(&rule.to)) {
                custom_rules.push(CompiledRule {
                    id: rule.id.clone(),
                    target: rule.target.clone(),
                    from,
                    to,
                });
            }
        }
        Self { custom_rules }
    }

    /// Evaluates custom rules first, then the active built-in profile for the target.
    pub fn remap(
        &self,
        hid_page: u16,
        hid_usage: u16,
        mods: ModifierMask,
        target_node_id: NodeId,
        target_name: &str,
        target_platform: &PlatformKind,
        hotkey_profile: Option<&str>,
    ) -> RemapOutcome {
        let target_id_str = target_node_id.to_string();

        // 1. User custom rules take precedence over built-in profiles.
        for rule in &self.custom_rules {
            if target_matches(&rule.target, &target_id_str, target_name, target_platform)
                && rule.from.matches_event(hid_page, hid_usage, mods)
            {
                return RemapOutcome {
                    hid_page_out: rule.to.hid_page,
                    hid_usage_out: rule.to.hid_usage,
                    mods_out: rule.to.modifiers,
                    key_name_out: hid::format_chord(&rule.to),
                    matched_rule_id: Some(rule.id.clone()),
                };
            }
        }

        // 2. Built-in profile (explicit override or inferred from target platform).
        let effective_profile = hotkey_profile.or(match target_platform {
            PlatformKind::Macos => Some("win_to_mac"),
            PlatformKind::Android => Some("desktop_to_android"),
            _ => None,
        });

        if let Some(profile_name) = effective_profile {
            for rule in builtin_profile_rules(profile_name) {
                if rule.from.matches_event(hid_page, hid_usage, mods) {
                    return RemapOutcome {
                        hid_page_out: rule.to.hid_page,
                        hid_usage_out: rule.to.hid_usage,
                        mods_out: rule.to.modifiers,
                        key_name_out: hid::format_chord(&rule.to),
                        matched_rule_id: Some(rule.id),
                    };
                }
            }
        }

        // 3. No rule matched: pass through unchanged.
        let passthrough = KeyChord {
            modifiers: mods,
            hid_page,
            hid_usage,
        };
        RemapOutcome {
            hid_page_out: hid_page,
            hid_usage_out: hid_usage,
            mods_out: mods,
            key_name_out: hid::format_chord(&passthrough),
            matched_rule_id: None,
        }
    }
}

fn target_matches(
    rule_target: &str,
    target_node_id: &str,
    target_name: &str,
    target_platform: &PlatformKind,
) -> bool {
    let t = rule_target.trim();
    t == "*"
        || t.eq_ignore_ascii_case("all")
        || t.eq_ignore_ascii_case(target_node_id)
        || t.eq_ignore_ascii_case(target_name)
        || t.eq_ignore_ascii_case(target_platform.as_str())
}

fn rule(id: &str, from: &str, to: &str) -> CompiledRule {
    CompiledRule {
        id: id.to_string(),
        target: "*".to_string(),
        from: hid::parse_chord(from).expect("valid built-in from chord"),
        to: hid::parse_chord(to).expect("valid built-in to chord"),
    }
}

fn builtin_profile_rules(profile: &str) -> Vec<CompiledRule> {
    match profile.trim().to_ascii_lowercase().as_str() {
        "win_to_mac" => vec![
            rule("win_ctrl_c_to_mac_cmd_c", "Ctrl+C", "Cmd+C"),
            rule("win_ctrl_v_to_mac_cmd_v", "Ctrl+V", "Cmd+V"),
            rule("win_ctrl_x_to_mac_cmd_x", "Ctrl+X", "Cmd+X"),
            rule("win_ctrl_z_to_mac_cmd_z", "Ctrl+Z", "Cmd+Z"),
            rule("win_ctrl_y_to_mac_cmd_shift_z", "Ctrl+Y", "Cmd+Shift+Z"),
            rule(
                "win_ctrl_shift_z_to_mac_cmd_shift_z",
                "Ctrl+Shift+Z",
                "Cmd+Shift+Z",
            ),
            rule("win_ctrl_a_to_mac_cmd_a", "Ctrl+A", "Cmd+A"),
            rule("win_ctrl_f_to_mac_cmd_f", "Ctrl+F", "Cmd+F"),
            rule("win_ctrl_s_to_mac_cmd_s", "Ctrl+S", "Cmd+S"),
            rule("win_ctrl_w_to_mac_cmd_w", "Ctrl+W", "Cmd+W"),
            rule("win_ctrl_t_to_mac_cmd_t", "Ctrl+T", "Cmd+T"),
            rule("win_ctrl_n_to_mac_cmd_n", "Ctrl+N", "Cmd+N"),
            rule("win_ctrl_r_to_mac_cmd_r", "Ctrl+R", "Cmd+R"),
            rule("win_ctrl_l_to_mac_cmd_l", "Ctrl+L", "Cmd+L"),
            rule("win_alt_f4_to_mac_cmd_q", "Alt+F4", "Cmd+Q"),
        ],
        "mac_to_win" => vec![
            rule("mac_cmd_c_to_win_ctrl_c", "Cmd+C", "Ctrl+C"),
            rule("mac_cmd_v_to_win_ctrl_v", "Cmd+V", "Ctrl+V"),
            rule("mac_cmd_x_to_win_ctrl_x", "Cmd+X", "Ctrl+X"),
            rule("mac_cmd_z_to_win_ctrl_z", "Cmd+Z", "Ctrl+Z"),
            rule("mac_cmd_shift_z_to_win_ctrl_y", "Cmd+Shift+Z", "Ctrl+Y"),
            rule("mac_cmd_a_to_win_ctrl_a", "Cmd+A", "Ctrl+A"),
            rule("mac_cmd_f_to_win_ctrl_f", "Cmd+F", "Ctrl+F"),
            rule("mac_cmd_s_to_win_ctrl_s", "Cmd+S", "Ctrl+S"),
            rule("mac_cmd_w_to_win_ctrl_w", "Cmd+W", "Ctrl+W"),
            rule("mac_cmd_t_to_win_ctrl_t", "Cmd+T", "Ctrl+T"),
            rule("mac_cmd_q_to_win_alt_f4", "Cmd+Q", "Alt+F4"),
        ],
        "desktop_to_android" => vec![
            rule("android_alt_left_to_back", "Alt+Left", "Consumer:AC_Back"),
            rule(
                "android_meta_enter_to_home",
                "Meta+Enter",
                "Consumer:AC_Home",
            ),
            rule("android_alt_home_to_home", "Alt+Home", "Consumer:AC_Home"),
            rule(
                "android_alt_tab_to_app_switch",
                "Alt+Tab",
                "Consumer:AC_AppSwitch",
            ),
        ],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanx_proto::hid::{key, HID_PAGE_CONSUMER, HID_PAGE_KEYBOARD};

    #[test]
    fn win_to_mac_remaps_ctrl_c_to_meta_c() {
        let remapper = HotkeyRemapper::from_config(&LanxConfig::default());
        let mac_id = NodeId::new_random();
        let out = remapper.remap(
            HID_PAGE_KEYBOARD,
            key::C,
            ModifierMask::LCTRL,
            mac_id,
            "macbook-pro",
            &PlatformKind::Macos,
            Some("win_to_mac"),
        );
        assert_eq!(out.hid_page_out, HID_PAGE_KEYBOARD);
        assert_eq!(out.hid_usage_out, key::C);
        assert!(out.mods_out.has_meta());
        assert!(!out.mods_out.has_ctrl());
        assert_eq!(
            out.matched_rule_id.as_deref(),
            Some("win_ctrl_c_to_mac_cmd_c")
        );
    }

    #[test]
    fn custom_rule_overrides_builtin_for_android() {
        let cfg = LanxConfig::default();
        let remapper = HotkeyRemapper::from_config(&cfg);
        let android_id = NodeId::new_random();
        let out = remapper.remap(
            HID_PAGE_KEYBOARD,
            key::LEFT,
            ModifierMask::LALT,
            android_id,
            "pixel-9",
            &PlatformKind::Android,
            Some("desktop_to_android"),
        );
        assert_eq!(out.hid_page_out, HID_PAGE_CONSUMER);
        assert_eq!(out.hid_usage_out, hid::consumer::AC_BACK);
        assert_eq!(out.matched_rule_id.as_deref(), Some("quick_android_back"));
    }

    #[test]
    fn unmatched_key_passes_through_unchanged() {
        let remapper = HotkeyRemapper::from_config(&LanxConfig::default());
        let win_id = NodeId::new_random();
        let out = remapper.remap(
            HID_PAGE_KEYBOARD,
            key::K,
            ModifierMask::NONE,
            win_id,
            "test-win",
            &PlatformKind::Windows,
            None,
        );
        assert_eq!(out.hid_usage_out, key::K);
        assert_eq!(out.mods_out, ModifierMask::NONE);
        assert!(out.matched_rule_id.is_none());
    }
}
