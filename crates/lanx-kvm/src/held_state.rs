//! Held-key and held-mouse-button state tracker for stuck-key prevention.
//!
//! Tracks every pressed HID `(usage_page, usage_id)` (including exact remapped outputs),
//! active `ModifierMask`, and pressed mouse buttons sent to the active remote target so
//! `LeaveScreen`, `Panic`, or `PeerDisconnected` always emits exact synthetic releases
//! followed by `KvmOp::ResetAllInputs`.

use std::collections::{BTreeMap, BTreeSet};

use lanx_proto::hid::{key, ModifierMask, HID_PAGE_KEYBOARD};
use lanx_proto::{KvmOp, ResetReason};

/// Exact transformed key sent to the remote peer when a local key was pressed down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemappedHeldKey {
    pub sent_page: u16,
    pub sent_usage: u16,
    pub sent_mods: ModifierMask,
}

/// Tracks all currently held keys, modifiers, and mouse buttons for a KVM session.
#[derive(Clone, Debug, Default)]
pub struct HeldInputState {
    /// Keyed by local `(usage_page, usage_id)` -> exact transformed key sent on KeyDown.
    held_keys: BTreeMap<(u16, u16), RemappedHeldKey>,
    /// Active modifier bits observed on outgoing remote key events.
    held_modifiers: ModifierMask,
    /// Pressed mouse button wire IDs (`1=Left, 2=Right, 3=Middle, 4=Back, 5=Forward`).
    held_buttons: BTreeSet<u8>,
}

impl HeldInputState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no keys, modifiers, or mouse buttons are currently held.
    pub fn is_empty(&self) -> bool {
        self.held_keys.is_empty()
            && self.held_modifiers.is_empty()
            && self.held_buttons.is_empty()
    }

    pub fn held_modifiers(&self) -> ModifierMask {
        self.held_modifiers
    }

    pub fn held_buttons(&self) -> &BTreeSet<u8> {
        &self.held_buttons
    }

    pub fn held_key_count(&self) -> usize {
        self.held_keys.len()
    }

    /// Records a local key press whose transformed wire output was `(sent_page, sent_usage, sent_mods)`.
    pub fn record_key_down(
        &mut self,
        orig_page: u16,
        orig_usage: u16,
        sent_page: u16,
        sent_usage: u16,
        sent_mods: ModifierMask,
    ) {
        self.held_keys.insert(
            (orig_page, orig_usage),
            RemappedHeldKey {
                sent_page,
                sent_usage,
                sent_mods,
            },
        );
        self.held_modifiers |= sent_mods;
        if let Some(mod_bit) = modifier_bit_for_hid(sent_page, sent_usage) {
            self.held_modifiers |= mod_bit;
        }
    }

    /// Records a local key release and returns the exact remapped key that was originally pressed
    /// (so `KeyUp` always releases the exact transformed key that `KeyDown` pressed).
    pub fn record_key_up(
        &mut self,
        orig_page: u16,
        orig_usage: u16,
        current_mods: ModifierMask,
    ) -> Option<RemappedHeldKey> {
        let removed = self.held_keys.remove(&(orig_page, orig_usage));
        if let Some(entry) = removed {
            if let Some(mod_bit) = modifier_bit_for_hid(entry.sent_page, entry.sent_usage) {
                self.held_modifiers.remove(mod_bit);
            }
        }
        if let Some(mod_bit) = modifier_bit_for_hid(orig_page, orig_usage) {
            self.held_modifiers.remove(mod_bit);
        }
        // Keep held_modifiers aligned when modifiers are explicitly cleared.
        self.held_modifiers = self.held_modifiers & current_mods
            | self.modifier_bits_from_held_keys();
        removed
    }

    /// Records an un-remapped key event (used on the receiver side or direct tracking).
    pub fn record_key_direct(
        &mut self,
        hid_page: u16,
        hid_usage: u16,
        pressed: bool,
        mods: ModifierMask,
    ) {
        if pressed {
            self.record_key_down(hid_page, hid_usage, hid_page, hid_usage, mods);
        } else {
            self.record_key_up(hid_page, hid_usage, mods);
        }
    }

    /// Records a mouse button press or release.
    pub fn record_mouse_button(&mut self, button: u8, pressed: bool) {
        if pressed {
            self.held_buttons.insert(button);
        } else {
            self.held_buttons.remove(&button);
        }
    }

    /// Clears all tracked state without emitting release ops.
    pub fn clear(&mut self) {
        self.held_keys.clear();
        self.held_modifiers = ModifierMask::NONE;
        self.held_buttons.clear();
    }

    /// Drains all held keys, modifiers, and mouse buttons, emitting exact synthetic release
    /// `KvmOp::KeyEvent { down: false }` and `KvmOp::MouseButton { down: false }` operations
    /// followed by `KvmOp::ResetAllInputs { reason }`.
    pub fn drain_release_ops(&mut self, reason: ResetReason) -> Vec<KvmOp> {
        let mut ops = Vec::new();
        let mut emitted_keys: BTreeSet<(u16, u16)> = BTreeSet::new();
        let mut modifier_releases: Vec<(u16, u16)> = Vec::new();

        // 1. Release all held non-modifier keys first, deferring modifier keys until last.
        let keys = std::mem::take(&mut self.held_keys);
        for entry in keys.into_values() {
            let pair = (entry.sent_page, entry.sent_usage);
            if !emitted_keys.insert(pair) {
                continue;
            }
            if modifier_bit_for_hid(entry.sent_page, entry.sent_usage).is_some() {
                modifier_releases.push(pair);
            } else {
                ops.push(KvmOp::KeyEvent {
                    hid_page: entry.sent_page,
                    hid_usage: entry.sent_usage,
                    down: false,
                    mods: 0,
                });
            }
        }

        // 2. Release all held mouse buttons.
        let buttons = std::mem::take(&mut self.held_buttons);
        for button in buttons {
            ops.push(KvmOp::MouseButton {
                button,
                down: false,
                mods: 0,
            });
        }

        // 3. Release any modifier keys explicitly held OR indicated by `held_modifiers`.
        let held_mods = std::mem::replace(&mut self.held_modifiers, ModifierMask::NONE);
        for (bit, hid_usage) in MODIFIER_BIT_TO_HID {
            if held_mods.contains(bit) && emitted_keys.insert((HID_PAGE_KEYBOARD, hid_usage)) {
                modifier_releases.push((HID_PAGE_KEYBOARD, hid_usage));
            }
        }
        for (hid_page, hid_usage) in modifier_releases {
            ops.push(KvmOp::KeyEvent {
                hid_page,
                hid_usage,
                down: false,
                mods: 0,
            });
        }

        // 4. Always emit `ResetAllInputs` as the final protocol safety backstop.
        ops.push(KvmOp::ResetAllInputs { reason });
        ops
    }

    fn modifier_bits_from_held_keys(&self) -> ModifierMask {
        let mut mask = ModifierMask::NONE;
        for entry in self.held_keys.values() {
            if let Some(bit) = modifier_bit_for_hid(entry.sent_page, entry.sent_usage) {
                mask |= bit;
            }
        }
        mask
    }
}

const MODIFIER_BIT_TO_HID: [(ModifierMask, u16); 8] = [
    (ModifierMask::LCTRL, key::LEFT_CTRL),
    (ModifierMask::LSHIFT, key::LEFT_SHIFT),
    (ModifierMask::LALT, key::LEFT_ALT),
    (ModifierMask::LMETA, key::LEFT_META),
    (ModifierMask::RCTRL, key::RIGHT_CTRL),
    (ModifierMask::RSHIFT, key::RIGHT_SHIFT),
    (ModifierMask::RALT, key::RIGHT_ALT),
    (ModifierMask::RMETA, key::RIGHT_META),
];

/// Maps a USB HID keyboard modifier usage (`0xE0..=0xE7`) to its `ModifierMask` bit.
pub fn modifier_bit_for_hid(hid_page: u16, hid_usage: u16) -> Option<ModifierMask> {
    if hid_page != HID_PAGE_KEYBOARD {
        return None;
    }
    match hid_usage {
        key::LEFT_CTRL => Some(ModifierMask::LCTRL),
        key::LEFT_SHIFT => Some(ModifierMask::LSHIFT),
        key::LEFT_ALT => Some(ModifierMask::LALT),
        key::LEFT_META => Some(ModifierMask::LMETA),
        key::RIGHT_CTRL => Some(ModifierMask::RCTRL),
        key::RIGHT_SHIFT => Some(ModifierMask::RSHIFT),
        key::RIGHT_ALT => Some(ModifierMask::RALT),
        key::RIGHT_META => Some(ModifierMask::RMETA),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_releases_keys_mouse_buttons_modifiers_and_reset_all() {
        let mut state = HeldInputState::new();
        state.record_key_down(
            HID_PAGE_KEYBOARD,
            key::LEFT_SHIFT,
            HID_PAGE_KEYBOARD,
            key::LEFT_SHIFT,
            ModifierMask::LSHIFT,
        );
        state.record_key_down(
            HID_PAGE_KEYBOARD,
            key::C,
            HID_PAGE_KEYBOARD,
            key::C,
            ModifierMask::LSHIFT,
        );
        state.record_mouse_button(1, true);
        assert!(!state.is_empty());

        let ops = state.drain_release_ops(ResetReason::FocusSwitch);
        assert!(state.is_empty());

        // Non-modifier key released, mouse button released, Shift released, ResetAllInputs last.
        assert!(ops.contains(&KvmOp::KeyEvent {
            hid_page: HID_PAGE_KEYBOARD,
            hid_usage: key::C,
            down: false,
            mods: 0,
        }));
        assert!(ops.contains(&KvmOp::MouseButton {
            button: 1,
            down: false,
            mods: 0,
        }));
        assert!(ops.contains(&KvmOp::KeyEvent {
            hid_page: HID_PAGE_KEYBOARD,
            hid_usage: key::LEFT_SHIFT,
            down: false,
            mods: 0,
        }));
        assert_eq!(
            ops.last(),
            Some(&KvmOp::ResetAllInputs {
                reason: ResetReason::FocusSwitch
            })
        );
    }

    #[test]
    fn remapped_key_up_returns_exact_transformed_key() {
        let mut state = HeldInputState::new();
        state.record_key_down(
            HID_PAGE_KEYBOARD,
            key::C,
            HID_PAGE_KEYBOARD,
            key::C,
            ModifierMask::LMETA,
        );
        let up = state
            .record_key_up(HID_PAGE_KEYBOARD, key::C, ModifierMask::NONE)
            .expect("should return remapped entry");
        assert_eq!(up.sent_page, HID_PAGE_KEYBOARD);
        assert_eq!(up.sent_usage, key::C);
        assert_eq!(up.sent_mods, ModifierMask::LMETA);
    }
}
