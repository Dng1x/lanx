use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// USB HID Usage Page 0x07 (Keyboard / Keypad).
pub const HID_PAGE_KEYBOARD: u16 = 0x0007;
/// USB HID Usage Page 0x0C (Consumer Control — media & Android navigation keys).
pub const HID_PAGE_CONSUMER: u16 = 0x000C;

/// Canonical USB HID Usage Page 0x07 Keyboard keycodes.
pub mod key {
    pub const A: u16 = 0x04;
    pub const B: u16 = 0x05;
    pub const C: u16 = 0x06;
    pub const D: u16 = 0x07;
    pub const E: u16 = 0x08;
    pub const F: u16 = 0x09;
    pub const G: u16 = 0x0A;
    pub const H: u16 = 0x0B;
    pub const I: u16 = 0x0C;
    pub const J: u16 = 0x0D;
    pub const K: u16 = 0x0E;
    pub const L: u16 = 0x0F;
    pub const M: u16 = 0x10;
    pub const N: u16 = 0x11;
    pub const O: u16 = 0x12;
    pub const P: u16 = 0x13;
    pub const Q: u16 = 0x14;
    pub const R: u16 = 0x15;
    pub const S: u16 = 0x16;
    pub const T: u16 = 0x17;
    pub const U: u16 = 0x18;
    pub const V: u16 = 0x19;
    pub const W: u16 = 0x1A;
    pub const X: u16 = 0x1B;
    pub const Y: u16 = 0x1C;
    pub const Z: u16 = 0x1D;

    pub const NUM_1: u16 = 0x1E;
    pub const NUM_2: u16 = 0x1F;
    pub const NUM_3: u16 = 0x20;
    pub const NUM_4: u16 = 0x21;
    pub const NUM_5: u16 = 0x22;
    pub const NUM_6: u16 = 0x23;
    pub const NUM_7: u16 = 0x24;
    pub const NUM_8: u16 = 0x25;
    pub const NUM_9: u16 = 0x26;
    pub const NUM_0: u16 = 0x27;

    pub const ENTER: u16 = 0x28;
    pub const ESCAPE: u16 = 0x29;
    pub const BACKSPACE: u16 = 0x2A;
    pub const TAB: u16 = 0x2B;
    pub const SPACE: u16 = 0x2C;
    pub const MINUS: u16 = 0x2D;
    pub const EQUAL: u16 = 0x2E;
    pub const LEFT_BRACKET: u16 = 0x2F;
    pub const RIGHT_BRACKET: u16 = 0x30;
    pub const BACKSLASH: u16 = 0x31;
    pub const SEMICOLON: u16 = 0x33;
    pub const APOSTROPHE: u16 = 0x34;
    pub const GRAVE: u16 = 0x35;
    pub const COMMA: u16 = 0x36;
    pub const PERIOD: u16 = 0x37;
    pub const SLASH: u16 = 0x38;
    pub const CAPS_LOCK: u16 = 0x39;

    pub const F1: u16 = 0x3A;
    pub const F2: u16 = 0x3B;
    pub const F3: u16 = 0x3C;
    pub const F4: u16 = 0x3D;
    pub const F5: u16 = 0x3E;
    pub const F6: u16 = 0x3F;
    pub const F7: u16 = 0x40;
    pub const F8: u16 = 0x41;
    pub const F9: u16 = 0x42;
    pub const F10: u16 = 0x43;
    pub const F11: u16 = 0x44;
    pub const F12: u16 = 0x45;

    pub const PRINT_SCREEN: u16 = 0x46;
    pub const SCROLL_LOCK: u16 = 0x47;
    pub const PAUSE: u16 = 0x48;
    pub const INSERT: u16 = 0x49;
    pub const HOME: u16 = 0x4A;
    pub const PAGE_UP: u16 = 0x4B;
    pub const DELETE: u16 = 0x4C;
    pub const END: u16 = 0x4D;
    pub const PAGE_DOWN: u16 = 0x4E;
    pub const RIGHT: u16 = 0x4F;
    pub const LEFT: u16 = 0x50;
    pub const DOWN: u16 = 0x51;
    pub const UP: u16 = 0x52;

    pub const LEFT_CTRL: u16 = 0xE0;
    pub const LEFT_SHIFT: u16 = 0xE1;
    pub const LEFT_ALT: u16 = 0xE2;
    pub const LEFT_META: u16 = 0xE3;
    pub const RIGHT_CTRL: u16 = 0xE4;
    pub const RIGHT_SHIFT: u16 = 0xE5;
    pub const RIGHT_ALT: u16 = 0xE6;
    pub const RIGHT_META: u16 = 0xE7;
}

/// Canonical USB HID Usage Page 0x0C Consumer Control usages.
pub mod consumer {
    pub const NEXT_TRACK: u16 = 0x00B5;
    pub const PREV_TRACK: u16 = 0x00B6;
    pub const STOP: u16 = 0x00B7;
    pub const PLAY_PAUSE: u16 = 0x00CD;
    pub const MUTE: u16 = 0x00E2;
    pub const VOLUME_UP: u16 = 0x00E9;
    pub const VOLUME_DOWN: u16 = 0x00EA;
    pub const AC_SEARCH: u16 = 0x0221;
    pub const AC_HOME: u16 = 0x0223;
    pub const AC_BACK: u16 = 0x0224;
    pub const AC_FORWARD: u16 = 0x0225;
    pub const AC_APP_SWITCH: u16 = 0x029D;
}

/// Bitmask of held keyboard modifiers carried in `KvmFrame` and `KeyChord`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModifierMask(pub u16);

impl ModifierMask {
    pub const NONE: Self = Self(0);
    pub const LCTRL: Self = Self(1 << 0);
    pub const LSHIFT: Self = Self(1 << 1);
    pub const LALT: Self = Self(1 << 2);
    pub const LMETA: Self = Self(1 << 3);
    pub const RCTRL: Self = Self(1 << 4);
    pub const RSHIFT: Self = Self(1 << 5);
    pub const RALT: Self = Self(1 << 6);
    pub const RMETA: Self = Self(1 << 7);

    pub const CTRL: Self = Self(Self::LCTRL.0 | Self::RCTRL.0);
    pub const SHIFT: Self = Self(Self::LSHIFT.0 | Self::RSHIFT.0);
    pub const ALT: Self = Self(Self::LALT.0 | Self::RALT.0);
    pub const META: Self = Self(Self::LMETA.0 | Self::RMETA.0);

    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn has_ctrl(self) -> bool {
        (self.0 & Self::CTRL.0) != 0
    }

    pub const fn has_shift(self) -> bool {
        (self.0 & Self::SHIFT.0) != 0
    }

    pub const fn has_alt(self) -> bool {
        (self.0 & Self::ALT.0) != 0
    }

    pub const fn has_meta(self) -> bool {
        (self.0 & Self::META.0) != 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    /// Collapses left/right modifier bits into canonical left bits for chord equality.
    pub const fn canonical(self) -> Self {
        let mut out = 0u16;
        if self.has_ctrl() {
            out |= Self::LCTRL.0;
        }
        if self.has_shift() {
            out |= Self::LSHIFT.0;
        }
        if self.has_alt() {
            out |= Self::LALT.0;
        }
        if self.has_meta() {
            out |= Self::LMETA.0;
        }
        Self(out)
    }
}

impl BitOr for ModifierMask {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for ModifierMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for ModifierMask {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Errors encountered while parsing a key chord string such as `"Ctrl+Alt+Shift+Escape"`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HidError {
    #[error("empty chord string")]
    EmptyChord,
    #[error("chord '{0}' has no primary non-modifier key")]
    MissingPrimaryKey(String),
    #[error("chord '{0}' specifies multiple primary keys")]
    MultiplePrimaryKeys(String),
    #[error("unknown key token '{0}'")]
    UnknownKey(String),
}

/// Parsed keyboard or consumer key chord.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyChord {
    pub modifiers: ModifierMask,
    pub hid_page: u16,
    pub hid_usage: u16,
}

impl KeyChord {
    /// Returns true if a live HID event matches this chord (using canonical modifier matching).
    pub fn matches_event(&self, hid_page: u16, hid_usage: u16, mods: ModifierMask) -> bool {
        self.hid_page == hid_page
            && self.hid_usage == hid_usage
            && self.modifiers.canonical() == mods.canonical()
    }
}

impl fmt::Display for KeyChord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_chord(self))
    }
}

/// Parses a human-readable chord string like `"Ctrl+Alt+Shift+Escape"`, `"Cmd+C"`, or `"Consumer:AC_Back"`.
pub fn parse_chord(input: &str) -> Result<KeyChord, HidError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(HidError::EmptyChord);
    }

    let mut modifiers = ModifierMask::NONE;
    let mut primary: Option<(u16, u16)> = None;

    for raw_token in trimmed.split('+') {
        let token = raw_token.trim();
        if token.is_empty() {
            return Err(HidError::UnknownKey(raw_token.to_string()));
        }

        match token.to_ascii_lowercase().as_str() {
            "ctrl" | "control" | "lctrl" => modifiers |= ModifierMask::LCTRL,
            "rctrl" => modifiers |= ModifierMask::RCTRL,
            "shift" | "lshift" => modifiers |= ModifierMask::LSHIFT,
            "rshift" => modifiers |= ModifierMask::RSHIFT,
            "alt" | "option" | "opt" | "lalt" => modifiers |= ModifierMask::LALT,
            "ralt" | "altgr" => modifiers |= ModifierMask::RALT,
            "cmd" | "command" | "meta" | "win" | "super" | "gui" | "lmeta" => {
                modifiers |= ModifierMask::LMETA
            }
            "rmeta" | "rcmd" | "rwin" => modifiers |= ModifierMask::RMETA,
            _ => {
                let parsed = hid_from_key_name(token)
                    .ok_or_else(|| HidError::UnknownKey(token.to_string()))?;
                if primary.is_some() {
                    return Err(HidError::MultiplePrimaryKeys(trimmed.to_string()));
                }
                primary = Some(parsed);
            }
        }
    }

    let (hid_page, hid_usage) =
        primary.ok_or_else(|| HidError::MissingPrimaryKey(trimmed.to_string()))?;

    Ok(KeyChord {
        modifiers,
        hid_page,
        hid_usage,
    })
}

/// Formats a `KeyChord` into canonical `"Ctrl+Alt+Shift+Escape"` style text.
pub fn format_chord(chord: &KeyChord) -> String {
    let mut parts: Vec<String> = Vec::new();
    if chord.modifiers.has_ctrl() {
        parts.push("Ctrl".to_string());
    }
    if chord.modifiers.has_alt() {
        parts.push("Alt".to_string());
    }
    if chord.modifiers.has_shift() {
        parts.push("Shift".to_string());
    }
    if chord.modifiers.has_meta() {
        parts.push("Meta".to_string());
    }

    let key_part = key_name_from_hid(chord.hid_page, chord.hid_usage)
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("HID:0x{:02X}:0x{:04X}", chord.hid_page, chord.hid_usage));
    parts.push(key_part);
    parts.join("+")
}

/// Maps a canonical key name (including `"Consumer:AC_Back"` or `"HID:0x07:0x04"`) to `(hid_page, hid_usage)`.
pub fn hid_from_key_name(name: &str) -> Option<(u16, u16)> {
    let trimmed = name.trim();
    if let Some(rest) = trimmed
        .strip_prefix("Consumer:")
        .or_else(|| trimmed.strip_prefix("consumer:"))
    {
        return match rest.to_ascii_lowercase().as_str() {
            "ac_back" | "back" => Some((HID_PAGE_CONSUMER, consumer::AC_BACK)),
            "ac_home" | "home" => Some((HID_PAGE_CONSUMER, consumer::AC_HOME)),
            "ac_forward" | "forward" => Some((HID_PAGE_CONSUMER, consumer::AC_FORWARD)),
            "ac_search" | "search" => Some((HID_PAGE_CONSUMER, consumer::AC_SEARCH)),
            "ac_app_switch" | "ac_appswitch" | "appswitch" | "app_switch" => {
                Some((HID_PAGE_CONSUMER, consumer::AC_APP_SWITCH))
            }
            "volume_up" | "volumeup" => Some((HID_PAGE_CONSUMER, consumer::VOLUME_UP)),
            "volume_down" | "volumedown" => Some((HID_PAGE_CONSUMER, consumer::VOLUME_DOWN)),
            "mute" => Some((HID_PAGE_CONSUMER, consumer::MUTE)),
            "play_pause" | "playpause" => Some((HID_PAGE_CONSUMER, consumer::PLAY_PAUSE)),
            "next_track" | "nexttrack" => Some((HID_PAGE_CONSUMER, consumer::NEXT_TRACK)),
            "prev_track" | "prevtrack" => Some((HID_PAGE_CONSUMER, consumer::PREV_TRACK)),
            "stop" => Some((HID_PAGE_CONSUMER, consumer::STOP)),
            hex_str => {
                let cleaned = hex_str.strip_prefix("0x").unwrap_or(hex_str);
                u16::from_str_radix(cleaned, 16)
                    .ok()
                    .map(|u| (HID_PAGE_CONSUMER, u))
            }
        };
    }

    if let Some(rest) = trimmed
        .strip_prefix("HID:")
        .or_else(|| trimmed.strip_prefix("hid:"))
    {
        let mut parts = rest.split(':');
        let page_s = parts.next()?;
        let usage_s = parts.next()?;
        let page = u16::from_str_radix(page_s.strip_prefix("0x").unwrap_or(page_s), 16).ok()?;
        let usage = u16::from_str_radix(usage_s.strip_prefix("0x").unwrap_or(usage_s), 16).ok()?;
        return Some((page, usage));
    }

    let usage = match trimmed.to_ascii_lowercase().as_str() {
        "a" => key::A,
        "b" => key::B,
        "c" => key::C,
        "d" => key::D,
        "e" => key::E,
        "f" => key::F,
        "g" => key::G,
        "h" => key::H,
        "i" => key::I,
        "j" => key::J,
        "k" => key::K,
        "l" => key::L,
        "m" => key::M,
        "n" => key::N,
        "o" => key::O,
        "p" => key::P,
        "q" => key::Q,
        "r" => key::R,
        "s" => key::S,
        "t" => key::T,
        "u" => key::U,
        "v" => key::V,
        "w" => key::W,
        "x" => key::X,
        "y" => key::Y,
        "z" => key::Z,
        "1" => key::NUM_1,
        "2" => key::NUM_2,
        "3" => key::NUM_3,
        "4" => key::NUM_4,
        "5" => key::NUM_5,
        "6" => key::NUM_6,
        "7" => key::NUM_7,
        "8" => key::NUM_8,
        "9" => key::NUM_9,
        "0" => key::NUM_0,
        "enter" | "return" => key::ENTER,
        "esc" | "escape" => key::ESCAPE,
        "backspace" | "bksp" => key::BACKSPACE,
        "tab" => key::TAB,
        "space" | "spacebar" => key::SPACE,
        "minus" | "-" => key::MINUS,
        "equal" | "equals" | "=" => key::EQUAL,
        "leftbracket" | "lbracket" | "[" => key::LEFT_BRACKET,
        "rightbracket" | "rbracket" | "]" => key::RIGHT_BRACKET,
        "backslash" | "\\" => key::BACKSLASH,
        "semicolon" | ";" => key::SEMICOLON,
        "apostrophe" | "quote" | "'" => key::APOSTROPHE,
        "grave" | "backquote" | "`" => key::GRAVE,
        "comma" | "," => key::COMMA,
        "period" | "dot" | "." => key::PERIOD,
        "slash" | "/" => key::SLASH,
        "capslock" | "caps_lock" => key::CAPS_LOCK,
        "f1" => key::F1,
        "f2" => key::F2,
        "f3" => key::F3,
        "f4" => key::F4,
        "f5" => key::F5,
        "f6" => key::F6,
        "f7" => key::F7,
        "f8" => key::F8,
        "f9" => key::F9,
        "f10" => key::F10,
        "f11" => key::F11,
        "f12" => key::F12,
        "printscreen" | "prtsc" => key::PRINT_SCREEN,
        "scrolllock" | "scroll_lock" => key::SCROLL_LOCK,
        "pause" => key::PAUSE,
        "insert" | "ins" => key::INSERT,
        "home" => key::HOME,
        "pageup" | "pgup" => key::PAGE_UP,
        "delete" | "del" => key::DELETE,
        "end" => key::END,
        "pagedown" | "pgdn" => key::PAGE_DOWN,
        "right" | "arrowright" => key::RIGHT,
        "left" | "arrowleft" => key::LEFT,
        "down" | "arrowdown" => key::DOWN,
        "up" | "arrowup" => key::UP,
        _ => return None,
    };

    Some((HID_PAGE_KEYBOARD, usage))
}

/// Maps `(hid_page, hid_usage)` back to its canonical display name.
pub fn key_name_from_hid(hid_page: u16, hid_usage: u16) -> Option<&'static str> {
    match hid_page {
        HID_PAGE_KEYBOARD => match hid_usage {
            key::A => Some("A"),
            key::B => Some("B"),
            key::C => Some("C"),
            key::D => Some("D"),
            key::E => Some("E"),
            key::F => Some("F"),
            key::G => Some("G"),
            key::H => Some("H"),
            key::I => Some("I"),
            key::J => Some("J"),
            key::K => Some("K"),
            key::L => Some("L"),
            key::M => Some("M"),
            key::N => Some("N"),
            key::O => Some("O"),
            key::P => Some("P"),
            key::Q => Some("Q"),
            key::R => Some("R"),
            key::S => Some("S"),
            key::T => Some("T"),
            key::U => Some("U"),
            key::V => Some("V"),
            key::W => Some("W"),
            key::X => Some("X"),
            key::Y => Some("Y"),
            key::Z => Some("Z"),
            key::NUM_1 => Some("1"),
            key::NUM_2 => Some("2"),
            key::NUM_3 => Some("3"),
            key::NUM_4 => Some("4"),
            key::NUM_5 => Some("5"),
            key::NUM_6 => Some("6"),
            key::NUM_7 => Some("7"),
            key::NUM_8 => Some("8"),
            key::NUM_9 => Some("9"),
            key::NUM_0 => Some("0"),
            key::ENTER => Some("Enter"),
            key::ESCAPE => Some("Escape"),
            key::BACKSPACE => Some("Backspace"),
            key::TAB => Some("Tab"),
            key::SPACE => Some("Space"),
            key::MINUS => Some("Minus"),
            key::EQUAL => Some("Equal"),
            key::LEFT_BRACKET => Some("LeftBracket"),
            key::RIGHT_BRACKET => Some("RightBracket"),
            key::BACKSLASH => Some("Backslash"),
            key::SEMICOLON => Some("Semicolon"),
            key::APOSTROPHE => Some("Apostrophe"),
            key::GRAVE => Some("Grave"),
            key::COMMA => Some("Comma"),
            key::PERIOD => Some("Period"),
            key::SLASH => Some("Slash"),
            key::CAPS_LOCK => Some("CapsLock"),
            key::F1 => Some("F1"),
            key::F2 => Some("F2"),
            key::F3 => Some("F3"),
            key::F4 => Some("F4"),
            key::F5 => Some("F5"),
            key::F6 => Some("F6"),
            key::F7 => Some("F7"),
            key::F8 => Some("F8"),
            key::F9 => Some("F9"),
            key::F10 => Some("F10"),
            key::F11 => Some("F11"),
            key::F12 => Some("F12"),
            key::PRINT_SCREEN => Some("PrintScreen"),
            key::SCROLL_LOCK => Some("ScrollLock"),
            key::PAUSE => Some("Pause"),
            key::INSERT => Some("Insert"),
            key::HOME => Some("Home"),
            key::PAGE_UP => Some("PageUp"),
            key::DELETE => Some("Delete"),
            key::END => Some("End"),
            key::PAGE_DOWN => Some("PageDown"),
            key::RIGHT => Some("Right"),
            key::LEFT => Some("Left"),
            key::DOWN => Some("Down"),
            key::UP => Some("Up"),
            _ => None,
        },
        HID_PAGE_CONSUMER => match hid_usage {
            consumer::AC_BACK => Some("Consumer:AC_Back"),
            consumer::AC_HOME => Some("Consumer:AC_Home"),
            consumer::AC_FORWARD => Some("Consumer:AC_Forward"),
            consumer::AC_SEARCH => Some("Consumer:AC_Search"),
            consumer::AC_APP_SWITCH => Some("Consumer:AC_AppSwitch"),
            consumer::VOLUME_UP => Some("Consumer:VolumeUp"),
            consumer::VOLUME_DOWN => Some("Consumer:VolumeDown"),
            consumer::MUTE => Some("Consumer:Mute"),
            consumer::PLAY_PAUSE => Some("Consumer:PlayPause"),
            consumer::NEXT_TRACK => Some("Consumer:NextTrack"),
            consumer::PREV_TRACK => Some("Consumer:PrevTrack"),
            consumer::STOP => Some("Consumer:Stop"),
            _ => None,
        },
        _ => None,
    }
}

/// Returns true if a key event is plain text typing (no Ctrl/Alt/Meta modifiers)
/// so `kvm.telemetry_redact_text_keys = true` can redact sensitive typed characters.
pub fn is_plain_text_key(hid_page: u16, hid_usage: u16, mods: ModifierMask) -> bool {
    if hid_page != HID_PAGE_KEYBOARD {
        return false;
    }
    if mods.has_ctrl() || mods.has_alt() || mods.has_meta() {
        return false;
    }
    (key::A..=key::NUM_0).contains(&hid_usage)
        || (key::MINUS..=key::SLASH).contains(&hid_usage)
        || hid_usage == key::SPACE
}
