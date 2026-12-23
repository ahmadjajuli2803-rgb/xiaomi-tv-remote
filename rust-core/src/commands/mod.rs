//! Canonical remote commands, capability flags, and Android KeyEvent mappings.

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Standardized remote control keys exposed across all protocol adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RemoteKey {
    Up,
    Down,
    Left,
    Right,
    Ok,
    Back,
    Home,
    Menu,
    VolumeUp,
    VolumeDown,
    Mute,
    Power,
    PlayPause,
    Backspace,
}

/// Key press lifecycle action supporting tap as well as press-and-hold repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KeyAction {
    Tap,
    HoldStart,
    HoldEnd,
}

/// Feature/command capability matrix advertised by an active protocol adapter.
///
/// The Android UI MUST only enable or show controls whose capability flag is `true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub dpad: bool,
    pub ok: bool,
    pub back: bool,
    pub home: bool,
    pub menu: bool,
    pub volume: bool,
    pub mute: bool,
    pub power: bool,
    pub play_pause: bool,
    pub text_input: bool,
    pub hold_repeat: bool,
}

impl Capabilities {
    /// Returns true if the given `RemoteKey` is supported under these capabilities.
    pub fn supports_key(&self, key: RemoteKey) -> bool {
        match key {
            RemoteKey::Up | RemoteKey::Down | RemoteKey::Left | RemoteKey::Right => self.dpad,
            RemoteKey::Ok => self.ok,
            RemoteKey::Back => self.back,
            RemoteKey::Home => self.home,
            RemoteKey::Menu => self.menu,
            RemoteKey::VolumeUp | RemoteKey::VolumeDown => self.volume,
            RemoteKey::Mute => self.mute,
            RemoteKey::Power => self.power,
            RemoteKey::PlayPause => self.play_pause,
            RemoteKey::Backspace => self.text_input || self.dpad,
        }
    }
}

impl RemoteKey {
    /// Maps a canonical `RemoteKey` to its standard Android AOSP `KeyEvent` keycode
    /// (from AOSP `frameworks/native/include/android/keycodes.h`, Apache-2.0).
    pub const fn to_android_keycode(self) -> i32 {
        match self {
            RemoteKey::Home => 3,         // KEYCODE_HOME
            RemoteKey::Back => 4,         // KEYCODE_BACK
            RemoteKey::Up => 19,          // KEYCODE_DPAD_UP
            RemoteKey::Down => 20,        // KEYCODE_DPAD_DOWN
            RemoteKey::Left => 21,        // KEYCODE_DPAD_LEFT
            RemoteKey::Right => 22,       // KEYCODE_DPAD_RIGHT
            RemoteKey::Ok => 23,          // KEYCODE_DPAD_CENTER
            RemoteKey::VolumeUp => 24,    // KEYCODE_VOLUME_UP
            RemoteKey::VolumeDown => 25,  // KEYCODE_VOLUME_DOWN
            RemoteKey::Power => 26,       // KEYCODE_POWER
            RemoteKey::Backspace => 67,   // KEYCODE_DEL
            RemoteKey::Menu => 82,        // KEYCODE_MENU
            RemoteKey::PlayPause => 85,   // KEYCODE_MEDIA_PLAY_PAUSE
            RemoteKey::Mute => 164,       // KEYCODE_VOLUME_MUTE
        }
    }
}

/// Android KeyEvent meta state flag for Shift (`META_SHIFT_ON | META_SHIFT_LEFT_ON`).
pub const META_SHIFT_ON: i32 = 0x0000_0041;

/// Maps an ASCII character to `(android_keycode, meta_state)` for protocols
/// without native IME text packets (such as experimental MiLink).
///
/// Rejects unsupported characters explicitly instead of silently dropping them.
pub fn ascii_char_to_android_key(ch: char) -> CoreResult<(i32, i32)> {
    let pair = match ch {
        'a'..='z' => (29 + (ch as i32 - 'a' as i32), 0),
        'A'..='Z' => (29 + (ch as i32 - 'A' as i32), META_SHIFT_ON),
        '0'..='9' => (7 + (ch as i32 - '0' as i32), 0),
        ' ' => (62, 0),  // KEYCODE_SPACE
        '\n' => (66, 0), // KEYCODE_ENTER
        '\t' => (61, 0), // KEYCODE_TAB
        ',' => (55, 0),
        '.' => (56, 0),
        '-' => (69, 0),
        '_' => (69, META_SHIFT_ON),
        '=' => (70, 0),
        '+' => (70, META_SHIFT_ON),
        '[' => (71, 0),
        '{' => (71, META_SHIFT_ON),
        ']' => (72, 0),
        '}' => (72, META_SHIFT_ON),
        '\\' => (73, 0),
        '|' => (73, META_SHIFT_ON),
        ';' => (74, 0),
        ':' => (74, META_SHIFT_ON),
        '\'' => (75, 0),
        '"' => (75, META_SHIFT_ON),
        '/' => (76, 0),
        '?' => (76, META_SHIFT_ON),
        '`' => (68, 0),
        '~' => (68, META_SHIFT_ON),
        '!' => (8, META_SHIFT_ON),  // Shift+1
        '@' => (77, 0),             // KEYCODE_AT
        '#' => (18, 0),             // KEYCODE_POUND
        '$' => (11, META_SHIFT_ON), // Shift+4
        '%' => (12, META_SHIFT_ON), // Shift+5
        '^' => (13, META_SHIFT_ON), // Shift+6
        '&' => (14, META_SHIFT_ON), // Shift+7
        '*' => (17, 0),             // KEYCODE_STAR
        '(' => (16, META_SHIFT_ON), // Shift+9
        ')' => (7, META_SHIFT_ON),  // Shift+0
        '<' => (55, META_SHIFT_ON),
        '>' => (56, META_SHIFT_ON),
        _ => {
            return Err(CoreError::UnsupportedCharacters(format!(
                "U+{:04X}",
                ch as u32
            )))
        }
    };
    Ok(pair)
}

/// Validates text before transmitting over an IME-capable protocol.
/// Control characters (except tab/newline) are rejected cleanly.
pub fn validate_ime_text(text: &str) -> CoreResult<()> {
    if text.is_empty() {
        return Err(CoreError::UnsupportedCommand("empty text input".into()));
    }
    for ch in text.chars() {
        if ch.is_control() && ch != '\n' && ch != '\t' {
            return Err(CoreError::UnsupportedCharacters(format!(
                "control character U+{:04X}",
                ch as u32
            )));
        }
    }
    Ok(())
}
