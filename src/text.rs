//! Makes text from files safe to show: a name can hold line breaks, escape
//! codes and characters that nobody sees.

use std::fmt::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Whether a character moves the cursor, changes the order of the text or
/// cannot be seen.
pub fn is_deceiving(character: char) -> bool {
    character.is_control()
        || (character.is_whitespace() && character != ' ')
        || matches!(character,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
}

/// Writes deceiving characters as `\u{..}`.
pub fn clean(text: &str) -> String {
    let mut clean = String::with_capacity(text.len());
    for character in text.chars() {
        if is_deceiving(character) {
            clean.extend(character.escape_unicode());
        } else {
            clean.push(character);
        }
    }
    clean
}

/// A name from a file, in quotes when it could be taken for something else.
pub fn name(text: &str) -> String {
    let clean = clean(text);
    let is_plain = !clean.is_empty()
        && !clean.contains([' ', ',', '"'])
        && (text.contains('\\') || !clean.contains('\\'));
    if is_plain {
        clean
    } else {
        format!("\"{}\"", clean.replace('"', "\\\""))
    }
}

/// A path, with the bytes that are no text as `\x..`.
pub fn path(path: &Path) -> String {
    let mut text = String::new();
    for chunk in path.as_os_str().as_bytes().utf8_chunks() {
        text.push_str(chunk.valid());
        for byte in chunk.invalid() {
            _ = write!(text, "\\x{byte:02x}");
        }
    }
    name(&text)
}

/// Escapes the deceiving characters in JSON, where they can only be inside of
/// strings.
pub fn json(document: &str) -> String {
    let mut clean = String::with_capacity(document.len());
    for character in document.chars() {
        if is_deceiving(character) && character != '\n' {
            for unit in character.encode_utf16(&mut [0; 2]) {
                _ = write!(clean, "\\u{unit:04x}");
            }
        } else {
            clean.push(character);
        }
    }
    clean
}

/// `1 login`, `2 logins`.
pub fn count(number: u64, what: &str) -> String {
    format!("{number} {what}{}", if number == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn deceiving_characters_are_written_out() {
        assert_eq!(name("id_ed25519"), "id_ed25519");
        assert_eq!(name("back\\slash"), "back\\slash");
        assert_eq!(name("a\n\u{1b}[31mb"), "\"a\\u{a}\\u{1b}[31mb\"");
        assert_eq!(name("a\u{202e}b"), "\"a\\u{202e}b\"");
        assert_eq!(name("two words"), "\"two words\"");
        assert_eq!(name("say \"x\""), "\"say \\\"x\\\"\"");
        assert_eq!(name(""), "\"\"");
        assert_eq!(path(Path::new(OsStr::from_bytes(b"a\xffb"))), "a\\xffb");
    }

    #[test]
    fn json_stays_the_same_document() {
        let text = "a\u{7f}\u{202e}\u{e0041}é";
        let document = serde_json::to_string(text).unwrap();
        let clean = json(&document);
        assert!(!clean.chars().any(is_deceiving));
        assert_eq!(serde_json::from_str::<String>(&clean).unwrap(), text);
    }

    #[test]
    fn counts() {
        assert_eq!(count(1, "login"), "1 login");
        assert_eq!(count(0, "login"), "0 logins");
    }
}
