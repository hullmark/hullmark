//! Helpers for text that comes from untrusted input.

/// Escapes text for safe output to a terminal or a CI log.
///
/// Control characters (including `\n`, `\r`, `\t` and ESC) and Unicode
/// bidirectional formatting characters are replaced with their escaped form
/// (`\n`, `\u{1b}`, ...), so untrusted input cannot start new log lines
/// (for example CI workflow commands such as `::error::`), emit ANSI or OSC
/// sequences, or reorder the displayed text. Other characters, including
/// backslashes, are kept as they are.
pub fn escape_for_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || is_bidi_control(c) {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out
}

/// Shortens untrusted text to `max_chars` characters (adding `...`) and
/// escapes it with [`escape_for_terminal`], for quoting in messages.
pub(crate) fn snippet(text: &str, max_chars: usize) -> String {
    let mut short: String = text.chars().take(max_chars).collect();
    if short.len() < text.len() {
        short.push_str("...");
    }
    escape_for_terminal(&short)
}

/// Characters that change the direction of displayed text.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::{escape_for_terminal, snippet};

    #[test]
    fn snippets_are_short_and_escaped() {
        assert_eq!(snippet("abc", 3), "abc");
        assert_eq!(snippet("abcd\n", 4), "abcd...");
        assert_eq!(snippet("a\nb", 10), "a\\nb");
        assert_eq!(snippet("\u{e9}\u{e9}", 1), "\u{e9}...");
    }

    #[test]
    fn escapes_control_and_bidi_characters() {
        assert_eq!(escape_for_terminal("a\u{1b}[31mb"), "a\\u{1b}[31mb");
        assert_eq!(
            escape_for_terminal("x\n::error::y\r\t"),
            "x\\n::error::y\\r\\t"
        );
        assert_eq!(escape_for_terminal("\u{9b}\u{202e}"), "\\u{9b}\\u{202e}");
    }

    #[test]
    fn keeps_ordinary_text() {
        assert_eq!(
            escape_for_terminal("caf\u{e9} `key` \\ \""),
            "caf\u{e9} `key` \\ \""
        );
    }
}
