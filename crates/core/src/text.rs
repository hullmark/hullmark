//! Helpers for text that comes from untrusted input.

/// Escapes text for safe output to a terminal or a CI log.
///
/// Control characters (Cc), format characters (Cf), line and paragraph
/// separators and other invisible characters (the set the package URL
/// parser rejects) are replaced with their escaped form (`\n`, `\r`,
/// `\t`, otherwise `\u{1b}`, `\u{2028}`, ...), so untrusted input cannot
/// start new log lines (for example CI workflow commands such as
/// `::error::`), emit ANSI or OSC sequences, reorder the displayed text or
/// hide characters.
///
/// A backslash is put before the `[` of `##[`, `##vso[`, `##teamcity[` and
/// any other `##` followed by ASCII letters and `[`: GitHub Actions
/// (`##[command]`), Azure Pipelines (`##vso[`) and TeamCity
/// (`##teamcity[`) accept these service messages anywhere in a line, in
/// any letter case. GitHub's `::command::` form at the start of a line is
/// handled by [`escape_for_log_line`]. Other characters, including
/// backslashes, are kept as they are.
pub fn escape_for_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' | '\r' | '\t' => out.extend(c.escape_debug()),
            c if is_invisible_or_control(c) => out.extend(c.escape_unicode()),
            '[' if ends_with_command_marker(&out) => out.push_str("\\["),
            c => out.push(c),
        }
    }
    out
}

/// Whether `text` ends with `##` and optional ASCII letters, so that a
/// following `[` would start a CI service message (`##[`, `##vso[`,
/// `##teamcity[`). Only the trailing run of letters is scanned.
pub(crate) fn ends_with_command_marker(text: &str) -> bool {
    text.trim_end_matches(|c: char| c.is_ascii_alphabetic())
        .ends_with("##")
}

/// Escapes untrusted text that may start a line of output, such as a name
/// printed on its own line.
///
/// Like [`escape_for_terminal`], and if the text, after leading
/// whitespace, starts with `::`, a backslash is put before it. CI runners
/// (GitHub Actions) trim leading whitespace and treat a line starting with
/// `::` as a workflow command, so indentation alone does not protect it.
pub fn escape_for_log_line(text: &str) -> String {
    let escaped = escape_for_terminal(text);
    let rest = escaped.trim_start();
    if rest.starts_with("::") {
        let indent = &escaped[..escaped.len() - rest.len()];
        format!("{indent}\\{rest}")
    } else {
        escaped
    }
}

/// Escapes untrusted text for Markdown, including table cells.
///
/// The text is first escaped with [`escape_for_terminal`], so it stays on
/// one line; then every ASCII punctuation character (`|`, `` ` ``, `*`,
/// `_`, `[`, `]`, `<`, `>`, `&`, `\`, ...) gets a backslash, so it renders
/// literally and cannot start links, HTML, emphasis or new table cells.
pub fn escape_for_markdown(text: &str) -> String {
    let escaped = escape_for_terminal(text);
    let mut out = String::with_capacity(escaped.len() * 2);
    for c in escaped.chars() {
        if c.is_ascii_punctuation() {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Escapes untrusted prose for Markdown and keeps it readable: ordinary
/// punctuation such as `.`, `,`, `(` and `:` is left alone.
///
/// The text is first escaped with [`escape_for_terminal`], so it stays on
/// one line and has no invisible characters or CI service messages. Runs
/// of whitespace become one space. Then, assuming GitHub Flavored Markdown:
///
/// - characters that can start code, emphasis, links, images, HTML,
///   entities, math, table cells or Jekyll tags (`{`, and `%` after it) get
///   a backslash, and so do marks that start a heading, list, rule or `::`
///   command at the start of the text;
/// - a word that could become an automatic link, a mention or an issue
///   reference (with `@`, `://`, `www.`, `#1` or `GH-1`) is put in a
///   [`markdown_code_span`], because these are found in the rendered text,
///   where a backslash no longer helps.
///
/// Not for table cells: a `|` in a code span would still end the cell. Use
/// [`escape_for_markdown`] there.
pub fn escape_for_markdown_prose(text: &str) -> String {
    let escaped = escape_for_terminal(text);
    let mut out = String::with_capacity(escaped.len() + escaped.len() / 8);
    for (n, word) in escaped.split_whitespace().enumerate() {
        if n > 0 {
            out.push(' ');
        }
        // Punctuation around a link or mention stays outside the code span.
        let core = word
            .trim_start_matches(['(', '[', '{', '"', '\''])
            .trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}', '"', '\'']);
        if is_linked_automatically(core) {
            let start = word.len() - word.trim_start_matches(['(', '[', '{', '"', '\'']).len();
            let end = start + core.len();
            escape_word(&word[..start], false, &mut out);
            out.push_str(&markdown_code_span(core));
            escape_word(&word[end..], false, &mut out);
        } else {
            escape_word(word, n == 0, &mut out);
        }
    }
    out
}

/// A Markdown code span with `text`, which must already be escaped with
/// [`escape_for_terminal`]. Markdown shows the content literally, so only
/// what would end the span or run in a Jekyll site changes: backquotes
/// become `'`, and `{{` and `{%` get a space in between.
pub fn markdown_code_span(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('`');
    let mut previous = None;
    for c in text.chars() {
        if previous == Some('{') && matches!(c, '{' | '%') {
            out.push(' ');
        }
        out.push(if c == '`' { '\'' } else { c });
        previous = Some(c);
    }
    out.push('`');
    out
}

/// Whether GitHub may turn a word, or a part of it, into a link: a URL, an
/// e-mail address, a mention or an issue reference.
fn is_linked_automatically(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    let number_after = |mark: &str| {
        lower
            .split(mark)
            .skip(1)
            .any(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    };
    lower.contains('@')
        || lower.contains("://")
        || lower.contains("www.")
        || number_after("#")
        || number_after("gh-")
}

/// Puts backslashes into one word for [`escape_for_markdown_prose`];
/// `first` if it is at the start of the text.
fn escape_word(word: &str, first: bool, out: &mut String) {
    if first {
        let digits = word.bytes().take_while(u8::is_ascii_digit).count();
        if word.starts_with(['#', '-', '+', '=']) || word.starts_with("::") {
            out.push('\\');
        } else if digits > 0 && matches!(&word[digits..], "." | ")") {
            out.push_str(&word[..digits]);
            out.push('\\');
            out.push_str(&word[digits..]);
            return;
        }
    }
    let mut chars = word.chars().peekable();
    let mut previous = None;
    while let Some(c) = chars.next() {
        let next = chars.peek();
        let special = match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '~' | '$' | '{' => true,
            '!' => next == Some(&'['),
            '%' => previous == Some('{'),
            '&' => next.is_some_and(|n| n.is_ascii_alphanumeric() || *n == '#'),
            _ => false,
        };
        if special {
            out.push('\\');
        }
        out.push(c);
        previous = Some(c);
    }
}

/// Makes valid JSON text safe to print to a terminal or CI log without
/// changing the value it parses to.
///
/// Control and invisible characters are replaced with `\uXXXX` escapes
/// (UTF-16 surrogate pairs above U+FFFF), and the `[` of CI service
/// messages (`##[`, `##vso[`, `##teamcity[`, see [`escape_for_terminal`])
/// with `\u005b`. The JSON whitespace characters
/// (line feed, carriage return, tab) are kept: valid JSON has them only
/// between tokens, as strings must escape them. A leading byte order mark
/// is dropped. The input must be valid JSON; other text may be changed in
/// ways that alter its meaning.
pub fn escape_json_for_terminal(json: &str) -> String {
    let json = json.strip_prefix('\u{feff}').unwrap_or(json);
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c == '[' && ends_with_command_marker(&out) {
            // `#` only occurs inside strings, so this `[` is in a string.
            out.push_str("\\u005b");
        } else if !matches!(c, '\n' | '\r' | '\t') && is_invisible_or_control(c) {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// `value` as pretty-printed JSON with a final newline, safe to print to a
/// terminal or CI log (see [`escape_json_for_terminal`]).
pub(crate) fn to_json_for_terminal(value: &impl serde::Serialize) -> String {
    // Our types hold only strings, numbers, options and lists, which always
    // serialise.
    let json = serde_json::to_string_pretty(value).unwrap_or_default();
    let mut out = escape_json_for_terminal(&json);
    out.push('\n');
    out
}

/// Escapes untrusted text with [`escape_for_terminal`] and shortens the
/// result to `max_chars` characters, adding `...` if anything was cut, for
/// quoting in messages. The result has at most `max_chars + 3` characters;
/// an escape sequence may be cut in the middle.
pub(crate) fn snippet(text: &str, max_chars: usize) -> String {
    let head: String = text.chars().take(max_chars.saturating_add(1)).collect();
    let escaped = escape_for_terminal(&head);
    let mut out: String = escaped.chars().take(max_chars).collect();
    if out.len() < escaped.len() || head.len() < text.len() {
        out.push_str("...");
    }
    out
}

/// Control characters (Cc), format characters (Cf, Unicode 16), line and
/// paragraph separators, every Default_Ignorable_Code_Point (Unicode 16:
/// variation selectors, Mongolian free variation selectors, Khmer inherent
/// vowels, Hangul fillers, the tag and reserved ranges), and the braille
/// pattern blank U+2800, which renders as a space.
pub(crate) fn is_invisible_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{34f}'
                | '\u{600}'..='\u{605}'
                | '\u{61c}'
                | '\u{6dd}'
                | '\u{70f}'
                | '\u{890}'..='\u{891}'
                | '\u{8e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::{
        escape_for_log_line, escape_for_markdown, escape_for_markdown_prose, escape_for_terminal,
        snippet,
    };

    #[test]
    fn old_workflow_commands_are_broken_anywhere() {
        assert_eq!(
            escape_for_terminal("x ##[set-output name=pwn;]y ##[ERROR]z"),
            "x ##\\[set-output name=pwn;]y ##\\[ERROR]z"
        );
        assert_eq!(
            escape_for_terminal("###[a] #[b] ##\n["),
            "###\\[a] #[b] ##\\n["
        );
        assert_eq!(escape_for_log_line("##[add-mask]s"), "##\\[add-mask]s");
        for text in ["##[", "a##[##[", "##[[", "#\u{1b}#["] {
            assert!(!escape_for_terminal(text).contains("##["), "{text}");
        }
        assert_eq!(
            escape_for_terminal("a ##vso[task.setvariable]x ##VSO[y ##teamcity[z ##TeamCity["),
            "a ##vso\\[task.setvariable]x ##VSO\\[y ##teamcity\\[z ##TeamCity\\["
        );
        // Not service messages: no bracket, one `#`, or a non-letter.
        for text in ["##vso x", "#vso[x", "##v1[x", "## vso[x", "a#[b"] {
            assert_eq!(escape_for_terminal(text), text);
        }
    }

    #[test]
    fn json_stays_valid_and_safe() {
        use super::escape_json_for_terminal;
        let json = "\u{feff}{\"a\":\t[\"x ##[ERROR]y\u{9b}\u{202e}\"],\r\n\"##[\":1}";
        let out = escape_json_for_terminal(json);
        assert_eq!(
            out,
            "{\"a\":\t[\"x ##\\u005bERROR]y\\u009b\\u202e\"],\r\n\"##\\u005b\":1}"
        );
        assert_eq!(
            escape_json_for_terminal("[\"##vso[a\",\"##TeamCity[b\",\"#vso[c\"]"),
            "[\"##vso\\u005ba\",\"##TeamCity\\u005bb\",\"#vso[c\"]"
        );
    }

    #[test]
    fn log_lines_cannot_start_workflow_commands() {
        assert_eq!(
            escape_for_log_line("::error title=x::y"),
            "\\::error title=x::y"
        );
        assert_eq!(escape_for_log_line("  ::add-mask::z"), "  \\::add-mask::z");
        assert_eq!(
            escape_for_log_line("\u{3000}\t::x"),
            "\u{3000}\\t::x",
            "the tab is escaped, so the line starts with a backslash"
        );
        assert_eq!(escape_for_log_line("\u{3000}::x"), "\u{3000}\\::x");
        assert_eq!(escape_for_log_line("a::b"), "a::b");
        assert_eq!(escape_for_log_line(":x"), ":x");
    }

    #[test]
    fn markdown_special_characters_are_literal() {
        assert_eq!(
            escape_for_markdown("a|b `c` *d* _e_ [f](g) <h> &amp; \\ #"),
            "a\\|b \\`c\\` \\*d\\* \\_e\\_ \\[f\\]\\(g\\) \\<h\\> \\&amp\\; \\\\ \\#"
        );
        assert_eq!(
            escape_for_markdown("x\n|y\u{1b}"),
            "x\\\\n\\|y\\\\u\\{1b\\}"
        );
        assert_eq!(escape_for_markdown("caf\u{e9} 1.0"), "caf\u{e9} 1\\.0");
    }

    #[test]
    fn prose_stays_readable_in_markdown() {
        for text in [
            "Before each release, are the product's components checked (Annex I, Part I(2)(a))?",
            "Notes: C/2026/6013, 10 years; e-mail \"x\" - 24-hour R & D! 3.5 a} 100% + 1 = 2",
            "2026-12-23 is a date. caf\u{e9} C# F# #x hdmi-4 a:b a::b",
        ] {
            assert_eq!(escape_for_markdown_prose(text), text);
        }
        assert_eq!(escape_for_markdown_prose("  a \u{a0} b "), "a b");
        assert_eq!(escape_for_markdown_prose(""), "");
    }

    #[test]
    fn prose_cannot_add_markdown() {
        for (text, escaped) in [
            ("[a](javascript:alert(1))", "\\[a\\](javascript:alert(1))"),
            ("![a][b]", "\\!\\[a\\]\\[b\\]"),
            ("<img src=x onerror=a>", "\\<img src=x onerror=a\\>"),
            (
                "a | b `c` *d* _e_ ~f~",
                "a \\| b \\`c\\` \\*d\\* \\_e\\_ \\~f\\~",
            ),
            ("&lt; &#x3c; R&D AT& T", "\\&lt; \\&#x3c; R\\&D AT& T"),
            ("$x$ \\", "\\$x\\$ \\\\"),
            (
                "{{ site.x }} {% a %} {: b}",
                "\\{\\{ site.x }} \\{\\% a %} \\{: b}",
            ),
            ("5 % {a%}", "5 % \\{a%}"),
            ("x{{'@%60'|url_decode}}x", "`x{ {'@%60'|url_decode}}x`"),
            ("a@b{%c%}{{{", "`a@b{ %c%}{ { {`"),
            ("# a # b", "\\# a # b"),
            ("- a - b", "\\- a - b"),
            ("+ a", "\\+ a"),
            ("--- a", "\\--- a"),
            ("=== a", "\\=== a"),
            ("> a", "\\> a"),
            ("1. a 2. b", "1\\. a 2. b"),
            ("12) a", "12\\) a"),
            ("  ::error::a", "\\::error::a"),
            ("a\n# b", "a\\\\n# b"),
            ("a\u{202e}b", "a\\\\u\\{202e}b"),
        ] {
            assert_eq!(escape_for_markdown_prose(text), escaped, "{text}");
        }
        for text in ["##[error]a", "a ##vso[b]", "\u{1b}##[c]@d"] {
            let escaped = escape_for_markdown_prose(text);
            assert_eq!(escape_for_terminal(&escaped), escaped, "{text}");
        }
    }

    #[test]
    fn prose_cannot_add_automatic_links() {
        for (text, escaped) in [
            ("ask @user, now", "ask `@user`, now"),
            ("(security@example.com)", "(`security@example.com`)"),
            ("see https://a.example/b_c.", "see `https://a.example/b_c`."),
            ("HTTP://a WWW.b.example", "`HTTP://a` `WWW.b.example`"),
            ("fixes #12 o/r#3 gh-4", "fixes `#12` `o/r#3` `gh-4`"),
            ("[x](https://a)", "\\[`x](https://a`)"),
            ("``@a` b", "`''@a'` b"),
            ("\"@a\"@b\"", "\"`@a\"@b`\""),
            ("::error::@a", "`::error::@a`"),
            ("@a\u{200b}`<b>", "`@a\\u{200b}'<b>`"),
        ] {
            assert_eq!(escape_for_markdown_prose(text), escaped, "{text}");
        }
    }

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
    fn escapes_separators_and_invisible_characters() {
        assert_eq!(
            escape_for_terminal("a\u{2028}b\u{2029}c\u{200b}d\u{3164}e\u{feff}"),
            "a\\u{2028}b\\u{2029}c\\u{200b}d\\u{3164}e\\u{feff}"
        );
    }

    #[test]
    fn escapes_each_character_class() {
        for (c, escaped) in [
            ('\u{0}', "\\u{0}"),
            ('\u{7f}', "\\u{7f}"),
            ('\u{85}', "\\u{85}"),
            ('\u{9b}', "\\u{9b}"),
            ('\u{2028}', "\\u{2028}"),
            ('\u{2029}', "\\u{2029}"),
            ('\u{200b}', "\\u{200b}"),
            ('\u{ad}', "\\u{ad}"),
            ('\u{feff}', "\\u{feff}"),
            ('\u{2060}', "\\u{2060}"),
            ('\u{e0000}', "\\u{e0000}"),
            ('\u{e0041}', "\\u{e0041}"),
            ('\u{e007f}', "\\u{e007f}"),
            ('\u{2066}', "\\u{2066}"),
        ] {
            assert_eq!(
                escape_for_terminal(&format!("a{c}b")),
                format!("a{escaped}b")
            );
        }
    }

    #[test]
    fn escapes_every_default_ignorable_code_point() {
        // Default_Ignorable_Code_Point ranges of Unicode 16, plus U+2800.
        let ranges = [
            ('\u{ad}', '\u{ad}'),
            ('\u{34f}', '\u{34f}'),
            ('\u{61c}', '\u{61c}'),
            ('\u{115f}', '\u{1160}'),
            ('\u{17b4}', '\u{17b5}'),
            ('\u{180b}', '\u{180f}'),
            ('\u{200b}', '\u{200f}'),
            ('\u{202a}', '\u{202e}'),
            ('\u{2060}', '\u{206f}'),
            ('\u{2800}', '\u{2800}'),
            ('\u{3164}', '\u{3164}'),
            ('\u{fe00}', '\u{fe0f}'),
            ('\u{feff}', '\u{feff}'),
            ('\u{ffa0}', '\u{ffa0}'),
            ('\u{fff0}', '\u{fff8}'),
            ('\u{1bca0}', '\u{1bca3}'),
            ('\u{1d173}', '\u{1d17a}'),
            ('\u{e0000}', '\u{e0fff}'),
        ];
        for (first, last) in ranges {
            for c in first..=last {
                let text = c.to_string();
                assert_ne!(escape_for_terminal(&text), text, "{:x}", u32::from(c));
            }
        }
        for c in [
            '\u{17b3}',
            '\u{17b6}',
            '\u{180a}',
            '\u{2801}',
            '\u{fffc}',
            '\u{e1000}',
        ] {
            let text = c.to_string();
            assert_eq!(escape_for_terminal(&text), text, "{:x}", u32::from(c));
        }
    }

    #[test]
    fn snippets_are_bounded_after_escaping() {
        let text = "\u{1b}".repeat(1000);
        let short = snippet(&text, 10);
        assert_eq!(short, "\\u{1b}\\u{1...");
        assert!(!short.chars().any(char::is_control));
    }

    #[test]
    fn keeps_ordinary_text() {
        assert_eq!(
            escape_for_terminal("caf\u{e9} `key` \\ \""),
            "caf\u{e9} `key` \\ \""
        );
    }
}
