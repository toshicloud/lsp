//! Terminal-safe text: strips ANSI escape sequences, control characters and invisible Unicode format characters
//! from untrusted text before it is shown, with single-line and collapsed, length-capped forms.
//!
//! Escape stripping uses an O(N), O(1)-state 8-state VT500/ECMA-48 state machine.

/// Whether `c` is an invisible format character or variation selector that can hide or reorder text: the soft
/// hyphen (`U+00AD`), the Arabic letter mark (`U+061C`), zero-width and directional marks (`U+200B..=U+200F`),
/// line/paragraph separators and bidi embeddings/overrides (`U+2028..=U+202E`), word joiners and bidi isolates
/// (`U+2060..=U+206F`), variation selectors (`U+FE00..=U+FE0F`, `U+E0100..=U+E01EF`), the byte-order mark
/// (`U+FEFF`), and the Unicode Tags block (`U+E0000..=U+E007F`), which can spell hidden ASCII.
pub fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VtState {
    Ground,
    Esc,
    EscIntermediate,
    CsiParam,
    CsiIntermediate,
    CsiIgnore,
    Osc,
    String,
}

#[inline]
fn c1_introducer_state(code: u32) -> Option<VtState> {
    match code {
        0x9B => Some(VtState::CsiParam),
        0x9D => Some(VtState::Osc),
        0x90 | 0x98 | 0x9E | 0x9F => Some(VtState::String),
        _ => None,
    }
}

/// `input` with ANSI escape sequences (7-bit `ESC`-introduced including nF intermediate sequences such as
/// `ESC ( B`, CSI, OSC, DCS, SOS, PM and APC, and 8-bit C1 sequences), C0/DEL/C1 control characters other than
/// `\n` and `\t`, and [invisible format characters](is_invisible_format_char) removed.
fn terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut state = VtState::Ground;

    let emit_ground = |c: char, out: &mut String, state: &mut VtState| {
        let code = u32::from(c);
        if code == 0x1B {
            *state = VtState::Esc;
            return;
        }
        if let Some(c1) = c1_introducer_state(code) {
            *state = c1;
            return;
        }
        if is_dropped_control(c) || is_invisible_format_char(c) {
            return;
        }
        out.push(c);
    };

    let execute_in_sequence = |c: char, out: &mut String| {
        if c == '\t' || c == '\n' {
            out.push(c);
        }
    };

    for c in input.chars() {
        let code = u32::from(c);
        match state {
            VtState::Ground => emit_ground(c, &mut out, &mut state),
            VtState::Esc => match code {
                0x5B => state = VtState::CsiParam,
                0x5D => state = VtState::Osc,
                0x50 | 0x58 | 0x5E | 0x5F => state = VtState::String,
                0x20..=0x2F => state = VtState::EscIntermediate,
                0x30..=0x7E => state = VtState::Ground,
                0x1B => state = VtState::Esc,
                0x18 | 0x1A => state = VtState::Ground,
                0x00..=0x1F | 0x7F => execute_in_sequence(c, &mut out),
                _ => {
                    state = VtState::Ground;
                    emit_ground(c, &mut out, &mut state);
                }
            },
            VtState::EscIntermediate => match code {
                0x20..=0x2F => {}
                0x30..=0x7E => state = VtState::Ground,
                0x1B => state = VtState::Esc,
                0x18 | 0x1A => state = VtState::Ground,
                0x00..=0x1F | 0x7F => execute_in_sequence(c, &mut out),
                _ => {
                    state = VtState::Ground;
                    emit_ground(c, &mut out, &mut state);
                }
            },
            VtState::CsiParam => match code {
                0x30..=0x3F => {}
                0x20..=0x2F => state = VtState::CsiIntermediate,
                0x40..=0x7E => state = VtState::Ground,
                0x1B => state = VtState::Esc,
                0x18 | 0x1A => state = VtState::Ground,
                0x00..=0x1F | 0x7F => execute_in_sequence(c, &mut out),
                _ => {
                    state = VtState::Ground;
                    emit_ground(c, &mut out, &mut state);
                }
            },
            VtState::CsiIntermediate => match code {
                0x20..=0x2F => {}
                0x40..=0x7E => state = VtState::Ground,
                0x30..=0x3F => state = VtState::CsiIgnore,
                0x1B => state = VtState::Esc,
                0x18 | 0x1A => state = VtState::Ground,
                0x00..=0x1F | 0x7F => execute_in_sequence(c, &mut out),
                _ => {
                    state = VtState::Ground;
                    emit_ground(c, &mut out, &mut state);
                }
            },
            VtState::CsiIgnore => match code {
                0x40..=0x7E => state = VtState::Ground,
                0x1B => state = VtState::Esc,
                0x18 | 0x1A => state = VtState::Ground,
                0x00..=0x3F | 0x7F => execute_in_sequence(c, &mut out),
                _ => {
                    state = VtState::Ground;
                    emit_ground(c, &mut out, &mut state);
                }
            },
            VtState::Osc => match code {
                0x07 | 0x9C | 0x18 | 0x1A => state = VtState::Ground,
                0x1B => state = VtState::Esc,
                _ => {
                    if let Some(c1) = c1_introducer_state(code) {
                        state = c1;
                    } else if (0x80..=0x9F).contains(&code) {
                        state = VtState::Ground;
                    }
                }
            },
            VtState::String => match code {
                0x07 | 0x9C | 0x18 | 0x1A => state = VtState::Ground,
                0x1B => state = VtState::Esc,
                _ => {
                    if let Some(c1) = c1_introducer_state(code) {
                        state = c1;
                    } else if (0x80..=0x9F).contains(&code) {
                        state = VtState::Ground;
                    }
                }
            },
        }
    }
    out
}

/// Strip hidden comments and inline image embeds from multiline hover text.
/// Parse after terminal cleanup so invisible characters cannot split a delimiter.
pub fn sanitize_text(input: &str) -> String {
    let clean = terminal_text(input);
    if !clean.contains("<!--") && !clean.contains("![") {
        return clean;
    }
    let mut visible = String::with_capacity(clean.len());
    let mut rest = clean.as_str();
    while let Some((before, comment)) = rest.split_once("<!--") {
        visible.push_str(before);
        let Some((_, after)) = comment.split_once("-->") else {
            rest = "";
            break;
        };
        rest = after;
    }
    visible.push_str(rest);

    let mut out = String::with_capacity(visible.len());
    rest = &visible;
    while let Some((before, label)) = rest.split_once("![") {
        out.push_str(before);
        let after = skip_balanced(label, '[', ']');
        if let Some(url) = after.strip_prefix('(') {
            rest = skip_balanced(url, '(', ')');
        } else {
            // Not an image (e.g. a Rust attribute). Keep the scanned text
            // without rescanning nested or unmatched opening brackets.
            out.push_str("![");
            out.push_str(&label[..label.len() - after.len()]);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Consume through the matching delimiter, or to the end for an unclosed span.
fn skip_balanced(text: &str, open: char, close: char) -> &str {
    let mut depth = 1;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            chars.next();
        } else if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return chars.as_str();
            }
        }
    }
    ""
}

/// Terminal-safe text with `\n`, `\r` and `\t` removed too, for one-line fields such as titles, ids and labels.
pub fn sanitize_single_line(input: &str) -> String {
    terminal_text(input)
        .chars()
        .filter(|&c| c != '\n' && c != '\r' && c != '\t')
        .collect()
}

/// Terminal-safe text as one line of at most `max_chars` characters: each whitespace run becomes one space, the
/// ends are trimmed, and a longer line is cut to `max_chars - 1` characters (trailing spaces dropped) followed by
/// `…`. A non-empty line with `max_chars` of 0 or 1 becomes `…` alone.
pub fn sanitize_collapsed_line(input: &str, max_chars: usize) -> String {
    let mut chars: Vec<char> = Vec::new();
    for c in terminal_text(input).chars() {
        if c.is_whitespace() {
            if chars.last().is_some_and(|last| *last != ' ') {
                chars.push(' ');
            }
        } else {
            chars.push(c);
        }
    }
    while chars.last() == Some(&' ') {
        chars.pop();
    }
    if chars.len() > max_chars {
        chars.truncate(max_chars.saturating_sub(1));
        while chars.last() == Some(&' ') {
            chars.pop();
        }
        chars.push('…');
    }
    chars.into_iter().collect()
}

/// C0 controls other than `\n` and `\t`, DEL, and C1 controls.
fn is_dropped_control(c: char) -> bool {
    let code = c as u32;
    (code <= 0x1F && c != '\n' && c != '\t') || code == 0x7F || (0x80..=0x9F).contains(&code)
}
