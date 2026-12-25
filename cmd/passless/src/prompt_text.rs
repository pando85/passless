//! Text of others in what the user is asked. `agent-prompt-probe` compiles this file too, so it depends only
//! on `std`.

fn is_bidi_or_zero_width_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// One bounded visual line: no line breaks, no control, Bidi or zero-width characters, and no
/// markup characters (servers with `body-markup` would interpret them).
pub(crate) fn sanitize_line(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut previous_was_space = false;
    for original in input.chars() {
        let ch = if matches!(original, '\n' | '\r' | '\t') {
            ' '
        } else if original.is_control()
            || is_bidi_or_zero_width_control(original)
            || matches!(original, '<' | '>' | '&')
        {
            continue;
        } else {
            original
        };
        let is_space = ch.is_whitespace();
        if is_space && previous_was_space {
            continue;
        }
        let rendered = if is_space { ' ' } else { ch };
        if out.len() + rendered.len_utf8() > max_bytes {
            break;
        }
        out.push(rendered);
        previous_was_space = is_space;
    }
    out.trim().to_string()
}

/// Keep what is shown to the user plain: RP IDs come from relying parties, so anything outside a
/// conservative set (control characters, markup) is replaced and the length is capped.
pub fn display_rp_id(rp_id: &str) -> String {
    const MAX_CHARS: usize = 64;
    let mut shown: String = rp_id
        .chars()
        .take(MAX_CHARS)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_' | '/' | '@' | '+') {
                c
            } else {
                '?'
            }
        })
        .collect();
    if rp_id.chars().count() > MAX_CHARS {
        shown.push_str("...");
    }
    shown
}
