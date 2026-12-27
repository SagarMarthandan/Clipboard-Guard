//! Other readings of a text that can hide a secret: a cleaned copy without invisible and
//! look-alike characters, and what Base64 runs decode to. Offsets always point at the original.

/// Characters that show nothing and so can split a key unnoticed.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{34f}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}')
}

/// The Latin letter a Cyrillic or Greek one looks like.
fn latin_for(c: char) -> Option<char> {
    const FROM: &str = "аеорсухіјѕԁԛԝАВЕКМНОРСТХІЈЅΑΒΕΖΗΙΚΜΝΟΡΤΥΧον";
    const TO: &str = "aeopcyxijsdqwABEKMHOPCTXIJSABEZHIKMNOPTYXov";
    FROM.chars().position(|f| f == c).and_then(|i| TO.chars().nth(i))
}

pub struct View {
    pub text: String,
    /// For every byte of `text`, where its character starts and ends in the original.
    spans: Vec<(usize, usize)>,
}

impl View {
    pub fn original(&self, start: usize, end: usize) -> (usize, usize) {
        (self.spans[start].0, self.spans[end - 1].1)
    }
}

/// None if the cleaned copy would be the same as the original.
pub fn cleaned(original: &str) -> Option<View> {
    if original.is_ascii() {
        return None;
    }
    let mut changed = false;
    let mut chars: Vec<(char, usize, usize)> = Vec::with_capacity(original.len());
    for (at, c) in original.char_indices() {
        if is_invisible(c) {
            changed = true;
            continue;
        }
        // Full-width forms of ASCII.
        let folded = match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            _ => c,
        };
        changed |= folded != c;
        chars.push((folded, at, at + c.len_utf8()));
    }
    // Look-alikes count only inside a word that also has ASCII letters or digits, so that
    // ordinary Russian or Greek text is left as it is.
    let in_word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-' || latin_for(c).is_some();
    let mut from = 0;
    while from < chars.len() {
        let length = chars[from..].iter().take_while(|(c, ..)| in_word(*c)).count();
        let word = &mut chars[from..from + length];
        if word.iter().any(|(c, ..)| c.is_ascii_alphanumeric()) {
            for entry in word {
                if let Some(latin) = latin_for(entry.0) {
                    entry.0 = latin;
                    changed = true;
                }
            }
        }
        from += length.max(1);
    }
    if !changed {
        return None;
    }
    let mut view = View { text: String::with_capacity(chars.len()), spans: Vec::with_capacity(chars.len()) };
    for (c, start, end) in chars {
        view.text.push(c);
        view.spans.extend(std::iter::repeat_n((start, end), c.len_utf8()));
    }
    Some(view)
}

/// The text behind a Base64 run, in either alphabet. None if it is not readable text.
pub fn decoded(run: &str) -> Option<String> {
    let data = run.trim_end_matches('=');
    if data.len() % 4 == 1 {
        return None;
    }
    let mut bytes = Vec::with_capacity(data.len() * 3 / 4);
    let (mut buffer, mut bits) = (0u32, 0);
    for b in data.bytes() {
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6 | u32::from(value)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleaned_copy_points_back_at_the_original() {
        let text = "a \u{ff21}B\u{200b}C z";
        let view = cleaned(text).unwrap();
        assert_eq!(view.text, "a ABC z");
        let (start, end) = view.original(2, 5);
        assert_eq!(&text[start..end], "\u{ff21}B\u{200b}C");
        assert!(cleaned("Пароль не нужен").is_none());
        assert!(cleaned("plain").is_none());
    }

    #[test]
    fn base64_decodes_text_only() {
        assert_eq!(decoded("aGVsbG8gd29ybGQ=").as_deref(), Some("hello world"));
        assert_eq!(decoded("aGVsbG8gd29ybGQ").as_deref(), Some("hello world"));
        assert_eq!(decoded("/////w=="), None);
        assert_eq!(decoded("a"), None);
    }
}
