#[rustfmt::skip]
const CP437_HIGH: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å',
    'É', 'æ', 'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ',
    'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»',
    '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐',
    '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧',
    '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐', '▀',
    'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩',
    '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{00A0}',
];

fn cp437_char_to_byte(c: char) -> Option<u8> {
    let code = c as u32;
    if code < 0x80 {
        return Some(code as u8);
    }
    CP437_HIGH
        .iter()
        .position(|&ch| ch == c)
        .map(|idx| (idx + 0x80) as u8)
}

fn decode_cp437(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if b < 0x80 {
                b as char
            } else {
                CP437_HIGH[(b - 0x80) as usize]
            }
        })
        .collect()
}

fn decode_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn try_fix_cp437_mojibake(s: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(s.len());
    for c in s.chars() {
        bytes.push(cp437_char_to_byte(c)?);
    }

    let fixed = String::from_utf8(bytes).ok()?;
    if fixed.chars().count() < s.chars().count() {
        Some(fixed)
    } else {
        None
    }
}

fn try_fix_latin1_mojibake(s: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(s.len());
    for c in s.chars() {
        let code = c as u32;
        if code <= 0xFF {
            bytes.push(code as u8);
        } else {
            return None;
        }
    }
    let fixed = String::from_utf8(bytes).ok()?;
    if fixed.chars().count() < s.chars().count() {
        Some(fixed)
    } else {
        None
    }
}

pub fn decode_zip_name(raw: &[u8]) -> String {
    if let Ok(utf8) = std::str::from_utf8(raw) {
        if let Some(fixed) = try_fix_cp437_mojibake(utf8) {
            return fixed;
        }
        if let Some(fixed) = try_fix_latin1_mojibake(utf8) {
            return fixed;
        }
        return utf8.to_string();
    }

    let has_box_drawing = raw.iter().any(|&b| (0xB0..=0xDF).contains(&b));
    let has_latin1_lower = raw
        .iter()
        .any(|&b| matches!(b, 0xE1 | 0xE9 | 0xED | 0xF1 | 0xF3 | 0xFA | 0xFC | 0xC1 | 0xC9 | 0xCD | 0xD1 | 0xD3 | 0xDA));

    if has_latin1_lower && !has_box_drawing {
        decode_latin1(raw)
    } else {
        decode_cp437(raw)
    }
}

pub fn repair_mojibake_str(s: &str) -> String {
    if let Some(fixed) = try_fix_cp437_mojibake(s) {
        return fixed;
    }
    if let Some(fixed) = try_fix_latin1_mojibake(s) {
        return fixed;
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fix_cp437_mojibake() {

        let mojibake = "canci\u{251C}\u{2502}n.mp3";
        assert_eq!(decode_zip_name(mojibake.as_bytes()), "canción.mp3");
    }

    #[test]
    fn test_fix_latin1_mojibake() {

        let mojibake = "canci\u{00C3}\u{00B3}n.mp3";
        assert_eq!(decode_zip_name(mojibake.as_bytes()), "canción.mp3");
    }

    #[test]
    fn test_raw_cp437_bytes() {

        let raw = b"canci\xa2n.mp3";
        assert_eq!(decode_zip_name(raw), "canción.mp3");
    }
}
