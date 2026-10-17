// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! What a JSON text a parser refused still is.

/// The first number in a JSON text that an IEEE 754 double cannot hold, when
/// the text is otherwise JSON; `None` when it is not JSON, or holds no such
/// number.
///
/// **Asked after a parse failed, to say why.** `serde_json` refuses a number
/// past a double's range, and a reader that took every refusal for "not JSON"
/// called `1e400` a syntax error. The syntax is checked first with
/// `IgnoredAny`, which scans numbers without converting them, so a text that
/// fails here for any other reason is still not JSON and answers `None`. The
/// refusal is the parser's limit, not the sender's fault: the document asks a
/// parser to accept every conforming text and lets it bound the range anyway.
// cite(RFC 8259 § 6): "This specification allows implementations to set limits on the range and precision of numbers accepted."
// cite(RFC 8259 § 9): "A JSON parser MUST accept all texts that conform to the JSON grammar."
pub fn out_of_range_number(text: &str) -> Option<&str> {
    serde_json::from_str::<serde::de::IgnoredAny>(text).ok()?;
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            match b {
                b'\\' => i += 1,
                b'"' => in_string = false,
                _ => {}
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && matches!(bytes[i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
            {
                i += 1;
            }
            let number = &text[start..i];
            if number.parse::<f64>().is_ok_and(|n| n.is_infinite()) {
                return Some(number);
            }
            continue;
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case(r#"[{"max_age":1e400}]"#, Some("1e400"))]
    #[case(r#"{"a":"1e400","b":-2E+309}"#, Some("-2E+309"))]
    #[case(r#"{"a":1e300}"#, None)]
    #[case(r#"{"a":1e-400}"#, None)]
    #[case(r#"{"a":1e400"#, None)]
    #[case(r#"{"a":"\"1e400"}"#, None)]
    fn a_number_past_a_double_is_found_in_a_text_that_is_otherwise_json(
        #[case] text: &str,
        #[case] found: Option<&str>,
    ) {
        assert_eq!(out_of_range_number(text), found, "{text}");
    }
}
