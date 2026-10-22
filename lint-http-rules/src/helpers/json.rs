// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! What a JSON text says that a parsed value does not keep: why a parser
//! refused it, and how the sender spelled what it accepted.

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

/// What a browser's parser makes of a number [`out_of_range_number`] found:
/// the infinity of its sign. `JSON.parse` rounds a magnitude past the largest
/// double to an infinity rather than refusing it, and `-1e400` is the negative
/// one; calling it `Infinity` named a value the browser does not read.
pub fn browser_reading(number: &str) -> &'static str {
    if number.starts_with('-') {
        "-Infinity"
    } else {
        "Infinity"
    }
}

/// Each member of a JSON object's text, with its value as the sender wrote it:
/// the octets the parser read, not the value serialized again.
///
/// **A parsed number does not remember its spelling.** `serde_json` holds
/// `-1e3` as the double -1000 and prints it back as `-1000.0`, so a finding
/// quoting a member through the parsed value names a spelling the sender
/// never wrote and the operator cannot find in the message. This reads the
/// same text once more and keeps each value's own octets. A key written twice
/// keeps its last value, as the parsed object does. `None` where the text is
/// no object.
pub fn object_members_as_written(text: &str) -> Option<std::collections::HashMap<String, String>> {
    let members: std::collections::HashMap<String, Box<serde_json::value::RawValue>> =
        serde_json::from_str(text).ok()?;
    Some(
        members
            .into_iter()
            .map(|(k, v)| (k, v.get().to_string()))
            .collect(),
    )
}

/// Each element of a JSON array's text, as written, for the same reason as
/// [`object_members_as_written`]. `None` where the text is no array.
pub fn array_elements_as_written(text: &str) -> Option<Vec<String>> {
    let elements: Vec<Box<serde_json::value::RawValue>> = serde_json::from_str(text).ok()?;
    Some(elements.into_iter().map(|v| v.get().to_string()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// A browser reads the infinity of the number's sign.
    #[rstest]
    #[case("1e400", "Infinity")]
    #[case("-2E+309", "-Infinity")]
    fn a_browser_reads_the_infinity_of_the_sign(#[case] number: &str, #[case] read: &str) {
        assert_eq!(browser_reading(number), read);
    }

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
