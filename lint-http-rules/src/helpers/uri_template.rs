// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! A URI Template's own grammar, RFC 6570 § 2: literals, and expressions in
//! braces each naming an optional operator and a list of variables.
//!
//! **What a template is, not what it expands to.** A literal may be any
//! character a URI may carry and a few more (`ucschar`, `iprivate`), and an
//! expression's variables are names, optionally with a prefix length or an
//! explode modifier. Whether the expansion is a URI a recipient can use is
//! the expansion's question, and is not asked.

/// Why `template` is no `URI-Template`, as a sentence fragment naming the
/// character or the expression, or `None` when it is one.
// cite(RFC 6570 § 2): "URI-Template  = *( literals / expression )"
pub fn uri_template_defect(template: &str) -> Option<String> {
    let mut rest = template;
    while let Some(c) = rest.chars().next() {
        if c == '{' {
            let Some(close) = rest.find('}') else {
                return Some(format!(
                    "'{{' opens the expression '{}' and no '}}' closes it",
                    crate::helpers::shown::shown_in_finding(rest)
                ));
            };
            let expression = &rest[..=close];
            if let Some(why) = expression_defect(&rest[1..close]) {
                return Some(format!(
                    "the expression '{}' {why}",
                    crate::helpers::shown::shown_in_finding(expression)
                ));
            }
            rest = &rest[close + 1..];
            continue;
        }
        if c == '%' {
            // Two hexadecimal digits are two ASCII octets, so what follows
            // them starts on a character boundary.
            let Some(after) = rest
                .get(1..3)
                .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|_| rest.get(3..))
            else {
                return Some(
                    "a '%' opens no pct-encoded triplet of two hexadecimal digits".to_string(),
                );
            };
            rest = after;
            continue;
        }
        if !is_literal(c) {
            return Some(format!(
                "{} is no literal a template may hold",
                crate::helpers::shown::describe_char(c)
            ));
        }
        rest = &rest[c.len_utf8()..];
    }
    None
}

/// Whether `c` is a `literals` character other than `pct-encoded`: printable
/// ASCII but space, `"`, `%`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|` and `}`,
/// or one of the `ucschar` and `iprivate` ranges RFC 6570 § 1.5 takes from
/// RFC 3987.
///
/// **The apostrophe is a literal, by a verified erratum.** § 2.1 as published
/// leaves `'` out, though it is a sub-delim any URI carries and § 3.1 copies
/// such a character straight to the expansion; erratum 6937 joins it to the
/// range around it. Read from the published text, `'{var}'` was reported as
/// no URI Template.
// cite(RFC 6570 § 1.5): "ucschar        =  %xA0-D7FF / %xF900-FDCF / %xFDF0-FFEF"
// cite(RFC 6570 Erratum 6937): "literals = %x21 / %x23-24 / %x26-3B / %x3D / %x3F-5B"
fn is_literal(c: char) -> bool {
    let n = u32::from(c);
    // Every plane from 1 to 13 but its last two code points, and plane 14
    // from E1000; then the private-use ranges.
    let plane_but_last_two = (n & 0xFFFF) <= 0xFFFD;
    match n {
        0x21 | 0x23..=0x24 | 0x26..=0x3B | 0x3D => true,
        0x3F..=0x5B | 0x5D | 0x5F | 0x61..=0x7A | 0x7E => true,
        0xA0..=0xD7FF | 0xF900..=0xFDCF | 0xFDF0..=0xFFEF => true,
        0x10000..=0xDFFFF => plane_but_last_two,
        0xE1000..=0xEFFFD => true,
        0xE000..=0xF8FF => true,
        0xF0000..=0x10FFFF => plane_but_last_two,
        _ => false,
    }
}

/// What is wrong with an expression's body, between its braces.
// cite(RFC 6570 § 2.2): "expression    =  "{" [ operator ] variable-list "}""
// cite(RFC 6570 § 2.2): "The operator characters equals ("="), comma (","), exclamation ("!"), at sign ("@"), and pipe ("|") are reserved for future extensions."
// cite(RFC 6570 § 2.3): "variable-list =  varspec *( "," varspec )"
fn expression_defect(body: &str) -> Option<String> {
    let first = body.chars().next();
    let variables = match first {
        Some('+' | '#' | '.' | '/' | ';' | '?' | '&') => &body[1..],
        Some(op @ ('=' | ',' | '!' | '@' | '|')) => {
            return Some(format!(
                "opens with '{op}', an operator RFC 6570 reserves for future extensions, which no processor expands"
            ))
        }
        _ => body,
    };
    if variables.is_empty() {
        return Some("names no variable".to_string());
    }
    // Every variable is read, so an expression with two bad ones is told both.
    let defects: Vec<String> = variables.split(',').filter_map(varspec_defect).collect();
    (!defects.is_empty()).then(|| defects.join(", and "))
}

/// What is wrong with one `varspec`: a name, then a prefix or an explode.
// cite(RFC 6570 § 2.3): "varname       =  varchar *( ["."] varchar )"
// cite(RFC 6570 § 2.4.1): "max-length    =  %x31-39 0*3DIGIT   ; positive integer < 10000"
fn varspec_defect(varspec: &str) -> Option<String> {
    let (name, modifier) = match varspec.find([':', '*']) {
        Some(at) => (&varspec[..at], Some(&varspec[at..])),
        None => (varspec, None),
    };
    if name.is_empty() {
        return Some(format!("holds the variable '{varspec}', which has no name"));
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Some(format!(
            "names the variable '{name}', where a '.' joins two name characters"
        ));
    }
    let mut chars = name.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            c if c.is_ascii_alphanumeric() || c == '_' || c == '.' => {}
            '%' if name
                .get(at + 1..at + 3)
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())) =>
            {
                chars.next();
                chars.next();
            }
            c => {
                return Some(format!(
                    "names the variable '{name}', which holds {}, where a variable name is letters, digits, '_' and pct-encoded octets",
                    crate::helpers::shown::describe_char(c)
                ))
            }
        }
    }
    match modifier {
        None | Some("*") => None,
        Some(m) if m.starts_with(':') => {
            let digits = &m[1..];
            let length = (1..=4).contains(&digits.len())
                && digits.bytes().all(|b| b.is_ascii_digit())
                && !digits.starts_with('0');
            (!length).then(|| {
                format!(
                    "gives '{name}' the prefix '{m}', where a prefix length is a positive integer under 10000"
                )
            })
        }
        Some(m) => Some(format!(
            "gives '{name}' the modifier '{m}', which is no prefix or explode"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// RFC 6570's own examples are templates; each defect names itself.
    #[rstest]
    #[case("/{username}", None)]
    #[case("/books/{book_id}/author", None)]
    #[case("#{book_id}", None)]
    #[case("http://example.com/~{username}/", None)]
    #[case("{+path}/here", None)]
    #[case("{#x,hello,y}", None)]
    #[case("{/var:1,var}", None)]
    #[case("{?x,y,empty}", None)]
    #[case("{&keys*}", None)]
    #[case("{var:3}", None)]
    #[case("map?{x,y}", None)]
    #[case("{a.b_c}", None)]
    #[case("{%20x}", None)]
    #[case("/caf\u{e9}/{x}", None)]
    #[case("/{x", Some("no '}' closes it"))]
    #[case("/{!x}", Some("reserves for future extensions"))]
    #[case("/{}", Some("names no variable"))]
    #[case("/{x-y}", Some("holds '-'"))]
    #[case("/{x:0}", Some("prefix length"))]
    #[case("/{x:10000}", Some("prefix length"))]
    #[case("/{.x.}", Some("joins two name characters"))]
    #[case("/a b", Some("no literal"))]
    #[case("/a}b", Some("no literal"))]
    #[case::apostrophe_by_erratum("'{var}'", None)]
    #[case("/100%", Some("pct-encoded triplet"))]
    #[case("/{x,}", Some("has no name"))]
    #[case("/{a-b,c-d}", Some("'a-b', which holds '-', where a variable name is letters, digits, '_' and pct-encoded octets, and names the variable 'c-d'"))]
    fn a_template_is_read_by_rfc_6570(#[case] template: &str, #[case] said: Option<&str>) {
        match (uri_template_defect(template), said) {
            (None, None) => {}
            (Some(why), Some(s)) => assert!(why.contains(s), "{template}: {why}"),
            (got, _) => panic!("{template}: {got:?}"),
        }
    }
}
