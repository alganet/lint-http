// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! What framing a response's `X-Frame-Options` permits, read the way HTML's
//! processing model reads it.
//!
//! **One field, however many lines, and one list, however it is written.** The
//! model gets, decodes and splits the field — so two lines are the list their
//! comma join spells — and lowercases every value into a *set* before it looks
//! at any of them. What it answers is the set's: more than one distinct value
//! naming `deny`, `allowall` or `sameorigin` refuses every frame, more than one
//! naming none of them is the field left out, and one value is read as itself.
//! A sender writing the field twice has broken RFC 9110 § 5.3, and the value on
//! one line outside the two-literal grammar is a defect of its own, but neither
//! leaves a user agent without a policy: HTML says which one it applies.
//!
//! **The step before these is here too, because it decides whether they run.**
//! An enforced Content-Security-Policy `frame-ancestors` makes the model return
//! before it gets the field at all, so a sentence about what `X-Frame-Options`
//! does is only true of a response carrying no such directive.
//! [`FrameAncestors`] reads it, for the rule that compares the two headers and
//! for the rule that reports on the older one alone.

// cite(HTML Speculative Loading § 7.7): "Let rawXFrameOptions be the result of getting, decoding, and splitting `X-Frame-Options` from response's header list."
// cite(HTML Speculative Loading § 7.7): "For each value of rawXFrameOptions, append value, converted to ASCII lowercase, to xFrameOptions."
// cite(HTML Speculative Loading § 7.7): "The same results are obtained whether the values are delivered in a single header whose value is comma-delimited, or in multiple headers."
// cite(HTML Speculative Loading § 7.7): "If policy's directive set contains a frame-ancestors directive, then return true."

/// What a user agent does about being framed, once the field is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// No frame, from any origin: a lone `DENY`, or a list of more than one
    /// distinct value that names `DENY`, `SAMEORIGIN` or `ALLOWALL`.
    Refused,
    /// Frames from the response's own origin only: a lone `SAMEORIGIN`.
    SameOrigin,
    /// Any frame: a lone value that is neither keyword, or a list of more than
    /// one distinct value naming none of the three. HTML reads both as the
    /// field left out.
    Unrestricted,
}

/// The field as HTML's model reads it: the distinct values, each as its first
/// occurrence was written, and what they decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameOptions {
    /// The members of the set, in the order they first appear, with the letter
    /// case of that first appearance — which is what a finding quotes back. An
    /// empty member is a member: `SAMEORIGIN,` is two values.
    pub values: Vec<String>,
    pub framing: Framing,
}

impl FrameOptions {
    /// Whether more than one distinct value was written, which is the case in
    /// which HTML answers from the whole set rather than from its one value.
    pub fn is_list(&self) -> bool {
        self.values.len() > 1
    }

    /// Whether one of the distinct values is `DENY`: the only value whose
    /// policy a refusing list is the same as.
    pub fn names_deny(&self) -> bool {
        self.values.iter().any(|v| v.eq_ignore_ascii_case("deny"))
    }
}

/// Read the response's `X-Frame-Options`, or `None` where it carries none.
///
/// The octets are decoded one `char` per octet, as the model's *decode* is
/// isomorphic; a value outside US-ASCII is then simply a value that is neither
/// keyword, which is what the model makes of it too.
pub fn frame_options(headers: &hyper::HeaderMap) -> Option<FrameOptions> {
    // The model gets, decodes and splits the field, and Fetch's get keeps an
    // empty line where § 5.3's combination drops it: `SAMEORIGIN` above an
    // empty line is two values, which refuse every frame.
    // cite(HTML Speculative Loading § 7.7): "Let rawXFrameOptions be the result of getting, decoding, and splitting `X-Frame-Options` from response's header list."
    let combined = crate::helpers::headers::fetch_get_as_written(headers, "x-frame-options")?;
    let mut values: Vec<String> = Vec::new();
    for value in crate::helpers::list::split_commas_respecting_quotes(&combined) {
        if !values.iter().any(|seen| seen.eq_ignore_ascii_case(value)) {
            values.push(value.to_string());
        }
    }
    let framing = framing_of(&values);
    Some(FrameOptions { values, framing })
}

// cite(HTML Speculative Loading § 7.7): "If xFrameOptions's size is greater than 1, and xFrameOptions contains any of "deny", "allowall", or "sameorigin", then return false."
// cite(HTML Speculative Loading § 7.7): "If xFrameOptions's size is greater than 1, then return true."
// cite(HTML Speculative Loading § 7.7): "If xFrameOptions[0] is "deny", then return false."
// cite(HTML Speculative Loading § 7.7): "These are treated as if the header were omitted entirely."
fn framing_of(values: &[String]) -> Framing {
    let is = |v: &String, keyword: &str| v.eq_ignore_ascii_case(keyword);
    match values {
        [only] if is(only, "deny") => Framing::Refused,
        [only] if is(only, "sameorigin") => Framing::SameOrigin,
        [_] | [] => Framing::Unrestricted,
        many if many
            .iter()
            .any(|v| is(v, "deny") || is(v, "allowall") || is(v, "sameorigin")) =>
        {
            Framing::Refused
        }
        _ => Framing::Unrestricted,
    }
}

/// What a `frame-ancestors` directive permits, across every enforced policy in
/// the response.
#[derive(Debug, Default)]
pub struct FrameAncestors {
    /// `'none'` was listed: nothing may frame the resource.
    pub none: bool,
    /// `'self'` was listed: the resource's own origin may frame it.
    pub own_origin: bool,
    /// Every other source expression listed, as written: a host-source or a
    /// scheme-source, matched by
    /// `content_security_policy_and_frame_options_consistent`'s `source_matches`.
    pub origins: Vec<String>,
}

impl FrameAncestors {
    /// Read the directive from the response, or `None` where no enforced policy
    /// names it.
    ///
    /// Report-only policies are not read: they change no framing decision, so a
    /// disagreement with one is not a disagreement about what happens.
    // cite(CSP3 § 6.4.2): "The frame-ancestors directive restricts the URLs which can embed the resource using frame, iframe, object, or embed."
    pub fn of(headers: &hyper::HeaderMap) -> Option<Self> {
        let mut policy = Self::default();
        let mut named = false;

        // Policies before directives, and one directive per policy. A line is
        // a comma-delimited series of policies -- two lines a recipient joined
        // with a comma are one -- so a `;` split alone read the `'none'` of a
        // second policy's `default-src` as a frame-ancestors source. Within a
        // policy only the first `frame-ancestors` is kept: a user agent skips a
        // directive whose name the policy already holds.
        //
        // cite(CSP3 § 2.2): "a comma-delimited series of serialized CSPs"
        // cite(CSP3 § 2.2.1): "directive set contains a directive whose name is directive name"
        for directive in crate::helpers::headers::field_lines(headers, "content-security-policy")
            .flat_map(crate::helpers::list::list_members)
            .filter_map(|policy| {
                crate::helpers::list::parse_semicolon_list(policy).find(|directive| {
                    directive
                        .split_ascii_whitespace()
                        .next()
                        .is_some_and(|name| name.eq_ignore_ascii_case("frame-ancestors"))
                })
            })
        {
            let mut parts = directive.split_ascii_whitespace();
            parts.next();
            // The directive is named even when it lists nothing, and a
            // `frame-ancestors` with no source expression permits no framing at
            // all — which is a finding for the rule that owns the grammar, not a
            // reason to read the header as absent here.
            named = true;

            for member in parts {
                // Keyword sources are written in single quotes; a serialized
                // origin is not. An unbalanced quote is left as written, since
                // it matches no keyword either way.
                let source = member
                    .strip_prefix('\'')
                    .and_then(|rest| rest.strip_suffix('\''))
                    .unwrap_or(member);
                if source.eq_ignore_ascii_case("none") {
                    policy.none = true;
                } else if source.eq_ignore_ascii_case("self") {
                    policy.own_origin = true;
                } else {
                    policy.origins.push(source.to_string());
                }
            }
        }

        named.then_some(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    fn read(lines: &[&str]) -> FrameOptions {
        let mut headers = hyper::HeaderMap::new();
        for line in lines {
            headers.append(
                "x-frame-options",
                HeaderValue::from_str(line).expect("a field line"),
            );
        }
        frame_options(&headers).expect("the field is present")
    }

    /// Both of HTML's tables, row for row: the lone values, then the lists.
    #[rstest]
    #[case(&["DENY"], Framing::Refused)]
    #[case(&["SAMEORIGIN"], Framing::SameOrigin)]
    #[case(&["INVALID"], Framing::Unrestricted)]
    #[case(&["ALLOWALL"], Framing::Unrestricted)]
    #[case(&["ALLOW-FROM=https://example.com/"], Framing::Unrestricted)]
    #[case(&["SAMEORIGIN, SAMEORIGIN"], Framing::SameOrigin)]
    #[case(&["SAMEORIGIN, DENY"], Framing::Refused)]
    #[case(&["SAMEORIGIN,"], Framing::Refused)]
    #[case(&["SAMEORIGIN, ALLOWALL"], Framing::Refused)]
    #[case(&["SAMEORIGIN, INVALID"], Framing::Refused)]
    #[case(&["ALLOWALL, INVALID"], Framing::Refused)]
    #[case(&["ALLOWALL,"], Framing::Refused)]
    #[case(&["INVALID, INVALID"], Framing::Unrestricted)]
    fn the_processing_model_tables(#[case] lines: &[&str], #[case] framing: Framing) {
        assert_eq!(read(lines).framing, framing, "{lines:?}");
    }

    /// "The same results are obtained whether the values are delivered in a
    /// single header whose value is comma-delimited, or in multiple headers."
    #[rstest]
    #[case(&["DENY", "SAMEORIGIN"], &["DENY, SAMEORIGIN"])]
    #[case(&["SAMEORIGIN", "sameorigin"], &["SAMEORIGIN, sameorigin"])]
    #[case(&["INVALID", "OTHER"], &["INVALID, OTHER"])]
    fn lines_and_a_comma_are_one_list(#[case] lines: &[&str], #[case] one_line: &[&str]) {
        assert_eq!(read(lines), read(one_line));
    }

    /// The set folds case, and keeps the spelling it met first.
    #[test]
    fn a_value_written_twice_in_two_cases_is_one_member() {
        let read = read(&["SameOrigin", "SAMEORIGIN"]);
        assert_eq!(read.values, ["SameOrigin"]);
        assert!(!read.is_list());
        assert_eq!(read.framing, Framing::SameOrigin);
    }

    #[test]
    fn an_absent_field_is_not_read() {
        assert_eq!(frame_options(&hyper::HeaderMap::new()), None);
    }
}
