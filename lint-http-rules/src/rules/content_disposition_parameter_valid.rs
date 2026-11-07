// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use std::collections::HashSet;

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_disposition::{
    CONTENT_DISPOSITION_PARAMETER_DUPLICATED, CONTENT_DISPOSITION_PARAMETER_EMPTY,
    CONTENT_DISPOSITION_SIZE_INVALID, RFC_6266_4_1,
};
use crate::violations::ext_value::{
    EXT_VALUE_CHARSET_FORBIDDEN, EXT_VALUE_MALFORMED, EXT_VALUE_UTF8_INVALID, RFC_8187_3_2_1,
};
use crate::violations::language::{
    tag_defect, LANGUAGE_TAG_CHARACTER_FORBIDDEN, LANGUAGE_TAG_EDGE_HYPHEN_FORBIDDEN,
    LANGUAGE_TAG_EMPTY, LANGUAGE_TAG_LEADING_LETTER_MISSING, LANGUAGE_TAG_MALFORMED,
    LANGUAGE_TAG_SUBTAG_DUPLICATED, LANGUAGE_TAG_SUBTAG_EMPTY, LANGUAGE_TAG_SUBTAG_LENGTH_INVALID,
    LANGUAGE_TAG_WHITESPACE_OR_CONTROL_FORBIDDEN, RFC_5646_2_1, RFC_5646_2_2_5, RFC_5646_2_2_6,
};
use crate::violations::parameter::{
    PARAMETER_EQUALS_MISSING, PARAMETER_VALUE_EMPTY, RFC_9110_5_6_6,
};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::{
    quoted_string_defect, QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    QUOTED_STRING_DELIMITER_MISSING, QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN, RFC_9110_5_6_4,
};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct ContentDispositionParameterValid;

/// The parameter's own defects, which are the ones every other reader of
/// `parameters` in this tree declares, less the whitespace beside the `=`. `disposition-parm` is
/// `filename-parm / disp-ext-parm`, and each of those is a name, an `=` and a
/// value drawn from `token / quoted-string` — the production RFC 6266 borrows
/// wholesale rather than restates, so a `filename` with an unterminated quote
/// is the same defect as a `charset` with one.
///
/// **The reading is this rule's own and the names are not.** It cuts each
/// segment at the first `=` by hand rather than through the shared walk, which
/// is a difference in how the parameter is found and none at all in what is
/// wrong with it. Two rules can agree on a defect without sharing the code that
/// notices it, and that is exactly what a catalogue keyed by the production
/// buys.
///
/// What stays on the older API is what RFC 6266 says and § 5.6.6 does not: a
/// parameter written twice, a `filename*` or a `disp-ext-parm` whose value is
/// no `ext-value`, and a `size` that is not a number. The first is a
/// requirement about the *set* of parameters rather than about one of them, and
/// `ext-value` is RFC 8187's production with no subject written — both are
/// named here so the omission is a decision rather than an oversight.
static DECLARED: &[&ViolationDef] = &[
    &CONTENT_DISPOSITION_PARAMETER_EMPTY,
    &CONTENT_DISPOSITION_PARAMETER_DUPLICATED,
    &CONTENT_DISPOSITION_SIZE_INVALID,
    &EXT_VALUE_MALFORMED,
    &EXT_VALUE_CHARSET_FORBIDDEN,
    &EXT_VALUE_UTF8_INVALID,
    &LANGUAGE_TAG_EMPTY,
    &LANGUAGE_TAG_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &LANGUAGE_TAG_CHARACTER_FORBIDDEN,
    &LANGUAGE_TAG_EDGE_HYPHEN_FORBIDDEN,
    &LANGUAGE_TAG_LEADING_LETTER_MISSING,
    &LANGUAGE_TAG_SUBTAG_EMPTY,
    &LANGUAGE_TAG_SUBTAG_LENGTH_INVALID,
    &LANGUAGE_TAG_MALFORMED,
    &LANGUAGE_TAG_SUBTAG_DUPLICATED,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_EMPTY,
    &PARAMETER_EQUALS_MISSING,
    &PARAMETER_VALUE_EMPTY,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_6266_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6266",
    section: Some("4"),
    url: "https://www.rfc-editor.org/rfc/rfc6266.html#section-4",
    note:
        "Use of `Content-Disposition` in HTTP (parameters, `filename`, `filename*`, `size` notes)",
};

impl RuleMeta for ContentDispositionParameterValid {
    fn id(&self) -> &'static str {
        "content_disposition_parameter_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message Content-Disposition Parameter Validity")
    }

    fn description(&self) -> &'static str {
        "`Content-Disposition` parameters provide metadata about how to handle a payload (for example, the suggested filename). Malformed parameters can break user agents or enable confusing behavior. This rule validates parameter name syntax and performs focused checks on common parameters:\n\n- `filename` — must be a `token` or a valid `quoted-string`.\n- `filename*` — must be a valid RFC 8187 `ext-value` (e.g., `UTF-8''%e2%82%ac%20rates`).\n- `size` — must be a numeric value (digits only), optionally quoted.\n\nWhen a parameter value is syntactically invalid, the rule raises a `warn`-level violation by default.\n\n**Scope:** this rule covers `disposition-parm` and nothing above it. An empty field value, a missing `disposition-type` and more than one `Content-Disposition` field line are all reported by `content_disposition_token_valid`, which owns that part of the grammar. Those inputs leave no parameters to inspect, so this rule stays silent on them rather than emitting a second, identical finding. Whitespace beside a parameter's `=` is not reported: RFC 6266 is written under RFC 2616's implied linear whitespace, and §4.1 says *\"OPTIONAL whitespace can appear between words (token or quoted-string) and separator characters\"*, so `filename = \"a.txt\"` conforms. RFC 9110 §5.6.6's *\"not even 'bad' whitespace\"* is about its own `parameters` production, which this field does not use. A backslash before a closing quote is read as RFC 2616 reads it too: that grammar's `qdtext` admits the backslash, so `filename=\"C:\\tmp\\\"` is one complete parameter, where RFC 9110 §5.6.4 would read the last quote as escaped. A value carrying an octet outside visible US-ASCII is read as written. RFC 6266 §4.3 makes a `filename` exactly as wide as ISO-8859-1, so inside a quoted `filename` such an octet is one of its characters and the `quoted-string` admits it as `obs-text`; in a `token` or an `ext-value` it is the octet neither production admits, and is reported as that. Either way the line's other parameters are judged."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_6266_4,
            RFC_6266_4_1,
            RFC_8187_3_2_1,
            RFC_5646_2_1,
            RFC_5646_2_2_5,
            RFC_5646_2_2_6,
            RFC_9110_5_6_6,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The same parameter grammar, read out of whichever half carried the
    /// field.** RFC 6266 defines `Content-Disposition` for a response and
    /// multipart form data puts it in a request, so a malformed `filename*` or
    /// a duplicated parameter belongs to the peer whose field section it was
    /// read from.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Content-Disposition: attachment; filename=\"example.txt\"\nContent-Disposition: attachment; filename*=UTF-8''%e2%82%ac%20rates\nContent-Disposition: attachment; filename=example.txt; size=12345",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Content-Disposition: attachment; filename=\"unclosed   # the quoted-string never closes\nContent-Disposition: attachment; filename*=UTF-8'%e2%82%ac  # missing second quote\nContent-Disposition: attachment; size=12a\nContent-Disposition: attachment; filename=foo; filename=bar  # duplicate parameter name",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a semicolon with no parameter behind it)"),
                snippet: "Content-Disposition: attachment; filename=example.txt;",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a well-formed ext-value in an encoding a producer may not use)"),
                snippet: "Content-Disposition: attachment; filename*=iso-8859-1'en'%A3%20rates",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a language between the quotes that is no Language-Tag)"),
                snippet: "Content-Disposition: attachment; filename*=UTF-8'en_US'%e2%82%ac%20rates",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(escapes that decode to no UTF-8, in a value naming UTF-8)"),
                snippet: "Content-Disposition: attachment; filename*=UTF-8''%C0%AFetc%2Fpasswd",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— whitespace beside the '=', which RFC 6266's implied whitespace admits"),
                snippet: "Content-Disposition: attachment; filename = \"example.txt\"",
            },
        ]
    }
}

impl Rule for ContentDispositionParameterValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and the finding it yields is kept. A
        // request part's `Content-Disposition` and a response's are written by
        // different peers about different content, and a malformed parameter in
        // each is two defects. Within a section the first offending line is
        // still the one reported.
        let mut out = Vec::new();
        {
            // This rule owns `disposition-parm` and nothing above it. An empty field
            // value and a missing disposition-type are defects in the part of the
            // grammar `content_disposition_token_valid` owns, and it reports
            // both — in these exact words. Reporting them here too produced two
            // byte-identical findings for one defect, including for that rule's own
            // published NonCompliant example. Both shapes simply leave nothing to
            // check here, so this rule now returns quietly and lets the owner speak.
            // cite(RFC 6266 § 4.1): "content-disposition = "Content-Disposition" ":" disposition-type *( ";" disposition-parm )"
            let check_value = |hdr_name: &str,
                               val: &str,
                               party: crate::lint::Party|
             -> Vec<Violation> {
                // `OWS` and only `OWS`, at every trim below: the line is read as
                // written, and `str::trim` also took %xA0 and %x85, which are
                // `obs-text` and not whitespace of any kind.
                let s = crate::helpers::headers::trim_ows(val);

                let mut parts = s.splitn(2, ';');
                let _dispo = parts.next().unwrap_or("");
                let Some(params_part) = parts.next().map(crate::helpers::headers::trim_ows) else {
                    return Vec::new();
                };

                // Every `;` the repetition writes is followed by a
                // `disposition-parm`, so an empty place after one -- the
                // value ending on it, or two in a row -- is the writing at
                // fault, reported once for the line beside whatever its
                // parameters carry.
                // cite(RFC 6266 § 4.1, label: disposition-parm repetition): "content-disposition = "Content-Disposition" ":" disposition-type *( ";" disposition-parm )"
                let params = crate::helpers::list::split_semicolons_respecting_quotes(params_part);
                let mut out = Vec::new();
                if params_part.is_empty()
                    || params
                        .iter()
                        .any(|p| crate::helpers::headers::trim_ows(p).is_empty())
                {
                    out.push(ctx.by(party).report_with(
                        &CONTENT_DISPOSITION_PARAMETER_EMPTY,
                        format!(
                            "{hdr_name} '{}' has a ';' with no disposition-parm behind it: the \
                             repetition `*( \";\" disposition-parm )` generates no bare semicolon",
                            crate::helpers::shown::shown_in_finding(s)
                        ),
                    ));
                }
                if params_part.is_empty() {
                    return out;
                }

                // One finding per parameter. `content-disposition =
                // disposition-type *( ";" disposition-parm )` writes them
                // beside each other rather than inside each other, so a value
                // naming three of them badly is three things to correct, and
                // the walk over them returned at the first. Each parameter's
                // own reading is still a chain: a name that is not an
                // `ext-token` and a value that is no `value` are two readings
                // of one `disposition-parm`, and the second reads text the
                // first has already condemned.
                // Track parameter names (case-insensitive) to detect duplicates
                let mut seen: HashSet<String> = HashSet::new();

                for p_raw in params {
                    let p = crate::helpers::headers::trim_ows(p_raw);
                    if p.is_empty() {
                        continue;
                    }
                    if let Some((def, message)) = parameter_defect(hdr_name, p, &mut seen) {
                        out.push(ctx.by(party).report_with(def, message));
                    }
                }

                out
            };

            // Each line is read as written, one `char` per octet, as the
            // neighbouring rule that reads the disposition type reads it. This
            // used to `continue` past any line `to_str` refused, on the argument
            // that RFC 6266 § 4.3 makes a quoted `filename` as wide as
            // ISO-8859-1 -- which is true of that one place an octet above %x7F
            // may stand and silenced the line whatever else it carried: an
            // octet no `token` or `ext-value` admits, and every other
            // parameter's defect beside a legal one. The `quoted-string` reader
            // admits the octet as `obs-text` where the argument said it would,
            // so the conforming case is still silent, now by being read.
            // The first field line that has anything wrong with it, and every
            // defect *that* line carries. `Content-Disposition` is not a list
            // field and § 5.3 gives no way to recombine two of its lines, so a
            // second line is `field_line_duplicated`'s subject rather than a
            // second value to judge -- which is why this walk stops where the
            // one inside a value does not.
            let check_section =
                |headers: &hyper::HeaderMap, party: crate::lint::Party| -> Vec<Violation> {
                    for hv in headers.get_all("content-disposition").iter() {
                        let s = crate::helpers::headers::field_line_as_written(hv);
                        // RFC 6266 § 4.1 takes `quoted-string` from RFC 2616,
                        // whose `qdtext` admits the backslash, so
                        // `filename="C:\tmp\"` closes at its last DQUOTE. Read
                        // with RFC 9110's escape it never closes, or closes on
                        // the next parameter's quote.
                        // cite(RFC 6266 § 4.1): "quoted-string = <quoted-string, defined in [RFC2616], Section 2.2>"
                        let found = crate::helpers::quoted_string::judged_with_backslash_as_qdtext(
                            &s,
                            |v| check_value("Content-Disposition", v, party),
                        );
                        if !found.is_empty() {
                            return found;
                        }
                    }
                    Vec::new()
                };

            if let Some(resp) = &tx.response {
                out.extend(check_section(&resp.headers, crate::lint::Party::Server));
            }

            out.extend(check_section(
                &tx.request.headers,
                crate::lint::Party::Client,
            ));
        }
        out
    }
}

/// What an accepted `ext-value` holds that its grammar does not decide: the
/// language, read as the `Language-Tag` RFC 8187 § 3.2.1 says it is by the
/// reader and the entries `Content-Language` and `Link`'s `hreflang` use; and,
/// under `UTF-8`, whether the escapes decode to it. Asked after the grammar.
/// The escapes and the reserved-charset question are never both open about one
/// value -- one is asked of `UTF-8` alone and the other of everything else -- so
/// the caller's charset check may come after this without hiding either.
fn ext_value_content_defect(
    hdr_name: &str,
    param: &str,
    val: &str,
) -> Option<(&'static ViolationDef, String)> {
    if let Some(language) = crate::helpers::parameter::ext_value_language(val) {
        if let Err(why) = crate::helpers::language::validate_language_tag_grammar(language) {
            return Some((
                tag_defect(why),
                format!(
                    "{hdr_name} {param} names the language '{}', which does not derive from \
                     Language-Tag: {}",
                    crate::helpers::shown::shown_in_finding(language),
                    why.message()
                ),
            ));
        }
    }
    let escapes = crate::helpers::parameter::ext_value_utf8_invalid(val)?;
    Some((
        &EXT_VALUE_UTF8_INVALID,
        format!(
            "{hdr_name} {param} names UTF-8, and its escapes {escapes} decode to no UTF-8 \
             sequence; RFC 8187 §3.2.1 has a producer encode in UTF-8"
        ),
    ))
}

/// What is wrong with one `disposition-parm`, if anything.
///
/// Split out of the walk above rather than written inside it: the walk stopped
/// at its first defective parameter, and a walk that keeps going spells every
/// one of these as a `continue` instead of a `return` — which is the same
/// reading with a control-flow shape nobody can follow. The def and the message
/// come back together so the site chooses neither.
fn parameter_defect(
    hdr_name: &str,
    p: &str,
    seen: &mut HashSet<String>,
) -> Option<(&'static crate::violations::ViolationDef, String)> {
    // The shared walk, where this rule used to keep its own copy of the
    // production. The copy made every one of `parameters`' decisions the same
    // way but one: it took the name and the value off the `=` with `str::trim`
    // and then judged what came back, so the whitespace § 5.6.6 refuses was
    // gone before anything could ask about it. The reader answers that question
    // as a flag instead of throwing it away.
    // cite(RFC 9110 § 5.6.6): "parameter       = parameter-name "=" parameter-value"
    let parameter = match crate::helpers::parameter::parameter_of(p)? {
        Ok(parameter) => parameter,
        // The "=" is not optional inside `parameter`, so a bare token among the
        // parameters is not a valueless flag.
        Err(crate::helpers::parameter::ParameterDefect::NoEquals(segment)) => {
            return Some((
                &PARAMETER_EQUALS_MISSING,
                format!(
                    "{} has malformed parameter '{}': missing '='",
                    hdr_name, segment
                ),
            ))
        }
    };

    // `whitespace_beside_equals` is not a defect here, where it is one in a
    // media type. RFC 6266 writes its grammar under RFC 2616's implied linear
    // whitespace, so `filename = "a.txt"` is a `disposition-parm`: § 5.6.6's
    // "not even 'bad' whitespace" is a note on 9110's own `parameters`, and
    // this field's grammar is not that one. The name and value come back with
    // the padding removed and are judged as the words they are.
    // cite(RFC 6266 § 4.1): "OPTIONAL whitespace can appear between words (token or quoted-string) and separator characters."

    let name = parameter.name;
    let value = parameter.value;
    let name_lc = name.to_ascii_lowercase();

    // Parameter names may be ext-token (token followed by '*')
    let is_ext = name_lc.ends_with('*');

    // Validate name token (allow trailing '*')
    let bare_name = if is_ext {
        &name[..name.len() - 1]
    } else {
        name
    };
    if bare_name.is_empty() {
        return Some((
            &TOKEN_EMPTY,
            format!("{} contains empty parameter name", hdr_name),
        ));
    }
    if let Some(c) = crate::helpers::token::find_invalid_token_char(bare_name) {
        return Some((
            token_character(c),
            format!(
                "{} parameter name contains invalid token character: {}",
                hdr_name,
                crate::helpers::shown::describe_char(c)
            ),
        ));
    }

    // check duplicates (case-insensitive, include '*')
    if seen.contains(&name_lc) {
        return Some((
            &CONTENT_DISPOSITION_PARAMETER_DUPLICATED,
            format!("{} contains duplicate parameter: '{}'", hdr_name, name),
        ));
    }
    seen.insert(name_lc);

    let val = value;
    // Not an `ext-token`'s: RFC 6266 § 4.1 gives it an `ext-value`, not the
    // `value` whose `( token / quoted-string )` this entry cites, and an empty
    // one is that production's defect -- it has no charset and neither
    // separator -- which the `ext-value` reader below names.
    // cite(RFC 6266 § 4.1): "| ext-token "=" ext-value"
    if val.is_empty() && !is_ext {
        return Some((
            &PARAMETER_VALUE_EMPTY,
            format!("{} parameter '{}' has empty value", hdr_name, name),
        ));
    }

    // Branch on certain well-known parameter names for stronger checks
    if !is_ext && name.eq_ignore_ascii_case("filename") {
        // filename can be token or quoted-string
        if val.starts_with('"') {
            // The typed reader rather than the rendering one:
            // `validate_quoted_string` is this call plus
            // `QuotedStringDefect::message`, so the finding reads
            // byte for byte as it did and the defect now has a
            // name.
            if let Err(defect) = crate::helpers::quoted_string::check_quoted_string(val) {
                return Some((
                    quoted_string_defect(defect),
                    format!(
                        "{} filename parameter invalid quoted-string: {}",
                        hdr_name,
                        defect.message(val)
                    ),
                ));
            }
        } else if let Some(c) = crate::helpers::token::find_invalid_token_char(val) {
            return Some((
                token_character(c),
                format!(
                    "{} filename parameter contains invalid token character: {}",
                    hdr_name,
                    crate::helpers::shown::describe_char(c)
                ),
            ));
        }
    } else if is_ext && name.eq_ignore_ascii_case("filename*") {
        // ext-value, whose grammar `validate_ext_value` owns. The pointer
        // here said RFC 5987; RFC 8187 obsoletes it and moved it to
        // Historic, though the production itself is byte-for-byte the same.
        if let Err(e) = crate::helpers::parameter::validate_ext_value(val) {
            return Some((
                &EXT_VALUE_MALFORMED,
                format!("{} filename* extended value invalid: {}", hdr_name, e),
            ));
        }
        if let Some(found) = ext_value_content_defect(hdr_name, "filename*", val) {
            return Some(found);
        }
        // The grammar first, then the choice: a value deriving
        // from no `ext-value` named no encoding to be forbidden.
        if let Some(charset) = crate::helpers::parameter::ext_value_charset_reserved(val) {
            return Some((
                &EXT_VALUE_CHARSET_FORBIDDEN,
                format!(
                    "{hdr_name} filename* names the character encoding \
                     '{charset}', which RFC 8187 §3.2.1 reserves for future \
                     use and forbids a producer to write; a recipient built \
                     to that document decodes UTF-8 alone"
                ),
            ));
        }
    } else if name.eq_ignore_ascii_case("size") {
        // allow token or quoted-string with digits only
        let raw_val = if val.starts_with('"') {
            match crate::helpers::quoted_string::unescape_quoted_string(val) {
                Ok(u) => crate::helpers::headers::trim_ows(&u).to_string(),
                Err(defect) => {
                    return Some((
                        quoted_string_defect(defect),
                        format!(
                            "{} size parameter invalid quoted-string: {}",
                            hdr_name,
                            defect.message(val)
                        ),
                    ));
                }
            }
        } else {
            val.to_string()
        };

        if !raw_val.chars().all(|c| c.is_ascii_digit()) {
            return Some((
                &CONTENT_DISPOSITION_SIZE_INVALID,
                format!(
                    "{} size parameter must be numeric: '{}'",
                    hdr_name,
                    crate::helpers::shown::shown_in_finding(&raw_val)
                ),
            ));
        }
    } else {
        // Generic parameter: value should be token or quoted-string; ext-parameters already handled
        if is_ext {
            // extended parameter value must be ext-value
            if let Err(e) = crate::helpers::parameter::validate_ext_value(val) {
                return Some((
                    &EXT_VALUE_MALFORMED,
                    format!("{} extended parameter '{}' invalid: {}", hdr_name, name, e),
                ));
            }
            let label = format!("extended parameter '{name}'");
            if let Some(found) = ext_value_content_defect(hdr_name, &label, val) {
                return Some(found);
            }
            if let Some(charset) = crate::helpers::parameter::ext_value_charset_reserved(val) {
                return Some((
                    &EXT_VALUE_CHARSET_FORBIDDEN,
                    format!(
                        "{hdr_name} extended parameter '{name}' names the \
                         character encoding '{charset}', which RFC 8187 \
                         §3.2.1 reserves for future use and forbids a \
                         producer to write; a recipient built to that \
                         document decodes UTF-8 alone"
                    ),
                ));
            }
        } else if val.starts_with('"') {
            if let Err(defect) = crate::helpers::quoted_string::check_quoted_string(val) {
                return Some((
                    quoted_string_defect(defect),
                    format!(
                        "{} parameter '{}' invalid quoted-string: {}",
                        hdr_name,
                        name,
                        defect.message(val)
                    ),
                ));
            }
        } else if let Some(c) = crate::helpers::token::find_invalid_token_char(val) {
            return Some((
                token_character(c),
                format!(
                    "{} parameter '{}' contains invalid token character: {}",
                    hdr_name,
                    name,
                    crate::helpers::shown::describe_char(c)
                ),
            ));
        }
    }

    None
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentDispositionParameterValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// RFC 6266 borrows `token`, `quoted-string` and the `name=value` shape
    /// rather than restating them, and the ids say so: each row here is the
    /// defect a `Content-Type` parameter would draw for the same shape, out of
    /// the same `parameters` walk that reader uses.
    ///
    /// The last three rows are the field's own rather than a borrowed
    /// production's: a parameter written twice is a requirement about the *set*
    /// and § 4.1 states it in prose; `size` carries a number by a meaning RFC
    /// 6266 inherited and then omitted; and an `ext-value` is RFC 8187's, which
    /// is neither of the two alternatives § 5.6.6 gives a `parameter-value`.
    #[rstest]
    #[case("attachment; badparam", Some("parameter_equals_missing"))]
    #[case("attachment; =value", Some("token_empty"))]
    #[case("attachment; bad@name=foo", Some("token_character_forbidden"))]
    #[case("attachment; filename=", Some("parameter_value_empty"))]
    #[case(
        "attachment; filename=\"unterminated",
        Some("quoted_string_delimiter_missing")
    )]
    #[case("attachment; filename=bad@name", Some("token_character_forbidden"))]
    #[case(
        "attachment; filename=a; filename=b",
        Some("content_disposition_parameter_duplicated")
    )]
    #[case("attachment; size=12a", Some("content_disposition_size_invalid"))]
    #[case("attachment; filename*=no-separators", Some("ext_value_malformed"))]
    // Nothing after the `=` of an `ext-token` is no `ext-value`; the
    // `( token / quoted-string )` production `parameter_value_empty` cites is
    // not the one this parameter takes.
    #[case("attachment; filename*=", Some("ext_value_malformed"))]
    #[case("attachment; example*=", Some("ext_value_malformed"))]
    #[case("attachment; filename*=UTF-8.1''x", Some("ext_value_malformed"))]
    // Well formed and still forbidden: `mime-charset` derives `iso-8859-1`, so
    // the grammar's entry would be untrue of this value. The `example*` row is
    // the generic `disp-ext-parm` site, which reads the same two claims.
    #[case(
        "attachment; filename*=iso-8859-1'en'%A3%20rates",
        Some("ext_value_charset_forbidden")
    )]
    #[case(
        "attachment; example*=Shift_JIS''x",
        Some("ext_value_charset_forbidden")
    )]
    // The language between the two quotes is RFC 5646's `Language-Tag`, one
    // row per site, and it is read before the charset choice.
    #[case(
        "attachment; filename*=UTF-8'en_US'a.txt",
        Some("language_tag_character_forbidden")
    )]
    #[case(
        "attachment; example*=UTF-8'1en'x",
        Some("language_tag_leading_letter_missing")
    )]
    #[case(
        "attachment; filename*=iso-8859-1'en--US'x",
        Some("language_tag_subtag_empty")
    )]
    // Escapes that are `pct-encoded` and decode to no UTF-8, under the one
    // charset a producer may name; the same octet under a reserved charset is
    // that charset's finding, one row up.
    #[case("attachment; filename*=UTF-8''%FF.txt", Some("ext_value_utf8_invalid"))]
    #[case("attachment; example*=utf-8''%E2%82", Some("ext_value_utf8_invalid"))]
    fn a_disposition_parameter_reports_the_productions_it_borrows(
        #[case] value: &str,
        #[case] id: Option<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-disposition", value)]);
        let found = crate::test_helpers::run_rule(
            &ContentDispositionParameterValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_disposition_parameter_valid",
            ]),
        )
        .expect("a finding");
        // `None` is a site this commit deliberately left unconverted, and an
        // unconverted finding carries no defect id at all.
        assert_eq!(found.violation, id.unwrap_or(""), "{value}");
    }

    #[rstest]
    #[case(Some("attachment; filename=example.txt"), false)]
    // RFC 6266 § 4.1's implied whitespace: optional between any word and any
    // separator, so beside the `;` and beside the `=` alike, on either side,
    // and a HTAB as much as a SP. The padding is not a defect and it is not
    // part of the name or the value either: `size\t=\t42` is still a number.
    #[case(Some("attachment;   filename=\"a.txt\";  size=42"), false)]
    #[case(Some("attachment; filename = \"a.txt\""), false)]
    #[case(Some("attachment; filename =\"a.txt\""), false)]
    #[case(Some("attachment; filename= \"a.txt\""), false)]
    #[case(Some("attachment; size\t=\t42"), false)]
    #[case(Some("attachment; filename*\t= UTF-8''%e2%82%ac"), false)]
    #[case(Some("attachment; size = 12a"), true)]
    #[case(Some("attachment; filename=\"a.txt\""), false)]
    #[case(Some("attachment; filename=\"a;b.txt\""), false)]
    #[case(Some("attachment; filename*=UTF-8''%e2%82%ac%20rates"), false)]
    // § 3.2.1 matches character encoding names case-insensitively.
    #[case(Some("attachment; filename*=utf-8''%e2%82%ac"), false)]
    // A language with a script, a region and a variant is a `Language-Tag`.
    #[case(Some("attachment; filename*=UTF-8'zh-Hant-TW'%e2%82%ac"), false)]
    #[case(Some("attachment; filename*=UTF-8''%F0%9F%98%80.txt"), false)]
    #[case(Some("attachment; filename=example.txt; size=12345"), false)]
    #[case(
        Some("attachment; filename=example.txt; filename*=UTF-8''%e2%82%ac%20rates"),
        false
    )]
    #[case(Some("attachment; filename=example.txt; filename=other.txt"), true)]
    #[case(Some("attachment; filename*=UTF-8'%e2%82%ac"), true)]
    #[case(Some("attachment; size=12a"), true)]
    #[case(Some("attachment; bad@name=foo"), true)]
    #[case(Some("attachment; filename=\"unterminated"), true)]
    #[case(Some("attachment; badparam"), true)]
    #[case(Some("attachment; param=bad@val"), true)]
    #[case(Some("attachment; filename="), true)]
    #[case(
        Some("attachment; title*=UTF-8''%c2%a3%20and%20%e2%82%ac%20rates"),
        false
    )]
    #[case(
        Some("attachment; filename*=UTF-8''%e2%82%ac%20rates; filename*=UTF-8''%e2%82%ac%20rates"),
        true
    )]
    // Owned by `content_disposition_token_valid`: an empty value and a
    // missing disposition-type are defects above `disposition-parm`, and this
    // rule no longer duplicates its findings. `; filename="a"` still has a
    // well-formed parameter, so there is nothing here to report.
    #[case(Some("   "), false)]
    #[case(Some("; filename=\"a\""), false)]
    #[case(Some("attachment; =value"), true)]
    #[case(Some("attachment; filename=a; FILENAME=other"), true)]
    #[case(Some("attachment; title*=UTF-8''hello@world"), true)]
    #[case(Some("attachment; *=value"), true)]
    #[case(Some("attachment; param=abc"), false)]
    #[case(Some("attachment; filename=bad@name"), true)]
    #[case(Some("attachment; filename*=UTF-8''%zz%20rates"), true)]
    #[case(Some("attachment; title*="), true)]
    #[case(Some("attachment"), false)]
    #[case(Some("attachment; size=\"123\""), false)]
    #[case(Some("attachment; x-title=\"abc\""), false)]
    // RFC 2616's `qdtext` admits the backslash, so the DQUOTE after it may
    // close the string; RFC 6266 takes `quoted-string` from that document.
    #[case(Some(r#"attachment; filename="C:\tmp\""#), false)]
    #[case(Some(r#"attachment; filename="C:\tmp\"; x="y""#), false)]
    #[case(Some(r#"attachment; filename="a\"b"#), true)]
    fn response_cases(#[case] value: Option<&str>, #[case] expect_violation: bool) {
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(v) = value {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-disposition", v)]);
        }

        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for '{:?}'", value);
        } else {
            assert!(v.is_none(), "did not expect violation for '{:?}'", value);
        }
    }

    /// Every finding one `Content-Disposition` value draws.
    fn all_disposition(value: &str) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-disposition", value)]);
        crate::test_helpers::run_rule_all(
            &ContentDispositionParameterValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_disposition_parameter_valid",
            ]),
        )
    }

    /// **Every defective parameter of one value is answered.**
    /// `content-disposition = disposition-type *( ";" disposition-parm )`
    /// writes them beside each other, so a value naming two badly is two
    /// things to correct and a walk that stopped at the first named one.
    #[test]
    fn every_defective_parameter_is_reported() {
        let found = all_disposition("attachment; a; filename=@bad@");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["parameter_equals_missing", "token_character_forbidden"],
            "{found:?}"
        );
        assert_ne!(found[0].message, found[1].message);
    }

    /// Three of them, so the count is a count and not the pair the fix was
    /// written against.
    #[test]
    fn three_defective_parameters_are_three_findings() {
        let found = all_disposition("attachment; a; b; filename=@bad@");
        assert_eq!(found.len(), 3, "{found:?}");
    }

    /// The other direction: a value carrying several well-formed parameters
    /// draws nothing at all.
    #[test]
    fn a_conforming_value_with_several_parameters_is_silent() {
        assert!(all_disposition("attachment; filename=\"a.txt\"; size=42").is_empty());
    }

    #[test]
    fn request_header_checked() {
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-disposition",
            "form-data; name=\"x\"; filename=example.png",
        )]);
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        assert!(v.is_none());
    }

    #[test]
    fn a_lone_octet_is_the_disposition_types() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.insert("content-disposition", HeaderValue::from_bytes(&[0xff])?);
        tx.response.as_mut().unwrap().headers = hm;

        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        // A lone octet is a disposition type with no parameters after it, and
        // the type is `content_disposition_token_valid`'s. This rule reads the
        // line as written and finds no `disposition-parm` to judge.
        assert!(v.is_none(), "{v:?}");
        Ok(())
    }

    /// A line holding one Latin-1 octet is read, and the octet is judged by
    /// the production it stands in. Inside a quoted `filename` it is
    /// `obs-text` and conforms (RFC 6266 § 4.3); in a `token` or an
    /// `ext-value` it is refused and named as the octet; and beside a legal
    /// one, another parameter's defect is still found. The line used to be
    /// skipped whole the moment `to_str` refused it.
    #[rstest]
    #[case(b"attachment; filename=\"caf\xe9.txt\"", None, None)]
    #[case(
        b"attachment; filename=caf\xe9.txt",
        Some("token_character_forbidden"),
        Some("0xE9")
    )]
    #[case(
        b"attachment; filename*=UTF-8''caf\xe9.txt",
        Some("ext_value_malformed"),
        Some("0xE9")
    )]
    #[case(
        b"attachment; filename=\"caf\xe9.txt\"; size=big",
        Some("content_disposition_size_invalid"),
        None
    )]
    // %xA0 and %x85 are judged where %xE9 is. Read as U+00A0 and U+0085, both
    // were taken by `str::trim`, and what was left beside them conformed.
    #[case(
        b"attachment;\xa0 filename=\"a.txt\"",
        Some("token_character_forbidden"),
        Some("0xA0")
    )]
    #[case(
        b"attachment; filename=\"a.txt\"\xa0",
        Some("quoted_string_trailing_character_forbidden"),
        None
    )]
    #[case(
        b"attachment; filename*=UTF-8''a.txt\x85",
        Some("ext_value_malformed"),
        Some("0x85")
    )]
    #[case(
        b"inline; filename=\"a.pdf\"; size=10\xa0",
        Some("content_disposition_size_invalid"),
        None
    )]
    #[case(
        b"inline; size=\"10\xa0\"",
        Some("content_disposition_size_invalid"),
        None
    )]
    fn a_latin1_octet_is_judged_where_it_stands(
        #[case] value: &[u8],
        #[case] id: Option<&str>,
        #[case] named: Option<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("content-disposition", value)]);
        let found = crate::test_helpers::run_rule(
            &ContentDispositionParameterValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_disposition_parameter_valid",
            ]),
        );
        assert_eq!(
            found.as_ref().map(|v| v.violation.as_str()),
            id,
            "{found:?}"
        );
        if let (Some(v), Some(named)) = (&found, named) {
            assert!(v.message.contains(named), "{}", v.message);
        }
    }

    #[test]
    fn needs_no_response() {
        let rule = ContentDispositionParameterValid;
        assert!(!rule.needs_response());
    }

    #[test]
    fn generic_param_unterminated_quoted_reports_violation() {
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-disposition",
            "attachment; param=\"unterminated",
        )]);
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        assert!(v.is_some());
    }

    #[test]
    fn size_quoted_non_numeric_reports_violation() {
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-disposition",
            "attachment; size=\"12a\"",
        )]);
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        assert!(v.is_some());
    }

    #[test]
    fn a_lone_octet_in_a_request_is_the_disposition_types() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.insert("content-disposition", HeaderValue::from_bytes(&[0xff])?);
        tx.request.headers = hm;

        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        // A lone octet is a disposition type with no parameters after it, and
        // the type is `content_disposition_token_valid`'s. This rule reads the
        // line as written and finds no `disposition-parm` to judge.
        assert!(v.is_none(), "{v:?}");
        Ok(())
    }

    #[test]
    fn multiple_content_disposition_fields_are_checked() {
        use hyper::header::HeaderValue;
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.append(
            "content-disposition",
            HeaderValue::from_static("attachment; filename=example.txt"),
        );
        hm.append(
            "content-disposition",
            HeaderValue::from_static("attachment; badparam"),
        );
        tx.response.as_mut().unwrap().headers = hm;

        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        assert!(v.is_some());
    }

    /// `*( ";" disposition-parm )` owes a parameter after every semicolon,
    /// so an empty place is the one finding, however many the line has, and
    /// a semicolon inside a quoted value is no delimiter at all.
    #[rstest]
    #[case::trailing("attachment;", true)]
    #[case::trailing_with_ows("attachment; ", true)]
    #[case::doubled("attachment;; filename=a.txt", true)]
    #[case::spaced("attachment; ; filename=a", true)]
    #[case::after_a_parameter("attachment; filename=a.txt;", true)]
    #[case::twice("attachment;; filename=a.txt;", true)]
    #[case::inside_a_quoted_value("attachment; filename=\"a;;b.txt\"", false)]
    #[case::one_parameter("attachment; filename=a.txt", false)]
    #[case::no_parameter("attachment", false)]
    fn a_semicolon_owes_a_parameter(#[case] value: &str, #[case] reported: bool) {
        let found = all_disposition(value);
        let empty: Vec<_> = found
            .iter()
            .filter(|v| v.violation == "content_disposition_parameter_empty")
            .collect();
        assert_eq!(empty.len(), usize::from(reported), "{value}: {found:?}");
        assert_eq!(
            found.len(),
            empty.len(),
            "{value}: nothing else is wrong: {found:?}"
        );
        if let Some(v) = empty.first() {
            assert!(v.message.contains(value.trim_end()), "{}", v.message);
        }
    }

    #[test]
    fn filename_star_empty_value_allowed() {
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-disposition",
            "attachment; filename*=UTF-8''",
        )]);
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        assert!(v.is_none());
    }

    #[test]
    fn generic_param_escaped_quote_in_quoted_string_is_valid() {
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-disposition",
            "attachment; title=\"a\\\"b\"",
        )]);
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        assert!(v.is_none());
    }

    #[test]
    fn filename_star_invalid_message_contains_reason() {
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-disposition",
            "attachment; filename*=UTF-8''%zz",
        )]);
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
        .unwrap();
        assert!(v.message.contains("filename* extended value invalid"));
    }

    #[test]
    fn extended_param_invalid_message_contains_reason() {
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-disposition",
            "attachment; title*=UTF-8''hello@world",
        )]);
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
        .unwrap();
        assert!(v.message.contains("extended parameter 'title*' invalid"));
    }

    #[test]
    fn size_quoted_invalid_quoted_string_reports_violation() {
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-disposition",
            "attachment; size=\"unterminated",
        )]);
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        assert!(v.is_some());
    }

    #[test]
    fn request_header_violation_is_reported() {
        let rule = ContentDispositionParameterValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-disposition",
            "form-data; filename=bad@name",
        )]);
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_disposition_parameter_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        );
        assert!(v.is_some());
    }
}
