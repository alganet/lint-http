// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::{combined_field_value_as_written, first_line_left_open, trim_ows};
use crate::helpers::list::{split_commas_respecting_quotes, split_semicolons_respecting_quotes};
use crate::helpers::quoted_string::{unescape_quoted_string, QuotedStringDefect};
use crate::helpers::shown::shown_in_finding;
use crate::helpers::token::find_invalid_token_char;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::{
    quoted_string_defect, QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    QUOTED_STRING_DELIMITER_MISSING, QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN, RFC_9110_5_6_4,
};
use crate::violations::sec_websocket_extensions::{
    RFC_2616_2_1, RFC_6455_9_1, SEC_WEBSOCKET_EXTENSIONS_EMPTY,
    SEC_WEBSOCKET_EXTENSIONS_PARAMETER_MISSING, SEC_WEBSOCKET_EXTENSIONS_PARAMETER_VALUE_EMPTY,
};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct SecWebsocketExtensionsSyntax;

/// Ten defs over three subjects, and this field's own list construct is
/// deliberately not borrowed from any of them.
///
/// `extension-token = registered-token = token` and `extension-param = token [
/// "=" (token | quoted-string) ]`, so the name, the parameter name and an
/// unquoted parameter value are all `token` — and § 9.1 goes further than most
/// fields do, requiring the value *after* `quoted-string` unescaping to conform
/// to `token` as well. That is the same id at five positions of one member.
///
/// **The `1#extension` floor and the null element are not the list subject's,
/// and the reason is which document writes the construct.** This grammar's
/// `#rule` is RFC 2616's, which *permits* null elements and requires one
/// non-null; RFC 9110's forbids them outright. `list_member_empty` reports a
/// sender's MUST NOT that does not apply here, so a field allowing what it
/// forbids must not borrow it — and the floor, though it says the same thing,
/// is stated by a different document for a different construct.
///
/// Neither is the parameter that is nothing at all — a `;` with nothing after
/// it — nor the `=` with nothing after it: the production is § 9.1's own and
/// not § 5.6.6's `parameters`, which brackets its parameter and requires its
/// value. Those three are the
/// [`sec_websocket_extensions`](crate::violations::sec_websocket_extensions)
/// subject, and they rank above the seven borrowed ones because § 9.1 says
/// what a recipient does with a value that does not conform.
static DECLARED: &[&ViolationDef] = &[
    &TOKEN_EMPTY,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    &SEC_WEBSOCKET_EXTENSIONS_EMPTY,
    &SEC_WEBSOCKET_EXTENSIONS_PARAMETER_MISSING,
    &SEC_WEBSOCKET_EXTENSIONS_PARAMETER_VALUE_EMPTY,
];

/// One finding from the reading, and the defect it reports as where the
/// catalogue names that defect.
///
/// The shape `expect_header_valid` settled — a judge that is half converted
/// carries an `Option` here — is not this rule's any more: what RFC 2616's
/// notation owns became a subject of its own, so every arm names an entry.
struct Defect {
    def: &'static ViolationDef,
    message: String,
}

impl Defect {
    /// A defect the catalogue names.
    fn named(def: &'static ViolationDef, message: String) -> Self {
        Self { def, message }
    }

    /// The same defect with its message read from further out — the direction
    /// and the field's name.
    fn in_context(self, context: impl FnOnce(String) -> String) -> Self {
        Self {
            def: self.def,
            message: context(self.message),
        }
    }
}

/// Why one `extension` derives from no production.
///
/// The member arrives already cut from the list and trimmed of the whitespace
/// RFC 2616's implied `*LWS` rule permits around the comma. Its parts are read
/// in the order § 9.1 prints them, so the octet that stopped each is reported
/// against the part it interrupted.
///
/// **The parameter walk is written here rather than shared, and the reason is
/// the notation.** `helpers::headers::parameters` reads RFC 9110 § 5.6.6's
/// `parameters`, whose Note forbids whitespace beside the `=` and whose
/// `parameter` requires a value. This grammar is RFC 2616's: the value is
/// optional (`token [ "=" (token | quoted-string) ]`), and implied `*LWS`
/// *permits* whitespace between any two adjacent words and between a word and a
/// separator — the exact axis `BWS` has been the tell for, answered the other
/// way. Second field in this tree whose parameters come out of a 1997 document,
/// after `Keep-Alive`.
///
/// cite(RFC 6455 § 9.1, label: Sec-WebSocket-Extensions grammar): "Sec-WebSocket-Extensions = extension-list extension-list = 1#extension extension = extension-token *( ";" extension-param ) extension-token = registered-token registered-token = token extension-param = token [ "=" (token | quoted-string) ]"
/// cite(RFC 2616 § 2.1): "Except where noted otherwise, linear white space (LWS) can be included between any two adjacent words (token or quoted-string), and between adjacent words and separators, without changing the interpretation of a field."
fn extension_defect(member: &str) -> Vec<Defect> {
    let mut parts = split_semicolons_respecting_quotes(member).into_iter();
    let token = parts.next().unwrap_or("");

    // `extension-token` is `registered-token`, which is `token`. RFC 2616's
    // `token` and RFC 9110's derive the same character set -- 2616 subtracts its
    // separators and CTLs from CHAR, and what is left is `tchar` -- so the
    // shared reader answers this, and only the *notation* around it differs.
    //
    // cite(RFC 6455 § 9.1): "Any extension-token used MUST be a registered token (see Section 11.4)."
    if token.is_empty() {
        return vec![Defect::named(
            &TOKEN_EMPTY,
            format!(
                "member '{}' names no extension: an extension is an extension-token, which is a \
                 token of at least one character, optionally followed by \";\"-separated \
                 parameters",
                shown_in_finding(member)
            ),
        )];
    }
    if let Some(c) = find_invalid_token_char(token) {
        return vec![Defect::named(
            token_character(c),
            format!(
                "member '{}' has an extension-token holding '{}'; an extension-token is a token",
                shown_in_finding(member),
                c.escape_debug()
            ),
        )];
    }

    // `*( ";" extension-param )` is a repetition, so an extension naming three
    // parameters badly is three corrections. Each finding names the parameter it
    // is about as well as the member, because two of them on one member would
    // otherwise be one sentence written twice.
    let mut found = Vec::new();
    let mut saw_an_empty_parameter = false;
    for param in parts {
        // The `*( ";" extension-param )` group repeats a *parameter*, and no
        // sentence of this grammar makes one of them null. RFC 2616's
        // null-element permission is the `#rule`'s, and the `#rule` here is the
        // comma-separated list of extensions above.
        //
        // Stated once per member: the sentence is about the member, so a member
        // written with three gaps would otherwise carry three copies of it.
        if param.is_empty() {
            saw_an_empty_parameter = true;
            continue;
        }
        let shown_param = shown_in_finding(param);

        // The `=` is optional, and where it is absent the parameter is a bare
        // token -- which is what `permessage-deflate`'s `client_no_context_takeover`
        // is. Splitting on the first one is the production's own reading: a
        // second `=` is inside the value, where a `token` does not admit it and
        // a `quoted-string` does.
        let (name, value) = match param.split_once('=') {
            Some((name, value)) => (trim_ows(name), Some(trim_ows(value))),
            None => (param, None),
        };

        if name.is_empty() {
            found.push(Defect::named(
                &TOKEN_EMPTY,
                format!(
                    "member '{}' has a parameter '{}' with no name before its \"=\"; an \
                     extension-param begins with a token",
                    shown_in_finding(member),
                    shown_param
                ),
            ));
            continue;
        }
        if let Some(c) = find_invalid_token_char(name) {
            found.push(Defect::named(
                token_character(c),
                format!(
                    "member '{}' has a parameter '{}' whose name holds '{}'; a parameter name \
                     is a token",
                    shown_in_finding(member),
                    shown_param,
                    c.escape_debug()
                ),
            ));
            continue;
        }

        let Some(value) = value else {
            continue;
        };

        // The alternation, and the arm is chosen by the first octet: a value
        // opening with DQUOTE is being written as a `quoted-string` and is
        // measured as one, so `="a` is an unterminated quoted-string rather than
        // a token holding a DQUOTE.
        if value.starts_with('"') {
            // `unescape_quoted_string` answers both halves in one pass -- the
            // value is a well-formed `quoted-string`, and what it unescapes to
            // -- so an unterminated one and an unquotable octet arrive as the
            // same `Err` and are worded apart by what the caller knows: this
            // arm was entered because the value opened with a DQUOTE.
            //
            // The trailing comment of the production is a requirement about the
            // *unescaped* value, so the check runs after unescaping and not on
            // the octets as written: `"a\\b"` unescapes to `a\b`, whose
            // backslash no token admits.
            //
            // cite(RFC 6455 § 9.1, label: quoted-string parameter note): ";When using the quoted-string syntax variant, the value ;after quoted-string unescaping MUST conform to the ;'token' ABNF."
            let unescaped = match unescape_quoted_string(value) {
                Ok(unescaped) => unescaped,
                Err(QuotedStringDefect::NotQuoted) => {
                    found.push(Defect::named(
                        &QUOTED_STRING_DELIMITER_MISSING,
                        format!(
                            "member '{}' has a parameter '{}' whose value opens with a \
                             quotation mark that never closes",
                            shown_in_finding(member),
                            shown_param
                        ),
                    ));
                    continue;
                }
                Err(defect) => {
                    let rendered = defect.message(value);
                    found.push(Defect::named(
                        quoted_string_defect(defect),
                        format!(
                            "member '{}' has a parameter '{}' whose quoted-string value is \
                             malformed: {rendered}",
                            shown_in_finding(member),
                            shown_param
                        ),
                    ));
                    continue;
                }
            };
            if unescaped.is_empty() {
                found.push(Defect::named(
                    &TOKEN_EMPTY,
                    format!(
                        "member '{}' has a parameter '{}' whose quoted-string value unescapes \
                         to nothing, and the value after unescaping must conform to the token \
                         ABNF, which is at least one character",
                        shown_in_finding(member),
                        shown_param
                    ),
                ));
                continue;
            }
            if let Some(c) = find_invalid_token_char(&unescaped) {
                found.push(Defect::named(
                    token_character(c),
                    format!(
                        "member '{}' has a parameter '{}' whose quoted-string value unescapes \
                         to '{}', holding '{}'; the value after unescaping must conform to the \
                         token ABNF",
                        shown_in_finding(member),
                        shown_param,
                        shown_in_finding(&unescaped),
                        c.escape_debug()
                    ),
                ));
                continue;
            }
            continue;
        }

        if value.is_empty() {
            // The alternation's empty value, which the catalogue declines: six
            // fields settled that verdict four different ways and two of them
            // tolerate it outright.
            found.push(Defect::named(
                &SEC_WEBSOCKET_EXTENSIONS_PARAMETER_VALUE_EMPTY,
                format!(
                    "member '{}' has a parameter '{}' whose \"=\" is followed by no value; the \
                     alternation is a token or a quoted-string, and neither derives the empty \
                     string",
                    shown_in_finding(member),
                    shown_param
                ),
            ));
            continue;
        }
        if let Some(c) = find_invalid_token_char(value) {
            found.push(Defect::named(
                token_character(c),
                format!(
                    "member '{}' has a parameter '{}' whose value holds '{}'; an unquoted value \
                     is a token",
                    shown_in_finding(member),
                    shown_param,
                    c.escape_debug()
                ),
            ));
            continue;
        }
    }

    if saw_an_empty_parameter {
        found.push(Defect::named(
            &SEC_WEBSOCKET_EXTENSIONS_PARAMETER_MISSING,
            format!(
                "member '{}' has an empty parameter: every \";\" in an extension is followed \
                 by an extension-param, which begins with a token",
                shown_in_finding(member)
            ),
        ));
    }

    found
}

impl SecWebsocketExtensionsSyntax {
    /// One field section's `Sec-WebSocket-Extensions`, measured against the
    /// grammar § 9.1 prints.
    ///
    /// Read as the sender wrote it, one `char` per octet: `to_str` would turn a
    /// value carrying `obs-text` into a message with no such field, and
    /// `obs-text` is exactly what neither `token` nor RFC 2616's `qdtext`
    /// admits here.
    ///
    /// **The list is RFC 2616's `#rule`, and that is not RFC 9110's.** Null
    /// elements are *allowed* — `foo,,bar` is two extensions and conforms —
    /// where § 5.6.1.1 makes an empty member a sender's MUST NOT for every
    /// field this catalogue otherwise reads. What `1#` does require is one
    /// non-null element, so a value that is only commas and whitespace is the
    /// finding instead. **Reading this field from RFC 9110's list rules would
    /// report a conforming value and pass a malformed one**, in that order.
    ///
    /// cite(RFC 6455 § 9.1): "Note that this section is using ABNF syntax/rules from [RFC2616], including the "implied *LWS rule"."
    /// cite(RFC 2616 § 2.1): "Wherever this construct is used, null elements are allowed, but do not contribute to the count of elements present."
    /// cite(RFC 2616 § 2.1): "Therefore, where at least one element is required, at least one non-null element MUST be present."
    fn defect(headers: &hyper::HeaderMap, direction: &str) -> Vec<Defect> {
        let Some(value) = combined_field_value_as_written(headers, "sec-websocket-extensions")
        else {
            return Vec::new();
        };

        // Asked before the split, because a quote that never closes makes every
        // separator after it data: the member list this walk would judge is not
        // the list the sender wrote, and a finding about a member it invented
        // would name the wrong octet.
        // Asked of each line: the join closes one line's open quote on the next
        // line's, and quotes a value neither line carries.
        if let Some(open) = first_line_left_open(headers, "sec-websocket-extensions") {
            return vec![Defect::named(
                &QUOTED_STRING_DELIMITER_MISSING,
                format!(
                    "{direction} Sec-WebSocket-Extensions has a quotation mark that never closes: \
                     '{}'",
                    shown_in_finding(&open)
                ),
            )];
        }

        let members = split_commas_respecting_quotes(&value);

        // cite(RFC 6455 § 9.1): "If a value is received by either the client or the server during negotiation that does not conform to the ABNF below, the recipient of such malformed data MUST immediately _Fail the WebSocket Connection_."
        if members.iter().all(|m| m.is_empty()) {
            // Not `list_member_missing`: that def carries RFC 9110 § 5.6.1.2's
            // worked example, and the construct here is RFC 2616's, which
            // permits the null elements RFC 9110 forbids. Same words, different
            // document, different list.
            return vec![Defect::named(
                &SEC_WEBSOCKET_EXTENSIONS_EMPTY,
                format!(
                    "{direction} Sec-WebSocket-Extensions names no extension: '{}'. The field is \
                     `1#extension`, and RFC 2616's list construct — the one this grammar uses — \
                     allows null elements but requires at least one that is not",
                    shown_in_finding(&value)
                ),
            )];
        }

        // `1#extension` is a list, and each extension a client offers is a
        // separate thing it offered: one that is malformed does not make the
        // next one readable, nor stop it being wrong.
        let mut out = Vec::new();
        for member in members {
            // The null element the `#rule` permits, and the one place this field
            // is more permissive than every other list in this catalogue.
            if member.is_empty() {
                continue;
            }
            for defect in extension_defect(member) {
                out.push(defect.in_context(|message| {
                    format!("{direction} Sec-WebSocket-Extensions {message}")
                }));
            }
        }

        out
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
///
/// Two of them are not written here: the field's section and the notation it
/// imports are what the
/// [`sec_websocket_extensions`](crate::violations::sec_websocket_extensions)
/// entries enforce, so they live beside those entries and are imported back.
const RFC_6455_11_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6455",
    section: Some("11.4"),
    url: "https://www.rfc-editor.org/rfc/rfc6455.html#section-11.4",
    note: "WebSocket Extension Name Registry — First Come First Served, which is why \
           no extension-token is compared against a list here",
};

impl RuleMeta for SecWebsocketExtensionsSyntax {
    fn id(&self) -> &'static str {
        "sec_websocket_extensions_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Parses `Sec-WebSocket-Extensions` — a request's and a response's — against the grammar RFC 6455 §9.1 prints: `extension-list = 1#extension`, `extension = extension-token *( \";\" extension-param )`, `extension-token = registered-token = token`, and `extension-param = token [ \"=\" (token | quoted-string) ]`. §9.1 is also what makes a malformed value a finding rather than a note: *If a value is received by either the client or the server during negotiation that does not conform to the ABNF below, the recipient of such malformed data MUST immediately _Fail the WebSocket Connection_.*\n\n**The notation is RFC 2616's, and that changes two answers.** §9.1 says so in as many words — *this section is using ABNF syntax/rules from [RFC2616], including the \"implied *LWS rule\"* — and the current specification naming the obsolete one is what makes citing it right rather than stale.\n\n- **Null list elements are allowed.** RFC 2616 §2.1: *Wherever this construct is used, null elements are allowed, but do not contribute to the count of elements present.* So `foo,,bar` is two extensions and conforms — where RFC 9110 §5.6.1.1 makes an empty member a sender's MUST NOT for every other list-based field in this catalogue. What `1#` does require is that *at least one non-null element MUST be present*, so a value that is nothing but commas and whitespace is the finding instead. Reading this field from RFC 9110's list rules would report a conforming value and pass a malformed one, in that order.\n- **Whitespace may sit beside the delimiters.** Implied `*LWS` puts it *between any two adjacent words … and between adjacent words and separators*, so `permessage-deflate ; client_max_window_bits = 15` conforms. RFC 9110 §5.6.6's Note forbids exactly that around a parameter's `=`, which is why this rule writes its own parameter walk instead of calling the shared one — the same reasoning as `Keep-Alive`, the other field in this tree whose parameters come out of a 1997 document, reached in the opposite direction.\n\n**What a member is measured for.** Its `extension-token` is a token of at least one character; each `;` is followed by a parameter whose name is a token; a parameter's value is optional, and when present is a token or a quoted-string. A quoted-string value carries the production's own trailing requirement — *When using the quoted-string syntax variant, the value after quoted-string unescaping MUST conform to the 'token' ABNF* — so `x=\"a b\"` is reported for the space it unescapes to, and `x=\"\"` for unescaping to nothing.\n\n**Not reported: whether the extension-token is registered.** §9.1 says *Any extension-token used MUST be a registered token (see Section 11.4)*, and §11.4's policy is First Come First Served — a name registered tomorrow conforms today, so an allowlist would report senders for the registry's latency and a config key would ask an operator to maintain one. Nor is *The parameters supplied with any given extension MUST be defined for that extension* enforced: which parameters `permessage-deflate` defines is RFC 7692's question, and answering it here would mean this rule reading that document for this one.\n\n**Not reported: whether the response's extensions were offered.** That comparison is `websocket_handshake_valid`'s, which needs both halves of one exchange; this rule measures each field section on its own. The value also decides `websocket_frame_rsv_bits`'s verdicts, since a `101` accepting an extension is what licenses a non-zero reserved bit — which is a reason to measure this field, not a claim that the frame rule reads it twice.\n\nScope: this rule reads header sections — a request's and a response's — and each finding names which. Where the field appears on several lines in one section they are one value (§5.2), which §9.1 states for this field by name and demonstrates with a worked example. A value carrying an octet outside US-ASCII is measured rather than skipped: it reaches the production that excludes it and is reported there. The member split is quote-aware, because a `quoted-string` parameter value may hold a comma; a value whose quoting never closes is reported as that, before any member is judged, since every separator after an unclosed quote is data."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_6455_9_1,
            RFC_2616_2_1,
            RFC_6455_11_4,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The field is the client's offer in a request and the server's
    /// selection in a response**, and the same production reads both. The party
    /// travels with the judgement, since the one reporting site cannot tell
    /// afterwards which call answered.
    ///
    /// Both directions carry the field and both are measured against the same
    /// production: § 9.1 gives the client's offer and the server's answer one
    /// grammar, and its malformed-value MUST names *"either the client or the
    /// server"*.
    fn party(&self) -> crate::rules::RuleParty {
        // cite(RFC 6455 § 9.1): "A client requests extensions by including a |Sec-WebSocket-Extensions| header field, which follows the normal rules for HTTP header fields (see [RFC2616], Section 4.2) and the value of the header field is defined by the following ABNF [RFC2616]."
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("§9.1's own worked example, on the two lines it prints it as"),
                snippet: "GET /chat HTTP/1.1\nHost: example.com\nSec-WebSocket-Extensions: foo\nSec-WebSocket-Extensions: bar; baz=2",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("Implied *LWS: whitespace beside the separators changes nothing"),
                snippet: "GET /chat HTTP/1.1\nHost: example.com\nSec-WebSocket-Extensions: permessage-deflate ; client_max_window_bits = 15",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("A null element — RFC 2616's list construct allows it"),
                snippet: "GET /chat HTTP/1.1\nHost: example.com\nSec-WebSocket-Extensions: foo,,bar",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("`1#extension` needs one element that is not null"),
                snippet: "GET /chat HTTP/1.1\nHost: example.com\nSec-WebSocket-Extensions: ,",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("`/` is a separator, so the extension-token is not a token"),
                snippet: "GET /chat HTTP/1.1\nHost: example.com\nSec-WebSocket-Extensions: foo/bar",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("The value after unescaping must conform to the token ABNF"),
                snippet: "GET /chat HTTP/1.1\nHost: example.com\nSec-WebSocket-Extensions: foo; bar=\"a b\"",
            },
        ]
    }
}

impl Rule for SecWebsocketExtensionsSyntax {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section read on its own. § 9.1 addresses the malformed value to
        // whichever peer received it, so the offer and the acceptance are two
        // values judged on their own terms.
        let mut out = Vec::new();
        for defect in Self::defect(&tx.request.headers, "Request") {
            out.push(ctx.by_client().report_with(defect.def, defect.message));
        }
        if let Some(resp) = &tx.response {
            for defect in Self::defect(&resp.headers, "Response") {
                out.push(ctx.by_server().report_with(defect.def, defect.message));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &SecWebsocketExtensionsSyntax;

#[cfg(test)]
mod tests {
    use super::*;

    use hyper::header::HeaderValue;
    use rstest::rstest;

    #[derive(Clone, Copy, Debug)]
    enum Section {
        Request,
        Response,
    }

    /// Every fixture is built here, from raw octets and from a list of lines:
    /// §9.1 prints its own example as two field lines that are one list, and a
    /// value carrying `obs-text` is not a string a Rust source file can stand
    /// in for.
    /// One `token` at five positions of one member, and the list construct
    /// that is not the list subject's.
    ///
    /// `extension-token`, a parameter name, an unquoted parameter value and —
    /// uniquely in this tree — the value a `quoted-string` unescapes *to* are
    /// all measured against the same production, because § 9.1 says the
    /// unescaped value must conform to `token` in as many words. The
    /// `quoted-string` itself reports the shared ids too.
    ///
    /// What is not borrowed is asserted here as well: this field's `#rule` is
    /// RFC 2616's, which permits the null elements RFC 9110's forbids, so
    /// neither list id may be taken however alike the sentences read — the
    /// floor is this subject's own entry instead.
    #[test]
    fn the_token_is_the_same_token_at_five_positions() {
        let id = |line: &[u8]| {
            extensions(Section::Request, &[line])
                .expect("a finding")
                .violation
        };

        assert_eq!(id(b"perm@essage-deflate"), "token_character_forbidden");
        assert_eq!(id(b"x;na@me=1"), "token_character_forbidden");
        assert_eq!(id(b"x;name=va@lue"), "token_character_forbidden");
        // The one § 9.1 adds: the value *after* unescaping is a token too.
        assert_eq!(id(br#"x;name="va@lue""#), "token_character_forbidden");
        assert_eq!(id(b";name=1"), "token_empty");
        assert_eq!(id(br#"x;name="a"#), "quoted_string_delimiter_missing");

        // RFC 2616's list construct, which permits what RFC 9110's forbids:
        // the floor is the field's, not the list subject's.
        assert_eq!(id(b","), "sec_websocket_extensions_empty");
        assert_eq!(id(b"x;"), "sec_websocket_extensions_parameter_missing");
        assert_eq!(
            id(b"x;name="),
            "sec_websocket_extensions_parameter_value_empty"
        );
    }

    fn extensions_all(section: Section, lines: &[&[u8]]) -> Vec<Violation> {
        let rule = SecWebsocketExtensionsSyntax;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(101, &[]);
        let mut hm = hyper::HeaderMap::new();
        for line in lines {
            hm.append(
                hyper::header::HeaderName::from_static("sec-websocket-extensions"),
                HeaderValue::from_bytes(line).expect("field value"),
            );
        }
        match section {
            Section::Request => tx.request.headers = hm,
            Section::Response => tx.response.as_mut().expect("response").headers = hm,
        }
        crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// The cases below are values stating one defect, and this says so rather
    /// than taking the first of however many were reported: a fixture that
    /// silently drops a second finding cannot see this walk regress.
    fn extensions(section: Section, lines: &[&[u8]]) -> Option<Violation> {
        let mut found = extensions_all(section, lines);
        assert!(
            found.len() <= 1,
            "this fixture is for values stating one defect; got {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        found.pop()
    }

    #[rstest]
    #[case("foo")]
    #[case("permessage-deflate")]
    #[case("foo, bar; baz=2")]
    #[case("permessage-deflate; client_no_context_takeover")]
    #[case("permessage-deflate ; client_max_window_bits = 15")]
    #[case("foo; bar=\"baz\"")]
    // The null elements RFC 2616's `#rule` allows, in the three places they go.
    #[case("foo,,bar")]
    #[case(",foo")]
    #[case("foo,")]
    #[case("foo, , bar")]
    fn a_conforming_value_is_not_a_finding(
        #[case] value: &str,
        #[values(Section::Request, Section::Response)] section: Section,
    ) {
        let v = extensions(section, &[value.as_bytes()]);
        assert!(v.is_none(), "{value:?}: {v:?}");
    }

    /// §9.1's own worked example, in both spellings it says are equivalent.
    #[test]
    fn the_sections_own_example_is_one_list_however_many_lines_carry_it() {
        assert!(extensions(Section::Request, &[b"foo" as &[u8], b"bar; baz=2"]).is_none());
        assert!(extensions(Section::Request, &[b"foo, bar; baz=2"]).is_none());
    }

    /// `1#extension` requires one element that is not null, and that is the one
    /// thing RFC 2616's list construct is stricter about than it looks.
    #[rstest]
    #[case(b"")]
    #[case(b",")]
    #[case(b" , ")]
    #[case(b",,,")]
    fn a_list_of_only_null_elements_names_no_extension(
        #[case] value: &[u8],
        #[values(Section::Request, Section::Response)] section: Section,
    ) {
        let v = extensions(section, &[value]).expect("violation");
        assert!(v.message.contains("names no extension"), "{}", v.message);
    }

    #[rstest]
    #[case(b"foo/bar", "extension-token holding '/'")]
    #[case(b"foo bar", "extension-token holding ' '")]
    #[case(b"fo\xe9o", "extension-token holding")]
    #[case(b";foo", "names no extension")]
    #[case(b"foo;", "empty parameter")]
    #[case(b"foo; ;bar", "empty parameter")]
    #[case(b"foo; =2", "no name before")]
    #[case(b"foo; ba/r=2", "parameter 'ba/r=2' whose name holds '/'")]
    #[case(b"foo; bar=", "followed by no value")]
    #[case(b"foo; bar=a/b", "parameter 'bar=a/b' whose value holds '/'")]
    #[case(b"foo; bar=\"a b\"", "unescapes to 'a b', holding ' '")]
    #[case(b"foo; bar=\"\"", "unescapes to nothing")]
    #[case(b"foo; bar=\"a", "never closes")]
    // Closed, and followed by something: the quote did close.
    #[case(
        b"foo; bar=\"10\"x",
        "'x' follows the DQUOTE that closes the quoted-string"
    )]
    fn a_member_deriving_from_no_extension_is_reported_against_the_part_that_stopped(
        #[case] value: &[u8],
        #[case] expected: &str,
    ) {
        let v = extensions(Section::Request, &[value]).expect("violation");
        assert!(v.message.contains(expected), "{}", v.message);
    }

    /// The quoted-string requirement is about the value *after* unescaping, so
    /// an escaped character that is a token character conforms and one that is
    /// not does not — which the octets as written cannot tell apart.
    /// Both delimiters are there, so the id is the one for what follows the
    /// second and the sentence does not say the quote never closed.
    #[test]
    fn a_quoted_value_closed_before_its_end_is_not_unclosed() {
        let v = extensions(
            Section::Response,
            &[b"permessage-deflate; client_max_window_bits=\"10\"x"],
        )
        .expect("violation");
        assert_eq!(v.violation, "quoted_string_trailing_character_forbidden");
        assert!(!v.message.contains("never closes"), "{}", v.message);
    }

    #[test]
    fn the_quoted_string_requirement_is_read_after_unescaping() {
        assert!(extensions(Section::Request, &[b"foo; bar=\"a\\bc\""]).is_none());
        let v = extensions(Section::Request, &[b"foo; bar=\"a\\\\c\""]).expect("violation");
        assert!(v.message.contains("unescapes to"), "{}", v.message);
    }

    /// A comma inside a quoted-string is data, so the split has to be
    /// quote-aware: read naively this is two members and the first is malformed.
    #[test]
    fn a_comma_inside_a_quoted_string_is_not_a_separator() {
        assert!(extensions(Section::Request, &[b"foo; bar=\"a\", baz"]).is_none());
    }

    /// And a quote that never closes is reported as that, before any member is
    /// judged: every separator after it is data, so the members a walk would
    /// find are not the ones the sender wrote.
    #[test]
    fn an_unbalanced_quote_is_reported_before_the_members_are_judged() {
        let v = extensions(Section::Request, &[b"foo; bar=\"a, baz"]).expect("violation");
        assert!(
            v.message.contains("quotation mark that never closes"),
            "{}",
            v.message
        );
    }

    /// The finding names the section it came from.
    #[rstest]
    #[case(Section::Request, "Request Sec-WebSocket-Extensions")]
    #[case(Section::Response, "Response Sec-WebSocket-Extensions")]
    fn the_finding_names_the_direction(#[case] section: Section, #[case] expected: &str) {
        let v = extensions(section, &[b"foo/bar"]).expect("violation");
        assert!(v.message.starts_with(expected), "{}", v.message);
    }

    #[test]
    fn a_message_with_no_such_field_is_not_measured() {
        assert!(extensions(Section::Request, &[]).is_none());
    }

    /// Every published snippet, run through the rule it is published on.
    #[test]
    fn published_examples_agree_with_the_rule() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = SecWebsocketExtensionsSyntax;
        for ex in rule.examples() {
            let lines: Vec<&[u8]> = ex
                .snippet
                .lines()
                .filter_map(|l| l.strip_prefix("Sec-WebSocket-Extensions:"))
                .map(|v| v.strip_prefix(' ').unwrap_or(v).as_bytes())
                .collect();
            assert!(
                !lines.is_empty(),
                "example carries no field: {}",
                ex.snippet
            );
            let v = extensions(Section::Request, &lines);
            match ex.compliance {
                Compliance::Compliant => assert!(v.is_none(), "{}: {v:?}", ex.snippet),
                Compliance::NonCompliant => assert!(v.is_some(), "{}", ex.snippet),
            }
        }
    }

    #[test]
    fn needs_no_response() {
        use crate::rules::Rule as _;
        assert!(!SecWebsocketExtensionsSyntax.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "sec_websocket_extensions_syntax");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// `Sec-WebSocket-Extensions = 1#extension`. Two extensions a client offers
    /// are two things it offered, and one being malformed neither makes the
    /// next readable nor stops it being wrong.
    #[test]
    fn a_value_offering_two_bad_extensions_answers_about_both() {
        let found = extensions_all(Section::Request, &[b"p@rmessage-deflate, x-foo;"]);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "token_character_forbidden",
                "sec_websocket_extensions_parameter_missing"
            ],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    /// The same masking one construct down: `*( ";" extension-param )` is a
    /// repetition, so a member naming two parameters badly names two things to
    /// fix — and each finding names the parameter as well as the member,
    /// because otherwise they are one sentence written twice.
    #[test]
    fn a_member_with_two_bad_parameters_answers_about_both() {
        let found = extensions_all(Section::Request, &[b"foo; ba/r=2; baz="]);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "token_character_forbidden",
                "sec_websocket_extensions_parameter_value_empty"
            ],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        assert!(
            found[0].message.contains("'ba/r=2'"),
            "{}",
            found[0].message
        );
        assert!(found[1].message.contains("'baz='"), "{}", found[1].message);
    }

    /// The empty parameter is the member's defect and not a parameter's, so a
    /// member written with three gaps states it once — while the parameters'
    /// own defects beside it are still counted per parameter.
    #[test]
    fn a_member_written_with_gaps_states_its_emptiness_once() {
        let found = extensions_all(Section::Request, &[b"foo; ; ; baz="]);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "sec_websocket_extensions_parameter_value_empty",
                "sec_websocket_extensions_parameter_missing"
            ],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }
}
