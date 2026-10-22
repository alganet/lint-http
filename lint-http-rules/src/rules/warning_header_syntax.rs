// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::authority::validate_host_and_optional_port;
use crate::helpers::headers::{list_values_as_written, trim_ows};
use crate::helpers::list::list_members_as_written;
use crate::helpers::quoted_string::{
    check_quoted_string, quoted_string_end, quoted_string_opened_late, unescape_quoted_string,
};
use crate::helpers::shown::{describe_char, shown_in_finding};
use crate::helpers::token::find_invalid_token_char;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::http_date::{
    outside_the_calendar, the_day_it_falls_on, HTTP_DATE_CALENDAR_INVALID,
};
use crate::violations::http_date::{
    HTTP_DATE_DAY_NAME_CONFLICTING, HTTP_DATE_EMPTY, HTTP_DATE_MALFORMED, HTTP_DATE_OBSOLETE,
    HTTP_DATE_WHITESPACE_FORBIDDEN, RFC_5322_3_3, RFC_9110_5_6_7,
};
use crate::violations::list::{
    LIST_MEMBER_EMPTY, LIST_MEMBER_MISSING, RFC_9110_5_6_1_1, RFC_9110_5_6_1_2,
};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN;
use crate::violations::quoted_string::{
    quoted_string_defect, QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    QUOTED_STRING_DELIMITER_MISSING, QUOTED_STRING_LEADING_CHARACTER_FORBIDDEN,
    QUOTED_STRING_QUOTE_ESCAPE_MISSING, RFC_9110_5_6_4,
};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::uri::{
    host_and_port, PERCENT_ENCODING_DIGITS_MISSING, PERCENT_ENCODING_MALFORMED, RFC_3986_2_1,
    RFC_3986_3_2_2, RFC_3986_3_2_3, URI_HOST_BRACKET_FORBIDDEN, URI_HOST_CHARACTER_FORBIDDEN,
    URI_HOST_CLOSING_BRACKET_MISSING, URI_HOST_IP_LITERAL_DELIMITER_MISSING,
    URI_HOST_IP_LITERAL_MALFORMED, URI_HOST_TRAILING_CHARACTER_FORBIDDEN,
    URI_PORT_CHARACTER_FORBIDDEN,
};
use crate::violations::warning::{
    RFC_7234_5_5, RFC_9111_5_5, WARNING_AGENT_MISSING, WARNING_CODE_MALFORMED,
    WARNING_MEMBER_MALFORMED, WARNING_OBSOLETE, WARNING_TEXT_MISSING,
};
use crate::violations::ViolationDef;

pub struct WarningHeaderSyntax;

/// What this rule reports out of the four productions a `warning-value` is
/// assembled from, and none of the four is `Warning`'s. The field is the last
/// thing in this catalogue defined by an obsoleted document, and its parts are
/// all borrowed: a `1#` list, a `quoted-string` around the `warn-text`, a
/// `uri-host` and port for the `warn-agent`, and an `HTTP-date` inside the
/// `warn-date`'s DQUOTEs.
///
/// **This is the rule that makes `http_date_whitespace_forbidden` reachable.**
/// A `warn-date` is the one timestamp in the tree with no field-line `OWS`
/// around it — its boundary is the DQUOTE — so padding inside the quotes is
/// inside the value, and the three rules that convert an `HTTP-date` off a
/// field line declare that def without being able to reach it.
///
/// **`warning-value` itself is the last four**, and they are the only entries
/// in the catalogue this rule is the sole reader of: the three digits of a
/// `warn-code`, a member that stops before its agent or before its text, and a
/// member whose parts do not go together the way the production writes them.
/// Those are RFC 7234 § 5.5's own and nobody else's, which is what a subject
/// with one declarer is for.
static DECLARED: &[&ViolationDef] = &[
    &WARNING_OBSOLETE,
    &WARNING_CODE_MALFORMED,
    &WARNING_AGENT_MISSING,
    &WARNING_TEXT_MISSING,
    &WARNING_MEMBER_MALFORMED,
    &LIST_MEMBER_EMPTY,
    &LIST_MEMBER_MISSING,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_STRING_LEADING_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &URI_HOST_CHARACTER_FORBIDDEN,
    &URI_HOST_CLOSING_BRACKET_MISSING,
    &URI_HOST_TRAILING_CHARACTER_FORBIDDEN,
    &URI_HOST_IP_LITERAL_DELIMITER_MISSING,
    &URI_HOST_IP_LITERAL_MALFORMED,
    &URI_HOST_BRACKET_FORBIDDEN,
    &PERCENT_ENCODING_DIGITS_MISSING,
    &PERCENT_ENCODING_MALFORMED,
    &URI_PORT_CHARACTER_FORBIDDEN,
    &HTTP_DATE_MALFORMED,
    &HTTP_DATE_OBSOLETE,
    &HTTP_DATE_WHITESPACE_FORBIDDEN,
    &HTTP_DATE_DAY_NAME_CONFLICTING,
    &HTTP_DATE_CALENDAR_INVALID,
    &HTTP_DATE_EMPTY,
    // Closure, not reach: a shared reader this rule calls can return the ids
    // below, and no value it reads arrives at them. Declared so an operator's
    // `[violations.<id>]` resolves against this rule rather than being dropped,
    // and so this list is not read as a claim about inputs. The narrowing:
    // QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN: both readers are handed a slice
    //   cut at quoted_string_end (warn-text as &after[..=text_end], warn-date
    //   likewise), and what follows each close is WARNING_MEMBER_MALFORMED's.
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
];

/// One finding from the reading, and the entry it reports as.
///
/// The same shape `expect_header_valid` settled — **without the `Option`
/// now**, since `warning-value`'s own structure has a subject and every arm of
/// the reading names an entry.
struct Defect {
    def: &'static ViolationDef,
    message: String,
}

impl Defect {
    /// A defect the catalogue names.
    fn named(def: &'static ViolationDef, message: String) -> Self {
        Self { def, message }
    }

    /// The same defect with its message read from further out — the member
    /// number, the direction — which is how this rule builds a sentence out of
    /// four nested readings.
    fn in_context(self, context: impl FnOnce(String) -> String) -> Self {
        Self {
            def: self.def,
            message: context(self.message),
        }
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2",
    note: "The sender MUST NOT behind every finding here: a value that derives from \
           none of §5.5's productions is a protocol element matching no ABNF rule",
};
const RFC_9110_7_6_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("7.6.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.3",
    note: "`pseudonym = token`, the second alternative of `warn-agent`. RFC 7234 \
           imported the name from RFC 7230 §5.7.1; this is where it lives now",
};
const RFC_9110_B_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("B.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#appendix-B.2",
    note: "Why `Via` and `Warning` no longer agree: RFC 9110 removed `uri-host` from \
           `received-by`, and RFC 7234's `warn-agent` — the same production — was \
           never touched, so a bracketed IPv6 literal is a finding there and not here",
};

impl RuleMeta for WarningHeaderSyntax {
    fn id(&self) -> &'static str {
        "warning_header_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Parses the `Warning` field of a request and of a response — every field line of one \
         section joined into the single list they are — against the grammar that defines it: \
         `Warning = 1#warning-value`, where \
         `warning-value = warn-code SP warn-agent SP warn-text [ SP warn-date ]`, \
         `warn-code = 3DIGIT`, `warn-agent = ( uri-host [ \":\" port ] ) / pseudonym`, \
         `warn-text = quoted-string` and `warn-date = DQUOTE HTTP-date DQUOTE`. \
         RFC 9110 §2.2 is what makes a value outside that grammar a finding.\
         \n\n\
         **The field is obsolete, and its presence is reported at `info`.** RFC 9111 §5.5 \
         obsoletes `Warning` and §8.1 registers it with the status `obsoleted`. §5.5 holds no \
         BCP 14 keyword — neither does §5.4, which deprecates `Pragma` one section earlier and \
         is reported — so the finding states what the specification did rather than a \
         requirement broken, which is what `Strength::Unstated` is for. It is raised on the \
         field's presence, once per direction, whatever the value derives from: a sender told \
         only that a `warn-text` wants DQUOTEs around it would repair a field it should instead \
         remove. What §5.5 does not carry is a grammar: the last document \
         to state one is RFC 7234 §5.5, which RFC 9111 obsoleted, so this rule names both \
         documents rather than pretending the current one still defines a syntax. The \
         leaf productions RFC 7234 imported from RFC 7230 and RFC 7231 are read from RFC 9110 \
         instead, where each of them survived under its own name: `token` and `quoted-string` \
         (§5.6.2, §5.6.4), `OWS` (§5.6.3), `pseudonym` (§7.6.3), `uri-host` and `port` (§4.1, \
         reaching RFC 3986 §3.2.2 and §3.2.3), and `HTTP-date` (§5.6.7).\
         \n\n\
         Four consequences of that grammar are worth stating.\
         \n\n\
         - **The separators are single spaces.** The production writes `SP` between the parts and \
         `OWS` nowhere inside a member, so `214 example.net  \"text\"` is not two spaces' worth of \
         slack — it is a member whose `warn-agent` is empty and whose `warn-text` begins with a \
         letter. `reg-name` is `*( unreserved / pct-encoded / sub-delims )`, so a `uri-host` of no \
         characters is one and an empty `warn-agent` between the two spaces is accepted rather \
         than reported.\
         \n\
         - **A `warn-agent` is a host and optional port, or a token.** `user@example.com`, `a^b`, \
         `{a}` and `[not-an-address]` derive from neither alternative and are reported; `a|b^c` \
         and `%zz` are `token`s and are not, because the second alternative does not have to agree \
         with the first about what a character means. Which alternative a value failing both is \
         reported against is decided by what it holds: a colon or an opening `[` commits it to the \
         host, the alternative that carries a port and an IP literal, and anything else is read as \
         the pseudonym — so `anderson/1.3.37` is a token holding `/`, as `Via` reads the same \
         octets, and `cache/a.example:80` is a host holding one. A \
         bracketed IPv6 literal *is* generated here, unlike in `Via`, whose identical \
         `( uri-host [ \":\" port ] ) / pseudonym` RFC 9110 §B.2 narrowed to a bare pseudonym; \
         RFC 7234's copy was never narrowed. A port is `*DIGIT` — no range and no minimum — so \
         `:0`, `:99999` and a colon with no digits after it are all syntax-conforming.\
         \n\
         - **A `warn-date` is an `HTTP-date`, and a sender may only write one of its three \
         formats.** RFC 9110 §5.6.7 requires IMF-fixdate, so the two obsolete formats are reported \
         as themselves rather than accepted or called \"not a date\". The DQUOTEs sit directly \
         against the date, so whitespace inside them is reported too: SP is `qdtext`, which makes \
         `\" Wed, 21 Oct 2015 07:28:00 GMT \"` a well-formed quoted-string holding something that \
         is not an `HTTP-date`.\
         \n\
         - **`1#` has a floor and `#` does not.** A `Warning` field value carrying no member at \
         all — an empty value, or one that is nothing but commas — is reported, because at least \
         one non-empty element is required (RFC 9110 §5.6.1.2 prints `\"\"`, `\",\"` and `\",   ,\"` \
         as the invalid values of exactly this construct). An empty member *between* two real ones \
         is a separate finding, RFC 9110 §5.6.1.1's sender MUST NOT, and a member a line writes \
         empty at its end is one of those: the lines of one section are one list. A line holding \
         nothing beside a full one is a list of no members, and the comma §5.2 puts between them \
         is the recipient's.\
         \n\n\
         **What this rule does not decide.**\
         \n\n\
         - **Which `warn-code` was used.** `warn-code = 3DIGIT` is the whole of the syntax. The \
         codes are an IANA registry with its own registration procedure, and RFC 7234 §5.5's own \
         list is seven of them, so an unregistered three-digit code is not a syntax finding.\
         \n\
         - **Whether a `1xx` code was allowed to be there.** §5.5 lets a cache generate one only \
         when validating a stored response, and requires a cache to delete it after validation — \
         both are statements about what the sender is and what it just did, and no captured \
         message says either.\
         \n\
         - **Whether a `1xx` code needed a `warn-date`.** §5.5's MUST applies when the message is \
         going \"to a recipient known to implement only HTTP/1.0\". A capture records the version \
         each message *arrived under*, which is its sender's conformance (RFC 9110 §2.5) — it \
         never records the recipient's, so the antecedent has no representation here.\
         \n\
         - **Whether a `warn-date` agrees with `Date`.** §5.5's requirement there is on a \
         recipient that uses, evaluates or displays the field, and it is to exclude the \
         warning-value; nothing in it makes the disagreement the sender's defect.\
         \n\
         - **Repeated codes, and where a field line sits.** §5.5 permits multiple warnings with \
         the same `warn-code` differing only in `warn-text`, so duplicates are not counted; and \
         its MUST to append new field lines after existing ones distinguishes fields this message \
         arrived with from fields its sender added, which a capture does not record.\
         \n\
         - **A `warn-agent` holding a comma.** `,` is a `sub-delim` and so a `reg-name` character, \
         and it is also the list's separator: nothing in the field value tells the two apart. The \
         separator wins here, which is what a list parser does, and the halves are then judged as \
         members."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_7234_5_5,
            RFC_9111_5_5,
            RFC_9110_2_2,
            RFC_9110_5_6_1_1,
            RFC_9110_5_6_1_2,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
            RFC_9110_5_6_7,
            RFC_9110_7_6_3,
            RFC_9110_B_2,
            RFC_3986_3_2_2,
            RFC_3986_3_2_3,
            RFC_3986_2_1,
            RFC_5322_3_3,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **`Warning` is generated by whichever peer or cache wants to add
    /// information to a message**, and this rule judges the request's field and
    /// then the response's. The party travels with the judgement, since the one
    /// reporting site cannot tell afterwards which call answered.
    ///
    /// The field is not a response field, and the sentence that says so says it
    /// while naming the exception: the *codes*, not the field, are what some
    /// caches-only requirements are about.
    /// cite(RFC 7234 § 5.5): "Warning header fields can in general be applied to any message, however some warn-codes are specific to caches and can only be applied to response messages."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "RFC 9111 §5.5 obsoletes the field, so a well-formed value is still reported",
                ),
                snippet: "HTTP/1.1 200 OK\nWarning: 110 - \"Response is stale\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "A warn-agent that is a uri-host and a port: the member derives, and the \
                     field is obsolete anyway",
                ),
                snippet: "HTTP/1.1 200 OK\nWarning: 214 example.com:80 \"Transformation applied\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "The exchange RFC 7234 §5.5 itself prints for the 1xx warn-date \
                     requirement, which RFC 9111 §5.5 obsoletes along with the field",
                ),
                snippet: "HTTP/1.1 200 OK\nDate: Sat, 25 Aug 2012 23:34:45 GMT\nWarning: 112 - \"network down\" \"Sat, 25 Aug 2012 23:34:45 GMT\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "A warn-agent of no characters, which `reg-name = *( ... )` generates: \
                     nothing here fails the grammar and the field is still obsolete",
                ),
                snippet: "HTTP/1.1 200 OK\nWarning: 214  \"Transformation applied\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A 1# list needs one non-empty member, and §5.6.1.2 prints this value as invalid"),
                snippet: "HTTP/1.1 200 OK\nWarning: ,",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A warn-code is three digits"),
                snippet: "HTTP/1.1 200 OK\nWarning: 21a host \"text\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A warn-text is a quoted-string"),
                snippet: "HTTP/1.1 200 OK\nWarning: 214 host text",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("\"@\" is the userinfo delimiter: no uri-host holds one, and it is not a tchar"),
                snippet: "HTTP/1.1 200 OK\nWarning: 214 user@example.com \"text\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A warn-date that is not an HTTP-date at all"),
                snippet: "HTTP/1.1 200 OK\nWarning: 214 host \"x\" \"not-a-date\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("An RFC 850 date parses, and §5.6.7 lets a sender generate only IMF-fixdate"),
                snippet: "HTTP/1.1 200 OK\nWarning: 214 host \"x\" \"Saturday, 25-Aug-12 23:34:45 GMT\"",
            },
        ]
    }
}

impl Rule for WarningHeaderSyntax {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section carries its own `Warning`, written by a different
        // sender, and a defect in one is no evidence about the other -- and
        // within a section each warning-value is a warning the sender raised on
        // its own terms.
        let mut out = Vec::new();
        if tx.request.headers.contains_key("warning") {
            out.push(
                ctx.by_client()
                    .report_with(&WARNING_OBSOLETE, obsolete_message("Request")),
            );
        }
        out.extend(
            judge(&tx.request.headers, "Request")
                .into_iter()
                .map(|defect| ctx.by_client().report_with(defect.def, defect.message)),
        );
        if let Some(resp) = &tx.response {
            if resp.headers.contains_key("warning") {
                out.push(
                    ctx.by_server()
                        .report_with(&WARNING_OBSOLETE, obsolete_message("Response")),
                );
            }
            out.extend(
                judge(&resp.headers, "Response")
                    .into_iter()
                    .map(|defect| ctx.by_server().report_with(defect.def, defect.message)),
            );
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &WarningHeaderSyntax;

/// The sentence [`WARNING_OBSOLETE`] carries, naming the side that wrote the
/// field.
///
/// **Presence, and not a value.** For as long as this rule asked only what a
/// `warning-value` derives from, the only thing it could say about
/// `Warning: 214 UploadServer gunzipped` was that the text wants DQUOTEs
/// around it -- at `error`, and a sender acting on that alone ships a
/// well-formed instance of a field RFC 9111 removed. The grammar findings stay
/// true beside this one; what was missing is the sentence that says the field
/// is the thing to drop.
///
/// The reason recorded here for saying nothing was that § 5.5 carries no BCP
/// 14 keyword. It does not -- and neither does § 5.4 one section earlier,
/// which deprecates `Pragma` in the same voice and *is* reported. A
/// keyword-free sentence is what `Strength::Unstated` is for. § 8.1's Table 1
/// settles which way the asymmetry pointed: it records `Pragma` `deprecated`
/// and `Warning` `obsoleted` in adjacent rows, and the field with the weaker
/// status was the one drawing a finding.
///
/// `contains_key` and not a non-empty value: a bare `Warning:` line is a field
/// the sender wrote, and the members it does not have are the other entries'
/// question.
///
// cite(RFC 9111 § 5.5, label: the obsoletion): "This specification obsoletes it, as it is not widely generated or surfaced to users."
// cite(RFC 9111 § 5.5, label: where the information goes): "The information it carried can be gleaned from examining other header fields, such as Age."
fn obsolete_message(side: &str) -> String {
    format!(
        "{side} carries a `Warning` header field; RFC 9111 § 5.5 obsoletes it and § 8.1 \
         registers it with the status `obsoleted`, and the information it carried can be \
         gleaned from examining other header fields, such as `Age` -- remove the field"
    )
}

/// Judge one field section's `Warning` lines, naming the direction the finding
/// is in.
///
/// The lines are joined before anything is counted, because the members of a
/// list-based field do not belong to the line that happens to carry them — a
/// member written empty at a line boundary is an empty member. The join is over
/// the octets: `qdtext` admits `obs-text`, so a conforming `warn-text` need not
/// be visible US-ASCII, and `to_str` used to fold every such message into
/// "`Warning` header contains non-UTF8 value" — a claim about an encoding, made
/// of a value that was legal where it stood.
///
/// Except where a line leaves a DQUOTE open: joined, the open `warn-text` closes
/// on the next line's quote, and what is read after it is on neither line. Each
/// line is then the list it is on its own.
fn judge(headers: &hyper::HeaderMap, side: &str) -> Vec<Defect> {
    list_values_as_written(headers, "warning")
        .iter()
        .flat_map(|value| validate_warning(value))
        .map(|defect| defect.in_context(|e| format!("{side} Warning header: {e}")))
        .collect()
}

/// The octet a parse stopped in front of, for the finding that says so.
///
/// Every caller has already established that the slice is not empty: the member
/// arrived `OWS`-trimmed, so no part of it can end on the SP that separates it
/// from the next one. An empty slice would mean that reasoning is wrong, and the
/// word below says so rather than hiding it behind a plausible-looking octet.
fn first_octet(s: &str) -> String {
    s.chars()
        .next()
        .map(describe_char)
        .unwrap_or_else(|| "nothing".into())
}

/// Validate a whole `Warning` field value, member by member.
///
/// **Each `warning-value` is a warning the sender raised on its own terms**, so
/// a value carrying three of them, two malformed, is answered about both. The
/// walk used to `?` out at the first, and an operator met the second only after
/// fixing the first and re-running.
///
/// The `1#` floor and the empty member are both the list's rather than a
/// member's, and each is stated once: the floor because a value with no member
/// in it derives from nothing whatever else is written, the emptiness because
/// § 5.6.1.1 is one sentence about how the sender wrote the list.
// cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
fn validate_warning(value: &str) -> Vec<Defect> {
    // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace."
    let v = trim_ows(value);

    // The members are cut at the top-level commas only: a `warn-text` and a
    // `warn-date` are `quoted-string`s and may hold one as data.
    let members = list_members_as_written(v);

    // The cardinality character is the requirement. `Warning` is `1#`, so a
    // value with no member in it derives from nothing — which is the same
    // finding for an empty field value and for a value of nothing but commas,
    // and §5.6.1.2 prints both as invalid values of exactly this construct.
    // cite(RFC 7234 § 5.5): "Warning = 1#warning-value"
    // cite(RFC 9110 § 5.6.1.2): "In contrast, the following values would be invalid, since at least one non-empty element is required by the example-list production:"
    let mut out = Vec::new();
    if members.iter().all(|m| m.is_empty()) {
        // The `1#` floor, which is the list construct's and not this field's:
        // `Warning = 1#warning-value` contributes the *name* of what has to be
        // there, and the requirement that one of them be is written once, for
        // every field spelled with that `1`.
        out.push(Defect::named(
            &LIST_MEMBER_MISSING,
            "the field value carries no warning-value, and `Warning = 1#warning-value` requires \
             at least one"
                .into(),
        ));
        return out;
    }

    // Stated once for the whole value, however many gaps it has: the emptiness
    // is the list's, where each member's own defect below is one warning the
    // sender raised badly.
    let mut said_empty = false;

    for (index, member) in members.iter().enumerate() {
        let n = index + 1;

        if member.is_empty() {
            if !said_empty {
                said_empty = true;
                out.push(Defect::named(
                    &LIST_MEMBER_EMPTY,
                    format!(
                        "member {n} is empty, and a sender must not generate empty list elements"
                    ),
                ));
            }
            continue;
        }

        out.extend(
            validate_warning_value(member)
                .err()
                // The member as written, beside its number: a count says
                // where, and the value is what the finding is about.
                .map(|d| {
                    d.in_context(|e| {
                        format!(
                            "member {n} '{}' {e}",
                            crate::helpers::shown::shown_in_finding(member)
                        )
                    })
                }),
        );
    }

    out
}

/// Validate one `warning-value`, whose three or four parts are consumed in the
/// order the production writes them.
///
/// The separator is `SP` at each seam and the member holds no `OWS` of its own,
/// so a run of spaces is not slack: the second space of a run starts the next
/// part. That is how `214  "text"` is read — a `warn-agent` of no characters
/// between two spaces, which the first alternative generates.
// cite(RFC 7234 § 5.5): "warning-value = warn-code SP warn-agent SP warn-text [ SP warn-date ]"
fn validate_warning_value(member: &str) -> Result<(), Defect> {
    // `warn-code = 3DIGIT` is eighteen characters standing alone, under the
    // extractor's twenty-character floor, so the quote below is the two
    // productions as the section prints them — one under the other — and the
    // `warn-agent` half is read at [`validate_warn_agent`].
    // cite(RFC 7234 § 5.5): "warn-code = 3DIGIT warn-agent = ( uri-host [ ":" port ] ) / pseudonym"
    // cite(RFC 7234 § 5.5): "Warnings are assigned three digit warn-codes."
    let mut chars = member.char_indices();
    for _ in 0..3 {
        match chars.next() {
            Some((_, c)) if c.is_ascii_digit() => {}
            Some((_, c)) => {
                return Err(Defect::named(
                    &WARNING_CODE_MALFORMED,
                    format!(
                        "has {} in its warn-code, and a warn-code is three digits",
                        describe_char(c)
                    ),
                ))
            }
            None => {
                return Err(Defect::named(
                    &WARNING_CODE_MALFORMED,
                    "is shorter than the three digits of a warn-code".into(),
                ))
            }
        }
    }

    let Some((sp, c)) = chars.next() else {
        return Err(Defect::named(
            &WARNING_AGENT_MISSING,
            "is a warn-code and nothing else".into(),
        ));
    };
    if c != ' ' {
        // Two senders and one finding: a fourth digit is a `warn-code` too long
        // and anything else is a seam that is not a SP, and neither the
        // catalogue nor a recipient can say which was meant.
        return Err(Defect::named(
            &WARNING_MEMBER_MALFORMED,
            format!(
                "has {} where the SP after its warn-code goes, so either the warn-code runs longer \
                 than three digits or the parts are unseparated",
                describe_char(c)
            ),
        ));
    }

    // The SP is one octet, so the offset just past it is a character boundary.
    let rest = &member[sp + 1..];

    // Neither alternative of `warn-agent` admits a space, so the next one ends
    // it — and a member with none of them left has no `warn-text` behind it.
    let Some(agent_end) = rest.find(' ') else {
        return Err(Defect::named(
            &WARNING_TEXT_MISSING,
            "has a warn-code and a warn-agent and no warn-text".into(),
        ));
    };
    validate_warn_agent(&rest[..agent_end])?;
    let after = &rest[agent_end + 1..];

    // cite(RFC 7234 § 5.5): "warn-text = quoted-string"
    // The production is its two DQUOTEs and what they enclose, so a value with
    // no whole one is a `quoted-string` missing a delimiter rather than a badly
    // written `warn-text` -- the answer an unquoted `alt-authority` gets, one
    // field over. With a whole one written after something, the string opened
    // late and the something is the defect.
    if let Some(first) = quoted_string_opened_late(after) {
        return Err(Defect::named(
            &QUOTED_STRING_LEADING_CHARACTER_FORBIDDEN,
            format!(
                "has a warn-text beginning {}, before the DQUOTE that opens its quoted-string",
                describe_char(first)
            ),
        ));
    }
    if !after.starts_with('"') {
        return Err(Defect::named(
            &QUOTED_STRING_DELIMITER_MISSING,
            // The text, not its first octet: fastly's `214 UploadServer
            // gunzipped` was told its warn-text began with 'g', where what the
            // operator needs is the unquoted word and the quotes it lacks.
            // The repair is offered only for one word: past a space the text
            // may run into a warn-date, which the quotes must not swallow.
            format!(
                "has a warn-text '{}' written without the DQUOTEs a warn-text's quoted-string opens and closes with{}",
                shown_in_finding(after),
                if after.contains([' ', '"']) {
                    String::new()
                } else {
                    format!(": write \"{}\"", shown_in_finding(after))
                }
            ),
        ));
    }
    let Some(text_end) = quoted_string_end(after) else {
        return Err(Defect::named(
            &QUOTED_STRING_DELIMITER_MISSING,
            format!(
                "has a warn-text whose quoted-string is never closed: '{}'",
                shown_in_finding(after)
            ),
        ));
    };
    // The octets `qdtext` and `quoted-pair` between them refuse -- the controls
    // other than HTAB, and DEL -- are exactly the octets `HeaderValue` refuses to
    // hold, so no value reaching this rule can fail the call below. The check
    // stays because it is the production and the boundary belongs to a
    // dependency rather than to the grammar; a `#[test]` in this module pins
    // that dependency's answer.
    // `check_quoted_string` rather than `validate_quoted_string`: the same
    // reading before it renders, so the message is unchanged and the defect
    // arrives with a name.
    let text = &after[..=text_end];
    check_quoted_string(text).map_err(|defect| {
        Defect::named(
            quoted_string_defect(defect),
            format!("has an invalid warn-text: {}", defect.message(text)),
        )
    })?;

    let tail = &after[text_end + 1..];
    if tail.is_empty() {
        return Ok(());
    }

    // cite(RFC 7234 § 5.5): "warn-date = DQUOTE HTTP-date DQUOTE"
    let Some(date) = tail.strip_prefix(' ') else {
        return Err(Defect::named(
            &WARNING_MEMBER_MALFORMED,
            format!(
                "has {} after its warn-text, where the production writes either nothing or one SP \
                 and a warn-date",
                first_octet(tail)
            ),
        ));
    };
    // The same borrowing as the `warn-text`'s: the wrapper is a
    // `quoted-string`, and a value that does not open with a DQUOTE is missing
    // the delimiter rather than holding a bad date -- unless it carries a
    // whole one after something, which opened late.
    if let Some(first) = quoted_string_opened_late(date) {
        return Err(Defect::named(
            &QUOTED_STRING_LEADING_CHARACTER_FORBIDDEN,
            format!(
                "has a warn-date beginning {}, before the DQUOTE that opens the quoted-string around its HTTP-date",
                describe_char(first)
            ),
        ));
    }
    if !date.starts_with('"') {
        return Err(Defect::named(
            &QUOTED_STRING_DELIMITER_MISSING,
            format!(
                "has a warn-date beginning {}, and a warn-date is an HTTP-date between two DQUOTEs",
                first_octet(date)
            ),
        ));
    }
    let Some(date_end) = quoted_string_end(date) else {
        return Err(Defect::named(
            &QUOTED_STRING_DELIMITER_MISSING,
            format!(
                "has a warn-date whose quoted-string is never closed: '{}'",
                shown_in_finding(date)
            ),
        ));
    };
    let remainder = &date[date_end + 1..];
    if let Some(c) = remainder.chars().next() {
        return Err(Defect::named(
            &WARNING_MEMBER_MALFORMED,
            format!(
                "has {} after its warn-date, which is the last part a member has",
                describe_char(c)
            ),
        ));
    }

    validate_warn_date(&date[..=date_end])
}

/// Validate a `warn-agent`: a host with an optional port, or a pseudonym.
///
/// The alternation is decided rather than unioned. A pseudonym is a bare token
/// and a `uri-host` is not — `(`, `)`, `,`, `;` and `=` are `sub-delims` and no
/// `tchar`, the brackets belong to an IP literal alone — so a value failing both
/// is reported against one of them, and which one is read off the value. A
/// colon is no `tchar` and is how a port is written, and an opening `[` is how
/// an IP literal is: either commits the agent to the host reading. **Anything
/// else is read as the pseudonym**, because nothing in it says host — and
/// reading `anderson/1.3.37` as a host reported at `error` a value `Via` reads
/// as a token at `warn`, when the argument for the host reading (the port) was
/// never on the line.
///
/// The same production is `Via`'s `received-by` before RFC 9110 §B.2 removed
/// `uri-host` from it "because it can be encompassed by the existing grammar for
/// pseudonym". It is not encompassed — a bracketed IPv6 literal has no spelling
/// as a token — which is why `via_header_syntax` reports one and
/// this rule accepts it. RFC 7234's copy was never narrowed.
// cite(RFC 7234 § 5.5): "warn-agent = ( uri-host [ ":" port ] ) / pseudonym"
fn validate_warn_agent(agent: &str) -> Result<(), Defect> {
    // Reported here rather than left to the host reading below, because the
    // finding is about one octet and neither alternative admits any of them:
    // `obs-text` is outside `tchar` and outside every `uri-host` character set.
    // The id is the host reading's, because that is the alternative this
    // function commits to: an alternation owns no defect, and a `warn-agent`
    // failing both halves is read against the one carrying a port. The message
    // names both halves, which is what the reading actually found.
    let reads_as_host = agent.contains(':') || agent.starts_with('[');
    if let Some(c) = agent.chars().find(|c| !c.is_ascii()) {
        return Err(Defect::named(
            match reads_as_host {
                true => &URI_HOST_CHARACTER_FORBIDDEN,
                false => token_character(c),
            },
            format!(
                "has a warn-agent holding {}, which no uri-host admits and is not a tchar",
                describe_char(c)
            ),
        ));
    }

    // `reg-name` is `*( ... )`, so a host of no characters is a host and the
    // member's two spaces with nothing between them derive from the production.
    //
    // Deleting this branch would change no verdict, because
    // `find_invalid_token_char` finds no character to object to in the empty
    // string either -- and that is the reason to keep it. `token = 1*tchar` does
    // not generate the empty string; a character-class helper is never a
    // cardinality, and the acceptance below would be resting on its blind spot
    // rather than on the sentence above.
    // cite(RFC 3986 § 3.2.2): "reg-name    = *( unreserved / pct-encoded / sub-delims )"
    if agent.is_empty() {
        return Ok(());
    }

    // cite(RFC 9110 § 7.6.3): "received-by = pseudonym [ ":" port ] pseudonym = token"
    let Some(c) = find_invalid_token_char(agent) else {
        return Ok(());
    };
    if !reads_as_host {
        return Err(Defect::named(
            token_character(c),
            format!(
                "has a warn-agent '{}' that is neither a pseudonym nor a host and port: it holds \
                 {}, which is no tchar, and with no ':' or '[' in it nothing makes it a host",
                shown_in_finding(agent),
                describe_char(c)
            ),
        ));
    }

    validate_host_and_optional_port(agent).map_err(|defect| {
        Defect::named(
            host_and_port(defect),
            format!(
                "has a warn-agent '{}' that is neither a pseudonym nor a host and port: {}",
                shown_in_finding(agent),
                defect.message()
            ),
        )
    })
}

/// Validate the `quoted-string` a `warn-date` is written as.
///
/// The caller enforces the two DQUOTEs; this enforces what has to sit between
/// them. What an `HTTP-date` *is* is transcribed once, in
/// `lint_http_core::http_date`, which carries the production and the sentence
/// that a recipient must accept all three of its formats — so there is no second
/// copy of either here, and the quotes below are the two things this site
/// decides on its own.
// cite(RFC 7234 § 5.5): "warn-date = DQUOTE HTTP-date DQUOTE"
fn validate_warn_date(quoted: &str) -> Result<(), Defect> {
    let inner = unescape_quoted_string(quoted).map_err(|defect| {
        Defect::named(
            quoted_string_defect(defect),
            format!("has an invalid warn-date: {}", defect.message(quoted)),
        )
    })?;

    // The DQUOTEs of `warn-date` sit directly against the `HTTP-date`, and SP is
    // `qdtext` — so a padded date is a well-formed quoted-string holding
    // something no date production generates.
    //
    // **This is the one HTTP-date in the tree with no field-line `OWS` around
    // it**, which is why the finding is made here and only here. § 5.5 puts a
    // field value's leading and trailing whitespace outside the value; a
    // `warn-date`'s boundary is the DQUOTE, so nothing puts this whitespace
    // outside anything. The sentence the finding rests on is § 5.6.7's own MUST
    // NOT, which was cited nowhere in the tree while this branch was justified
    // by a paraphrase and by what the date reader used to do — it trimmed before
    // it parsed, and this check was written to get in front of that. The trim is
    // gone from the reader now, and the branch keeps its place because the
    // message it makes is the specific one.
    //
    // cite(RFC 9110 § 5.6.7): "A sender MUST NOT generate additional whitespace in an HTTP-date beyond that specifically included as SP in the grammar"
    // cite(RFC 9110 § 5.6.4): "qdtext         = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text"
    if inner != trim_ows(&inner) {
        return Err(Defect::named(
            &HTTP_DATE_WHITESPACE_FORBIDDEN,
            format!(
                "has a warn-date padded with whitespace inside its DQUOTEs: '{}'",
                shown_in_finding(&inner)
            ),
        ));
    }

    // A weekday that is not the day its own date falls on is refused by every
    // reader here, and it is not the value that names no instant: `IMF-fixdate`
    // puts `day-name` beside `date1` and ties them to nothing, so the string
    // derives from the production and the instant is exactly the one written.
    // § 5.6.7 hands the *semantics* of those elements to RFC 5322 § 3.3, and
    // that is the sentence this breaks.
    // cite(RFC 9110 § 5.6.7): "The semantics of day-name, day, month, year, and time-of-day are the same as those defined for the Internet Message Format constructs with the corresponding name ([RFC5322], Section 3.3)."
    if crate::http_date::check_imf_fixdate(&inner)
        == Err(crate::http_date::HttpDateDefect::DayNameConflicting)
    {
        return Err(Defect::named(
            &HTTP_DATE_DAY_NAME_CONFLICTING,
            format!(
                "has a warn-date naming a weekday its own date does not fall on: '{}'; {}",
                shown_in_finding(&inner),
                the_day_it_falls_on(&inner)
            ),
        ));
    }

    // And a day, time or year outside RFC 5322 § 3.3's bounds derives from the
    // production as well, and is no date-time that section admits: the same
    // paragraph's sentence, and not the one below about a value no format reads.
    // cite(RFC 5322 § 3.3): "A date-time specification MUST be semantically valid."
    if crate::http_date::check_imf_fixdate(&inner)
        == Err(crate::http_date::HttpDateDefect::CalendarInvalid)
    {
        return Err(Defect::named(
            &HTTP_DATE_CALENDAR_INVALID,
            format!(
                "has a warn-date that {}: '{}'",
                outside_the_calendar(&inner),
                shown_in_finding(&inner)
            ),
        ));
    }

    // Nothing between the `DQUOTE`s is a sender that meant to write a
    // `warn-date` and emitted none, which is the split the shared reader makes
    // for every dated field. Asked before the format is, because there is no
    // format in an empty string to be wrong about.
    if crate::http_date::check_imf_fixdate(&inner) == Err(crate::http_date::HttpDateDefect::Empty) {
        return Err(Defect::named(
            &HTTP_DATE_EMPTY,
            "has a warn-date with nothing written in it".into(),
        ));
    }

    if !crate::http_date::is_valid_http_date(&inner) {
        return Err(Defect::named(
            &HTTP_DATE_MALFORMED,
            format!(
                "has a warn-date that is not an HTTP-date: '{}'",
                shown_in_finding(&inner)
            ),
        ));
    }

    // Both obsolete formats parse, and generating either of them is the
    // sender's defect rather than the value's illegibility — which is why this
    // is a separate finding from the one above and worded as one. The first
    // sentence below is what the finding's word "obsolete" rests on: there are
    // three formats and two of them are the historical ones.
    // cite(RFC 9110 § 5.6.7): "Prior to 1995, there were three different formats commonly used by servers to communicate timestamps."
    // cite(RFC 9110 § 5.6.7): "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format."
    // The three branches above and this one are the three `check_imf_fixdate`
    // answers, found separately here because each carries its own sentence
    // about a `warn-date` — the padding is inside the DQUOTEs rather than
    // beside a field value, which is what makes this rule the one that reaches
    // the whitespace def at all.
    if !crate::http_date::is_valid_imf_fixdate(&inner) {
        return Err(Defect::named(
            &HTTP_DATE_OBSOLETE,
            format!(
                "has a warn-date in one of the two obsolete formats, where a sender must generate \
                 IMF-fixdate: '{}'",
                shown_in_finding(&inner)
            ),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The fixtures below are values stating one defect, and this says so
    /// rather than taking the first of however many were reported: a helper
    /// that silently drops a second finding cannot see this walk regress.
    fn one_judged(headers: &hyper::HeaderMap, side: &str) -> Option<Defect> {
        let mut found = judge(headers, side);
        assert!(
            found.len() <= 1,
            "this fixture is for values stating one defect; got {:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
        found.pop()
    }

    /// A `Warning` raising three warnings, two of them malformed, is answered
    /// about both -- and each finding names the member it is about.
    #[test]
    fn every_defective_warning_value_is_answered_about() {
        let found = judge_octets(b"11a example.com \"t\", 110 example.com \"t\", 110 example.com");
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec!["warning_code_malformed", "warning_text_missing"],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
        assert!(
            found[0].message.contains("member 1 "),
            "{}",
            found[0].message
        );
        assert!(
            found[1].message.contains("member 3 "),
            "{}",
            found[1].message
        );
    }

    /// The emptiness is the list's and not a member's, so a value written with
    /// three gaps states it once -- while the members' own defects beside it
    /// are still counted per member.
    #[test]
    fn a_warning_written_with_gaps_states_its_emptiness_once() {
        let found = judge_octets(b"110 example.com \"t\", , , 11a example.com \"t\"");
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec!["list_member_empty", "warning_code_malformed"],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    fn judge_octets(value: &[u8]) -> Vec<Defect> {
        use hyper::header::HeaderValue;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers.append(
            "Warning",
            HeaderValue::from_bytes(value).expect("a HeaderValue can hold these octets"),
        );
        judge(&tx.response.as_ref().unwrap().headers, "Response")
    }

    /// The one finding a fixture value draws *about its value*, with the
    /// field's own obsolescence asserted away first.
    ///
    /// Every fixture here writes a `Warning`, so every one of them draws
    /// [`WARNING_OBSOLETE`] before anything else -- which makes each of these
    /// cases a demonstration of that entry too, and makes its absence a
    /// failure rather than a quieter list. `run_rule` takes the first of
    /// however many, so reading the value's verdict through it would now read
    /// the presence verdict instead; this asks for all of them and says how
    /// many it expects.
    fn judged_response(value: &str) -> Option<String> {
        let tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("Warning", value)]);
        let mut found = crate::test_helpers::run_rule_all(
            &WarningHeaderSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["warning_header_syntax"]),
        );
        assert_eq!(
            found.first().map(|v| v.violation.as_str()),
            Some("warning_obsolete"),
            "a response carrying the field reports it obsolete first; got {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        found.remove(0);
        assert!(
            found.len() <= 1,
            "this fixture is for values stating one defect; got {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        found.pop().map(|v| v.message)
    }

    #[rstest]
    #[case("110 - \"Response is stale\"")]
    #[case("214 example.com:80 \"Transformation applied\"")]
    #[case("214 example.com:80 \"X\" \"Wed, 21 Oct 2015 07:28:00 GMT\"")]
    #[case("214 example.com \"T\", 110 - \"Stale\"")]
    #[case("214 example.com \"T\" , 110 - \"Stale\"")]
    // A `warn-text` may hold the list's separator, because it is a quoted-string.
    #[case("214 example.com \"one, two\"")]
    // Both halves of the first alternative, at their edges: `port = *DIGIT` has
    // no range and no minimum, and a bracketed IP literal is a `uri-host`.
    #[case("214 example.com: \"T\"")]
    #[case("214 example.com:99999 \"T\"")]
    #[case("214 [2001:db8::1]:8080 \"T\"")]
    // A pseudonym is a token, and every one of these characters is a `tchar`.
    #[case("214 a|b^c \"T\"")]
    // `%` is a `tchar`, so a percent sign that opens no `pct-encoded` triplet is
    // still a pseudonym — the second alternative does not have to agree with the
    // first about what a `%` means.
    #[case("214 %zz \"T\"")]
    // A `uri-host` of no characters, between the production's two spaces.
    #[case("214  \"T\"")]
    fn conforming_values_are_not_reported(#[case] value: &str) {
        assert_eq!(judged_response(value), None, "reported {value:?}");
    }

    #[rstest]
    // The three values §5.6.1.2 prints as invalid for a `1#` production.
    #[case("", "carries no warning-value")]
    #[case(",", "carries no warning-value")]
    #[case(",   ,", "carries no warning-value")]
    #[case(
        "214 host \"ok\", ,214 host \"bad\"",
        "member 2 is empty, and a sender must not generate empty list elements"
    )]
    #[case("21a host \"text\"", "has 'a' in its warn-code")]
    #[case("21 host \"text\"", "has ' ' in its warn-code")]
    #[case("1", "is shorter than the three digits of a warn-code")]
    #[case("214", "is a warn-code and nothing else")]
    #[case("110-\"bad\"", "where the SP after its warn-code goes")]
    #[case("2140 host \"x\"", "where the SP after its warn-code goes")]
    #[case("214 host", "has a warn-code and a warn-agent and no warn-text")]
    #[case("214 host text", "has a warn-text 'text' written without the DQUOTEs a warn-text's quoted-string opens and closes with: write \"text\"")]
    #[case("214 host two words", "has a warn-text 'two words' written without the DQUOTEs a warn-text's quoted-string opens and closes with")]
    #[case(
        "214 host \"unclosed",
        "warn-text whose quoted-string is never closed: '\"unclosed'"
    )]
    #[case("214 host \"x\" extra", "has a warn-date beginning 'e'")]
    #[case(
        "214 host \"x\"extra",
        "after its warn-text, where the production writes"
    )]
    #[case(
        "214 host \"x\" \"Wed, 21 Oct 2015",
        "warn-date whose quoted-string is never closed: '\"Wed, 21 Oct 2015'"
    )]
    #[case(
        "214 host \"x\" \"Wed, 21 Oct 2015 07:28:00 GMT\"garbage",
        "after its warn-date, which is the last part a member has"
    )]
    #[case("214 host \"x\" \"not-a-date\"", "is not an HTTP-date")]
    fn malformed_values_are_reported(#[case] value: &str, #[case] expected: &str) {
        let message = judged_response(value).unwrap_or_else(|| panic!("accepted {value:?}"));
        assert!(
            message.contains(expected),
            "value {value:?} reported {message:?}, which does not contain {expected:?}"
        );
    }

    /// The old check asked only that a `warn-agent` hold no control character,
    /// DQUOTE or whitespace, which is not a production. None of these derives
    /// from `( uri-host [ ":" port ] ) / pseudonym`, and every one of them was
    /// clean.
    #[rstest]
    #[case("214 user@example.com \"T\"")]
    #[case("214 a\\b \"T\"")]
    #[case("214 {a} \"T\"")]
    #[case("214 <a> \"T\"")]
    #[case("214 [not-an-address] \"T\"")]
    #[case("214 example.com:80x \"T\"")]
    fn a_warn_agent_that_derives_from_neither_alternative_is_reported(#[case] value: &str) {
        let message = judged_response(value).unwrap_or_else(|| panic!("accepted {value:?}"));
        assert!(
            message.contains("neither a pseudonym nor a host and port"),
            "unexpected message for {value:?}: {message:?}"
        );
    }

    /// `qdtext` admits `obs-text`, so this member is conforming where it stands.
    /// `to_str` refuses every octet above %x7F, so the whole message used to be
    /// reported as carrying a "non-UTF8 value" — a claim about an encoding, on a
    /// value whose own production allows the octet.
    #[test]
    fn obs_text_inside_a_warn_text_is_not_a_finding() {
        use hyper::header::HeaderValue;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers.append(
            "Warning",
            HeaderValue::from_bytes(b"214 example.com \"caf\xe9\"")
                .expect("obs-text is legal here"),
        );
        assert!(one_judged(&tx.response.as_ref().unwrap().headers, "Response").is_none());
    }

    /// The same octet in a `warn-agent` is a finding, and the finding names the
    /// octet the sender wrote rather than the encoding it is not part of.
    #[test]
    fn obs_text_inside_a_warn_agent_is_reported_as_the_octet_it_is() {
        use hyper::header::HeaderValue;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers.append(
            "Warning",
            HeaderValue::from_bytes(b"214 exa\xe9mple.com \"T\"").expect("obs-text is legal here"),
        );
        let message = one_judged(&tx.response.as_ref().unwrap().headers, "Response")
            .expect("an obs-text octet in a warn-agent is a finding")
            .message;
        assert!(
            message.contains("0xE9") && message.contains("is not a tchar"),
            "unexpected message: {message:?}"
        );
        assert!(
            !message.contains("UTF"),
            "the finding is not about an encoding"
        );
    }

    /// The lines of one section are one list, so a member a line wrote empty at
    /// its end is an empty member of it; a line holding nothing is a list of no
    /// warnings, and the comma § 5.2 puts beside it is the recipient's.
    #[test]
    fn two_field_lines_are_one_list() {
        use hyper::{header::HeaderValue, HeaderMap};
        let lines = |second: &'static str| {
            let mut hm = HeaderMap::new();
            hm.append(
                "Warning",
                HeaderValue::from_static("214 example.com \"T\","),
            );
            hm.append("Warning", HeaderValue::from_static(second));
            hm
        };
        let found = one_judged(&lines("299 - \"x\""), "Response")
            .expect("the first line wrote an empty member");
        assert!(
            found.message.contains("member 2 is empty"),
            "got {:?}",
            found.message
        );
        assert_eq!(found.def.id, "list_member_empty");

        let mut hm = HeaderMap::new();
        hm.append("Warning", HeaderValue::from_static("214 example.com \"T\""));
        hm.append("Warning", HeaderValue::from_static(""));
        assert!(one_judged(&hm, "Response").is_none());
    }

    /// The three ways a `warn-date` fails are the three `HTTP-date` ids, and
    /// this rule is the only reader of that subject that reaches all of them: a
    /// `warn-date`'s boundary is the DQUOTE, so padding inside the quotes is
    /// inside the value, where a timestamp read off a field line has its `OWS`
    /// excluded by § 5.5 before anything measures it.
    #[test]
    fn a_warn_dates_three_defects_are_the_timestamps_three_ids() {
        let id_for = |date: &str| {
            let value = format!("214 example.com \"T\" \"{date}\"");
            let tx = crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("Warning", value.as_str())],
            );
            let mut found = reported(&tx);
            assert_eq!(
                found.first().map(|v| v.violation.as_str()),
                Some("warning_obsolete"),
                "for {value:?}"
            );
            found.remove(1).violation
        };

        assert_eq!(id_for("Sat Aug 25 23:34:45 2012"), "http_date_obsolete");
        assert_eq!(id_for("not-a-date"), "http_date_malformed");
        assert_eq!(
            id_for(" Wed, 21 Oct 2015 07:28:00 GMT"),
            "http_date_whitespace_forbidden",
        );
    }

    /// Which entry each of `warning-value`'s own findings reports as, and which
    /// of them are borrowed. The split is the claim: an id beginning
    /// `warning_` is a statement about how the four parts go together, and
    /// every other id here belongs to a production the field imported and is
    /// tuned once for every field written out of it.
    #[rstest]
    #[case("21a host \"text\"", "warning_code_malformed")]
    #[case("1", "warning_code_malformed")]
    #[case("214", "warning_agent_missing")]
    #[case("214 host", "warning_text_missing")]
    #[case("2140 host \"x\"", "warning_member_malformed")]
    #[case("110-\"bad\"", "warning_member_malformed")]
    #[case("214 host \"x\"x", "warning_member_malformed")]
    #[case(
        "214 host \"x\" \"Wed, 21 Oct 2015 07:28:00 GMT\"x",
        "warning_member_malformed"
    )]
    // Borrowed: the wrapper is a `quoted-string` at both places it appears, so
    // a value that does not open with a DQUOTE is missing the delimiter.
    #[case("214 host text", "quoted_string_delimiter_missing")]
    #[case("214 host \"x\" nodate", "quoted_string_delimiter_missing")]
    // Both DQUOTEs, with something before the first: the string opened
    // late, and is not missing either of them.
    #[case("214 host x\"t\"", "quoted_string_leading_character_forbidden")]
    #[case("214 host  \"t\"", "quoted_string_leading_character_forbidden")]
    #[case(
        "214 host \"x\" x\"Wed, 21 Oct 2015 07:28:00 GMT\"",
        "quoted_string_leading_character_forbidden"
    )]
    // Borrowed: an alternation owns no defect, and the `warn-agent` reading
    // commits to the host where a colon or a bracket says host, and to the
    // pseudonym everywhere else.
    #[case("214 h\u{e9}st:80 \"x\"", "uri_host_character_forbidden")]
    #[case("214 h\u{e9}st \"x\"", "token_character_forbidden")]
    #[case(
        "110 anderson/1.3.37 \"Response is stale\"",
        "token_character_forbidden"
    )]
    #[case("110 cache/a.example:80 \"x\"", "uri_host_character_forbidden")]
    #[case("110 [::1/x] \"x\"", "uri_host_ip_literal_malformed")]
    fn each_finding_reports_as_the_entry_that_owns_it(#[case] value: &str, #[case] id: &str) {
        let tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("Warning", value)]);
        let mut found = reported(&tx);
        assert_eq!(
            found.first().map(|v| v.violation.as_str()),
            Some("warning_obsolete"),
            "for {value:?}"
        );
        let found = found.remove(1);
        assert_eq!(found.violation, id, "for {value:?}: {}", found.message);
    }

    /// The whole rule over one transaction, which is what an operator meets.
    fn reported(tx: &crate::http_transaction::HttpTransaction) -> Vec<crate::lint::Violation> {
        crate::test_helpers::run_rule_all(
            &WarningHeaderSyntax,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["warning_header_syntax"]),
        )
    }

    /// Both obsolete formats parse as an `HTTP-date`, and §5.6.7's MUST is what
    /// makes generating one a finding — reported as itself, not as "not a date".
    #[rstest]
    #[case("Saturday, 25-Aug-12 23:34:45 GMT")]
    #[case("Sat Aug 25 23:34:45 2012")]
    fn an_obsolete_date_format_in_a_warn_date_is_reported(#[case] date: &str) {
        let value = format!("214 example.com \"T\" \"{date}\"");
        let message = judged_response(&value).unwrap_or_else(|| panic!("accepted {value:?}"));
        assert!(
            message.contains("one of the two obsolete formats"),
            "got {message:?}"
        );
    }

    /// `warn-date` writes its DQUOTEs against the `HTTP-date`, so nothing puts
    /// this whitespace outside anything the way § 5.5 does for a field value —
    /// and § 5.6.7 forbids a sender to write it. The date reader used to trim,
    /// and this check was written to get in front of that; it keeps its place
    /// now that the reader does not, because the message it makes names the
    /// padding rather than reporting a date that is not one.
    #[test]
    fn a_warn_date_padded_inside_its_quotes_is_reported() {
        let message = judged_response("214 example.com \"T\" \" Wed, 21 Oct 2015 07:28:00 GMT\"")
            .expect("padding inside the DQUOTEs is a finding");
        assert!(
            message.contains("padded with whitespace"),
            "got {message:?}"
        );
    }

    /// A `quoted-pair` is handled as the octet after the backslash, so an
    /// escaped date is the date.
    #[test]
    fn a_warn_date_written_with_quoted_pairs_is_the_date_it_unescapes_to() {
        assert_eq!(
            judged_response("214 example.com \"T\" \"\\W\\e\\d, 21 Oct 2015 07:28:00 GMT\""),
            None
        );
    }

    /// RFC 7234 §5.5's own worked example, the one it prints for the 1xx
    /// warn-date requirement: every part of it derives, and the only thing
    /// left to say about it is that RFC 9111 § 5.5 obsoleted the field the
    /// whole example is written in.
    ///
    /// **The document this value is clean by is the one the document that
    /// obsoletes it replaced**, which is the shape of the subject: the
    /// grammar is read from RFC 7234 because no current document states one,
    /// and the field's status is read from RFC 9111 because RFC 7234 no
    /// longer speaks for it. A value can be perfect under the first sentence
    /// and reportable under the second, and this is that value.
    #[test]
    fn the_sections_own_worked_example_derives_and_is_still_obsolete() {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("Date", "Sat, 25 Aug 2012 23:34:45 GMT"),
                (
                    "Warning",
                    "112 - \"network down\" \"Sat, 25 Aug 2012 23:34:45 GMT\"",
                ),
            ],
        );
        let found = reported(&tx);
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["warning_obsolete"],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        assert!(
            judge(&tx.response.as_ref().unwrap().headers, "Response").is_empty(),
            "the value itself derives"
        );
    }

    #[test]
    fn a_request_warning_is_read_and_named_as_one() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers.insert(
            "Warning",
            "214 example.com \"OK\""
                .parse::<hyper::header::HeaderValue>()
                .unwrap(),
        );
        // A conforming request `Warning` states one thing and one only: the
        // field is obsolete, and the sender of a *request* is the client.
        let found = reported(&tx);
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["warning_obsolete"]
        );
        assert!(
            found[0].message.starts_with("Request carries a `Warning`"),
            "got {:?}",
            found[0].message
        );

        tx.request.headers.insert(
            "Warning",
            "110-\"bad\"".parse::<hyper::header::HeaderValue>().unwrap(),
        );
        let found = reported(&tx);
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["warning_obsolete", "warning_member_malformed"]
        );
        assert!(
            found[1].message.starts_with("Request Warning header:"),
            "got {:?}",
            found[1].message
        );
    }

    #[test]
    fn a_message_with_no_warning_is_not_read() {
        let tx = crate::test_helpers::make_test_transaction();
        assert!(crate::test_helpers::run_rule(
            &WarningHeaderSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["warning_header_syntax",]),
        )
        .is_none());
    }

    /// The quoted-string checks in this rule answer a question no input can
    /// pose: `qdtext` and `quoted-pair` refuse the controls other than HTAB and
    /// refuse DEL, and `HeaderValue` refuses to hold those octets at all. The
    /// boundary is the dependency's, so it is pinned here rather than assumed —
    /// a `HeaderValue` that started accepting them would make the checks live
    /// again, and one that stopped accepting `obs-text` would take a conforming
    /// `warn-text` away from the rule.
    #[test]
    fn a_warn_text_defect_below_obs_text_cannot_reach_this_rule() {
        use hyper::header::HeaderValue;
        for octet in [0x00u8, 0x07, 0x1f, 0x7f] {
            assert!(
                HeaderValue::from_bytes(&[b'"', octet, b'"']).is_err(),
                "HeaderValue accepted {octet:#04X}, which quoted-string refuses"
            );
        }
        assert!(
            HeaderValue::from_bytes(&[b'"', b'\t', 0xe9, b'"']).is_ok(),
            "HTAB and obs-text are qdtext, and a capture has to be able to carry them"
        );
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["warning_header_syntax"]);
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    fn needs_no_response() {
        assert!(!WarningHeaderSyntax.needs_response());
    }

    /// Nothing runs a rule's own `examples()` through the engine, so a
    /// `Compliant` value the rule rejects is published as guidance.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;
        let mut saw_a_finding = false;
        for ex in WarningHeaderSyntax.examples() {
            let mut lines = ex.snippet.lines();
            let start = lines.next().expect("an example has a start line");
            assert!(
                start.starts_with("HTTP/"),
                "this guard files an example's fields onto the response: {start:?}"
            );
            let fields: Vec<(&str, &str)> = lines
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();
            let tx = crate::test_helpers::make_test_transaction_with_response(200, &fields);
            // The whole rule, not `judge`: every example here writes the field,
            // so the obsolescence is part of what the example demonstrates and
            // reading only the value would call a labelled example accepted.
            let found = reported(&tx);
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_empty(),
                    "rule reports its Compliant example {:?}: {:?}",
                    ex.snippet,
                    found.iter().map(|v| &v.message).collect::<Vec<_>>(),
                ),
                Compliance::NonCompliant => {
                    assert!(
                        !found.is_empty(),
                        "rule accepts its NonCompliant example {:?}",
                        ex.snippet
                    );
                    saw_a_finding = true;
                }
            }
        }
        assert!(saw_a_finding, "no published example produced a finding");
    }
}
