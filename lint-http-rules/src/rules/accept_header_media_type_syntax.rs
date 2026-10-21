// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::media_type::MediaTypeError;
use crate::helpers::parameter::ParameterDefect;
use crate::helpers::word::WordDefect;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::list::{LIST_MEMBER_EMPTY, RFC_9110_5_6_1_1};
use crate::violations::media_range::{
    MEDIA_RANGE_PARAMETER_FORBIDDEN, MEDIA_RANGE_WILDCARD_INVALID, RFC_9110_12_5_1,
};
use crate::violations::media_type::{
    media_type_error, MEDIA_TYPE_EMPTY, MEDIA_TYPE_MALFORMED, RFC_9110_8_3_1,
};
use crate::violations::parameter::{
    PARAMETER_EQUALS_MISSING, PARAMETER_EQUALS_WHITESPACE_FORBIDDEN, PARAMETER_VALUE_EMPTY,
    RFC_9110_5_6_6,
};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::{
    quoted_string_defect, QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    QUOTED_STRING_DELIMITER_MISSING, QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN, RFC_9110_5_6_4,
};
use crate::violations::qvalue::{
    QVALUE_MALFORMED, RFC_9110_12_4_2, WEIGHT_DUPLICATED, WEIGHT_EQUALS_WHITESPACE_FORBIDDEN,
};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct AcceptHeaderMediaTypeSyntax;

/// Everything in an `Accept` member that is a `token`, a `parameter` or a
/// `quoted-string` — which is everything about a member except what makes it a
/// *media-range* and what makes a `q` a weight.
///
/// `media-range = ( "*/*" / ( type "/" "*" ) / ( type "/" subtype ) )
/// parameters` borrows both of its halves: each side of the slash is a `token`
/// and the tail is § 5.6.6's, the same two productions `Content-Type` is
/// written out of. So the nine ids below are `content_type_valid`'s nine, and
/// the character in `Accept: text/pl@in` draws the same one as the character in
/// `Content-Type: text/pl@in`.
///
/// What only this field can say is two things, and they are
/// [`media_range`](crate::violations::media_range)'s: an asterisk written where
/// the wider production gives it no meaning, and a parameter written past the
/// point where a member ends. Everything else about a member — failing to be a
/// `type "/" subtype` pair, a mangled octet, a parameter with no `=`, an
/// unterminated quote — is a question `Content-Type` asks of the same readers
/// and answers with the same ids.
///
/// **The `q` is the exception**, and it is the one place in the member walk
/// where the parameter's *name* decides which document a defect answers to. A
/// `q` is not a parameter of the media-range: it is the member's `weight`, so
/// its number is `qvalue`'s defect and whitespace beside its `=` is `weight`'s
/// — while the same whitespace beside a `charset=` is § 5.6.6's, which this
/// rule and five others tolerate on the record.
static DECLARED: &[&ViolationDef] = &[
    &LIST_MEMBER_EMPTY,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_EMPTY,
    &PARAMETER_EQUALS_MISSING,
    &PARAMETER_EQUALS_WHITESPACE_FORBIDDEN,
    &PARAMETER_VALUE_EMPTY,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    &QVALUE_MALFORMED,
    &WEIGHT_DUPLICATED,
    &WEIGHT_EQUALS_WHITESPACE_FORBIDDEN,
    &MEDIA_TYPE_EMPTY,
    &MEDIA_TYPE_MALFORMED,
    &MEDIA_RANGE_WILDCARD_INVALID,
    &MEDIA_RANGE_PARAMETER_FORBIDDEN,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_5_6_1_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.6.1.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.2",
    note: "Recipient Requirements for lists: the bracketing that makes an empty list element something a recipient may ignore, and the meaning of a field value that holds no element at all",
};

impl RuleMeta for AcceptHeaderMediaTypeSyntax {
    fn id(&self) -> &'static str {
        "accept_header_media_type_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message Accept Header Media Type Syntax")
    }

    fn description(&self) -> &'static str {
        "Check that an `Accept` header reads as `#( media-range [ weight ] )`: each member a `media-range` — `*/*`, `type/*`, or `type/subtype`, both halves `token` — optionally followed by media type parameters and then a weight. A `q` value must be a `qvalue`: `0` to `1` with at most three digits after the decimal point.\n\n**A bare `*` is reported**, and so is a wildcard type with a concrete subtype (`*/json`) — but for different reasons, and only the second is about the asterisk. A `*` holds no `/`, so it is no `type/subtype` pair at all and is refused for the same reason `text` is. `*/json` *does* derive: `type` is a `token` and `*` is a `tchar`, so the ABNF produces it. What refuses it is that §12.5.1 gives the asterisk exactly two jobs — all media types, or all subtypes of one type — and this is neither, so it names no set a recipient could match against. `content_type_valid` takes a stronger position on the same character, because a `Content-Type` states *the* media type of a representation and any wildcard there names nothing.\n\n**A parameter after the weight is reported.** `Accept = #( media-range [ weight ] )` puts the weight last and the media-range is what carries the parameters, so `text/html;q=0.5;charset=utf-8` derives from nothing in this grammar. RFC 9110 removed the `accept-ext` production that used to allow it and states the consequence as a SHOULD on senders. Finding the `q` itself is unaffected: it is looked for among all the parameters and its name matched case-insensitively, because §12.5.1 tells recipients to process it regardless of ordering. This rule reports what a sender did; it does not pretend not to understand it.\n\n**A second `q` is not one of those parameters.** §12.5.1 records that the media type registry disallows a parameter named `q`, and the sentence above it has a recipient read any parameter of that name as the weight wherever it sits — so `text/html;q=0.5;q=0.8` holds two weights and no parameter at all, and `[ weight ]` brackets one. It draws the duplicate-weight entry the other four fields carrying a weight already use. Reported as a parameter past the weight, it sent the sender after an extension grammar they were not writing.\n\n**Both directions are read.** A request's `Accept` states a preference; a response's, per §12.5.1, says what a subsequent request to the same resource should prefer. Each field line is validated on its own rather than recombined, so an unbalanced quote in one line cannot swallow the members of the next.\n\n**Quoting that never closes is reported here** rather than declined. The rules that consume `Accept` — `accept_and_content_type_negotiation` among them — decline to judge a member list they cannot read; this rule is the one that owns a malformed `Accept`, so declining would leave the defect with no reporter.\n\n**Whitespace inside a media-range is reported**, as the `token` defect it is. The OWS these grammars allow sits around list elements and around the `;` before a parameter, never between a type and its subtype, so `text /html` is malformed — and the shared reader hands back the two halves exactly as written, so the space arrives inside the `type` and the character scan names it. This rule used to run a whitespace check of its own in front of the parse, from when that reader trimmed each half and the space vanished before anything could see it.\n\n**Whitespace beside an `=` is reported, and the parameter's name is what chooses the sentence.** RFC 9110 §5.6.6 forbids it inside a `parameter`, in the production and again in prose, so `text/plain;charset = utf-8` draws `parameter_equals_whitespace_forbidden`. A `q` is not a parameter of the media-range but the member's `weight`, whose production prints both of its `OWS` before the literal `\"q=\"` and nothing optional inside it, so `q =0.5` draws `weight_equals_whitespace_forbidden`. The same three characters, two sentences. The parameter half used to be trimmed here and published as a known leniency.\n\n**An empty list element is reported, and a field line holding no element at all is not.** §5.6.1.2 expands `#element` with every position bracketed and tells a recipient to ignore what that admits; §5.6.1.1 expands the same construct for a sender with nothing bracketed, and forbids generating an empty element outright. So `text/html, , text/plain` is a comma the sender may not write, while a bare `Accept:` is the zero-element list the construct does generate. This rule used to skip the first as well, on the recipient's expansion."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_12_5_1,
            RFC_9110_12_4_2,
            RFC_9110_8_3_1,
            RFC_9110_5_6_6,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
            RFC_9110_5_6_1_1,
            RFC_9110_5_6_1_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The rule reads a response's `Accept` as well as a request's, and
    /// §12.5.1 gives that one a meaning of its own rather than treating it as a
    /// stray request field. So the peer answerable for a defect is the one
    /// whose section it was read from: presuming the client made a malformed
    /// response `Accept` the client's defect, which is a claim about text the
    /// client never wrote.
    /// cite(RFC 9110 § 12.5.1): "The "Accept" header field can be used by user agents to specify their preferences regarding response media types."
    /// cite(RFC 9110 § 12.5.1): "When sent by a server in a response, Accept provides information about which content types are preferred in the content of a subsequent request to the same resource."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Accept: text/html",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a media type parameter, then the weight)"),
                snippet: "Accept: text/*;q=0.8, application/json;charset=utf-8;q=0.9",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a comma inside a quoted value is not a separator)"),
                snippet: "Accept: text/html;foo=\"a,b\", */*;q=0.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the asterisk names a type or a subtype, not a pair)"),
                snippet: "Accept: *",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a wildcard type ranges over nothing without a wildcard subtype)"),
                snippet: "Accept: */json",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(no subtype)"),
                snippet: "Accept: text; q=0.8",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a qvalue has at most three digits after the point)"),
                snippet: "Accept: text/html; q=1.0000",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the weight closes a media-range)"),
                snippet: "Accept: text/html; q=0.5; charset=utf-8",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a second \"q\" is a second weight, not a parameter)"),
                snippet: "Accept: text/html; q=0.5; q=0.8",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a parameter is a name, an \"=\", and a value)"),
                snippet: "Accept: text/html; charset",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the quoting never closes)"),
                snippet: "Accept: text/html; foo=\"unterminated",
            },
        ]
    }
}

impl Rule for AcceptHeaderMediaTypeSyntax {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own, the finding it yields is kept, and it
        // is blamed on the peer whose section it was read from. §12.5.1 gives
        // the response's `Accept` a meaning of its own — the media types
        // preferred in a subsequent request — so the server wrote it, and a
        // defect in it is the server's. Reading the request first and stopping
        // there left a malformed response `Accept` unread whenever the request
        // carried one of its own.
        let mut out = Vec::new();
        {
            // The list grammar, and the one production every branch below is a
            // piece of. A member is a media-range and at most one weight; the
            // media-range carries the parameters.
            // cite(RFC 9110 § 12.5.1): "Accept = #( media-range [ weight ] )"
            // cite(RFC 9110 § 12.5.1): "Each media-range might be followed by optional applicable media type parameters (e.g., charset), followed by an optional "q" parameter for indicating a relative weight (Section 12.4.2)."
            // One member's reading. Each member is a second preference the
            // sender stated, and while this sat inside the walk it was never
            // read once the first member had anything wrong with it. Inside a
            // member the type, the subtype and each parameter are written
            // separately, so each answers for itself; only a member that is no
            // `type "/" subtype` pair at all ends here, having nothing for a
            // parameter to hang off.
            let member_defect = |hdr: &str,
                                 member: &str,
                                 party: crate::lint::Party|
             -> Vec<Violation> {
                // Quote-aware for the same reason: a `;` inside a quoted value
                // does not start a parameter.
                let mut parts =
                    crate::helpers::list::split_semicolons_respecting_quotes(member).into_iter();
                // `OWS`, not `str::trim`: the `;` this split on prints `OWS`
                // around it and nothing wider, and on a value read one `char`
                // per octet `str::trim` removes %xA0 and %x85 — which are
                // `obs-text`, and no `subtype` admits one.
                // cite(RFC 9110 § 5.6.6): "parameters      = *( OWS ";" OWS [ parameter ] )"
                // cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
                let media = crate::helpers::headers::trim_ows(parts.next().unwrap_or(""));
                let mut out = Vec::new();

                // A bare asterisk is none of the three shapes, and it needs
                // no branch of its own to say so: it holds no `/`, so the
                // reader below refuses it for the same arithmetic reason it
                // refuses `text`, and the message quotes the value back. It
                // had one, reporting "invalid media-range" under §12.5.1's
                // sentence about what the asterisk ranges over — which
                // explains what `*` would have meant somewhere else rather
                // than what is wrong with it here.
                // cite(RFC 9110 § 12.5.1): "media-range    = ( "*/*" / ( type "/" "*" ) / ( type "/" subtype ) ) parameters"

                if media != "*/*" {
                    // The three ways a value is no `type "/" subtype` pair
                    // at all are the shared reader's, and it is the reader
                    // `content_type_valid` asks the same question of: a
                    // member with nothing in it, one with no `/`, and one
                    // with a `/` and an empty half. The ids are the
                    // catalogue's and the wording is this rule's, because
                    // the reader answers about a `media-type` and only the
                    // caller knows it was cut out of an `Accept` member.
                    //
                    // A member that is all parameters reaches the first of
                    // those: `[ weight ]` is optional and the media-range
                    // is not.
                    // cite(RFC 9110 § 8.3.1): "media-type = type "/" subtype parameters type       = token subtype    = token"
                    let parsed = match crate::helpers::media_type::parse_media_type(media) {
                        Ok(parsed) => parsed,
                        Err(defect) => {
                            let message = match defect {
                                MediaTypeError::Empty => {
                                    format!("Empty media-range in {} header", hdr)
                                }
                                MediaTypeError::SlashMissing => format!(
                                    "Invalid media-range '{}' in {} header: missing '/'",
                                    media, hdr
                                ),
                                MediaTypeError::PartEmpty => format!(
                                    "Invalid media-range '{}' in {} header: empty type or subtype",
                                    media, hdr
                                ),
                            };
                            // A member that is no `media-range` at all ends
                            // here. The parameters hang off the media-range in
                            // `( type "/" subtype ) parameters`, so with no
                            // pair for them to hang off there is nothing for a
                            // parameter finding to be about — the same reading
                            // `alt-value` makes of its own `alternative`.
                            return vec![ctx
                                .by(party)
                                .report_with(media_type_error(defect), message)];
                        }
                    };
                    {
                        // Both halves are `token`, and the reader leaves
                        // them exactly as written — it trims the whole
                        // value and the run before the first `;`, where
                        // `parameters` prints `OWS`, and nothing between a
                        // type and its subtype, where the production prints
                        // none. So `text /html` arrives here as a `type` of
                        // `text ` and the scan below names the space. A
                        // separate whitespace check used to stand in front
                        // of the parse for that case, from when the reader
                        // did trim each half; it reported the same octet
                        // under a sentence rendered at the site instead of
                        // under the id the scan draws.
                        // The subtype is exempted when it is the literal
                        // asterisk, since that is the wildcard rather than
                        // a name.
                        //
                        // None of the three ends the member: the parameters
                        // after a malformed half are still parameters of a
                        // pair, and `te@xt/plain;a=` has an empty `a` to
                        // correct whatever the type is.
                        if let Some(c) =
                            crate::helpers::token::find_invalid_token_char(parsed.type_)
                        {
                            out.push(ctx.by(party).report_with(
                                token_character(c),
                                format!(
                                    "Invalid token {} in media type '{}' of {}",
                                    crate::helpers::shown::describe_char(c),
                                    crate::helpers::shown::shown_in_finding(parsed.type_),
                                    hdr
                                ),
                            ));
                        }
                        // A wildcard type with a concrete subtype is not one of
                        // the shapes the asterisk has a meaning in. This is a
                        // judgement about the prose, not a reading of the ABNF:
                        // `type` is a `token` and `*` is a `tchar`, so `*/json`
                        // does derive from `type "/" subtype`. But §12.5.1 gives
                        // the asterisk exactly two jobs — all media types, or
                        // all subtypes of one type — and this is neither, so
                        // there is nothing a recipient could match it against.
                        // `content_type_valid` takes the same
                        // position on the same shape in Content-Type.
                        if parsed.type_ == "*" {
                            out.push(ctx.by(party).report_with(&MEDIA_RANGE_WILDCARD_INVALID, format!(
                                        "Media-range '{}' in {} header names the type '*' beside a concrete subtype: `*` is a tchar, so the grammar admits it, but the asterisk groups media types only as '*/*' (all of them) or 'type/*' (all subtypes of one type), and no media type is named '*', so the range matches nothing a recipient has",
                                        media, hdr
                                    )));
                        }
                        if parsed.subtype != "*" {
                            if let Some(c) =
                                crate::helpers::token::find_invalid_token_char(parsed.subtype)
                            {
                                out.push(ctx.by(party).report_with(
                                    token_character(c),
                                    format!(
                                        "Invalid token {} in media subtype '{}' of {}",
                                        crate::helpers::shown::describe_char(c),
                                        crate::helpers::shown::shown_in_finding(parsed.subtype),
                                        hdr
                                    ),
                                ));
                            }
                        }
                    }
                }

                // One finding per parameter. `parameters = *( OWS ";" OWS
                // [ parameter ] )` writes them beside each other rather than
                // inside each other, so a media-range naming two of them badly
                // is two things to correct — and the walk over the members
                // above was closed while this one, one level down inside a
                // member, still answered once. Each parameter's own reading is
                // still a chain: a name that is not a token and a value that is
                // not a word are two readings of one `parameter`, and the
                // second reads text the first has already condemned.
                let mut weight_seen = false;
                for p in parts {
                    // `OWS` and only `OWS`: `str::trim` also took %xA0 and %x85,
                    // and `;<%xA0>q=1` read as a second weight.
                    let p = crate::helpers::headers::trim_ows(p);
                    if p.is_empty() {
                        continue;
                    }
                    // The weight closes the member. `Accept = #( media-range
                    // [ weight ] )` puts it after the media-range, and the
                    // media-range is what carries the parameters, so a
                    // parameter after `q=` derives from nothing in this
                    // grammar. RFC 9110 removed the production that used to
                    // allow it and states the consequence as a SHOULD.
                    // cite(RFC 9110 § 12.5.1): "The accept extension grammar (accept-params, accept-ext) has been removed because it had a complicated definition, was not being used in practice, and is more easily deployed through new header fields."
                    // cite(RFC 9110 § 12.5.1): "Senders using weights SHOULD send "q" last (after all media-range parameters)."
                    //
                    // Stated once, and it ends the walk: what is wrong is
                    // where the weight sits, which is one property of the
                    // member and one edit to make. Everything past the weight
                    // derives from nothing in this grammar, so reading it as a
                    // parameter would be reading text no production admits.
                    //
                    // **Everything past the weight except another `q`.** The
                    // name is what decides, and it decides before the segment
                    // is parsed as a parameter at all, because in this field
                    // there is no parameter of that name to parse: the registry
                    // disallows one, and a recipient is told to read any
                    // parameter so named as the weight wherever it sits. So a
                    // member writing `q` twice has written two weights and no
                    // parameter, and `[ weight ]` brackets one — the same
                    // sentence the three sibling fields already say about their
                    // own bracket, in the field whose rule declares the entry.
                    // Naming it a parameter sent an operator after a grammar
                    // that was removed when what they wrote was a second
                    // preference.
                    // cite(RFC 9110 § 12.5.1): "Note: Use of the "q" parameter name to control content negotiation would interfere with any media type parameter having the same name. Hence, the media type registry disallows parameters named "q"."
                    // cite(RFC 9110 § 12.5.1): "Recipients SHOULD process any parameter named "q" as weight, regardless of parameter ordering."
                    if weight_seen {
                        // Ahead of `parameter_of`, which answers about a
                        // `parameter`: the name is read here as the recipient
                        // reads it, up to the first `=` and with the `OWS` its
                        // neighbours may carry taken off, so that `Q=0.8` and a
                        // `q` written without its `=` are both the weight this
                        // member already has.
                        let name = crate::helpers::headers::trim_ows(
                            p.split_once('=').map_or(p, |(n, _)| n),
                        );
                        if name.eq_ignore_ascii_case("q") {
                            out.push(ctx.by(party).report_with(
                                &WEIGHT_DUPLICATED,
                                format!(
                                    "More than one weight in {} member '{}': §12.5.1 brackets one",
                                    hdr, member
                                ),
                            ));
                            return out;
                        }
                        out.push(ctx.by(party).report_with(&MEDIA_RANGE_PARAMETER_FORBIDDEN, format!(
                                    "Parameter '{}' follows the weight of media-range '{}' in {} header: the weight closes a media-range, and the extension parameters that once came after it were removed from the grammar",
                                    crate::helpers::shown::shown_in_finding(p), crate::helpers::shown::shown_in_finding(media), hdr
                                )));
                        return out;
                    }
                    // A parameter is a name, an "=", and a value; none of the
                    // three is optional, so a bare word among the parameters is
                    // not a parameter with a missing value but not a parameter
                    // at all. The split and the two `OWS` trims are the shared
                    // walk's; the whitespace beside the `=` it hands back is
                    // this rule's published leniency, read and dropped here so
                    // that the paragraph saying so is a statement about the code.
                    let Some(parsed) = crate::helpers::parameter::parameter_of(p) else {
                        continue;
                    };
                    let parsed = match parsed {
                        Ok(parsed) => parsed,
                        Err(ParameterDefect::NoEquals(_)) => {
                            out.push(ctx.by(party).report_with(
                                &PARAMETER_EQUALS_MISSING,
                                format!(
                                    "Invalid parameter '{}' of media-range '{}' in {} header: missing '='",
                                    p, media, hdr
                                ),
                            ));
                            continue;
                        }
                    };
                    let k = parsed.name;
                    let v = parsed.value;
                    // `token = 1*tchar`, so a name with no characters is not a
                    // name. Scanning for an invalid character cannot see this:
                    // an empty string has no invalid character in it, and
                    // `; =value` passed on exactly that reasoning.
                    // (`token = 1*tchar` is under apycite's 20-character floor
                    // on its own; the production is quoted whole on the ids
                    // the `token` subject carries.)
                    // cite(RFC 9110 § 5.6.6): "parameter-name  = token"
                    if k.is_empty() {
                        out.push(ctx.by(party).report_with(&TOKEN_EMPTY, format!(
                                    "Empty parameter name in '{}' of media-range '{}' in {} header: a token is one or more characters",
                                    p, media, hdr
                                )));
                        continue;
                    }
                    if let Some(c) = crate::helpers::token::find_invalid_token_char(k) {
                        out.push(ctx.by(party).report_with(
                            token_character(c),
                            format!(
                                "Invalid character {} in parameter name '{}' of media-range '{}' in {} header",
                                crate::helpers::shown::describe_char(c), crate::helpers::shown::shown_in_finding(k), crate::helpers::shown::shown_in_finding(media), hdr
                            ),
                        ));
                        continue;
                    }

                    // The weight's name is matched without regard to case
                    // because §12.4.2 defines it that way, and it is looked for
                    // among all the parameters because §12.5.1 tells recipients
                    // to find it wherever it sits.
                    // cite(RFC 9110 § 12.4.2): "The content negotiation fields defined by this specification use a common parameter, named "q" (case-insensitive), to assign a relative "weight" to the preference for that associated kind of content."
                    // cite(RFC 9110 § 12.5.1): "Recipients SHOULD process any parameter named "q" as weight, regardless of parameter ordering."
                    if k.eq_ignore_ascii_case("q") {
                        weight_seen = true;
                        // The one `=` in this loop that is not a
                        // `parameter`'s. § 5.6.6's Note is what six rules
                        // reading a media type publish a leniency about,
                        // and the whitespace this rule trims elsewhere
                        // answers to it — but a `q` is the `weight`, whose
                        // production prints both of its `OWS` *before*
                        // `"q="` and nothing optional inside the literal.
                        // Two sentences about the same three characters,
                        // and the parameter's name is what chooses.
                        // cite(RFC 9110 § 12.4.2, label: the weight production): "weight = OWS ";" OWS "q=" qvalue"
                        if parsed.whitespace_beside_equals {
                            out.push(ctx.by(party).report_with(&WEIGHT_EQUALS_WHITESPACE_FORBIDDEN, format!(
                                        "Parameter '{}' of media-range '{}' in {} header writes whitespace around the weight's '='; the weight is OWS \";\" OWS \"q=\" qvalue, which admits none there",
                                        p, media, hdr
                                    )));
                            continue;
                        }
                        // The three-digit cap and the asymmetry between the
                        // two branches are both in the production, and the
                        // helper owns it — this rule does not keep a second
                        // copy. The MUST NOT is the sender-side statement of
                        // the same bound, and it is senders this rule reports.
                        // cite(RFC 9110 § 12.4.2): "A sender of qvalue MUST NOT generate more than three digits after the decimal point."
                        if !crate::helpers::qvalue::valid_qvalue(v) {
                            out.push(ctx.by(party).report_with(
                                &QVALUE_MALFORMED,
                                format!(
                                    "Invalid qvalue '{}' on media-range '{}' in {} header",
                                    crate::helpers::shown::shown_in_finding(v),
                                    crate::helpers::shown::shown_in_finding(media),
                                    hdr
                                ),
                            ));
                            continue;
                        }
                    } else {
                        // Here the whitespace beside the `=` *is* the
                        // parameter's, and the sentence that governs it is
                        // the Note rather than the weight's production. Both
                        // sentences forbid the octet, so the branch chooses
                        // which one the finding cites, not whether there is
                        // one.
                        // cite(RFC 9110 § 5.6.6): "Note: Parameters do not allow whitespace (not even "bad" whitespace) around the "=" character."
                        if parsed.whitespace_beside_equals {
                            out.push(ctx.by(party).report_with(&PARAMETER_EQUALS_WHITESPACE_FORBIDDEN, format!(
                                        "Parameter '{}' of media-range '{}' in {} header writes whitespace beside its '='; parameters do not allow whitespace around that character, not even \"bad\" whitespace",
                                        p, media, hdr
                                    )));
                            continue;
                        }

                        // `parameter-value` is `( token / quoted-string )`, and
                        // the alternation is read by the helper that owns it.
                        // Each half's defect is named after the half, which is
                        // why the three arms below report three subjects.
                        match crate::helpers::word::token_or_quoted_string(v) {
                            Ok(_) => {}
                            // The same shape the parameter *name* above was
                            // corrected for, left standing on the value half:
                            // `a/b;x=` reached a `tchar` scan, which finds no
                            // invalid character in the empty string and called it
                            // clean. Neither alternative derives the empty string
                            // -- `token = 1*tchar`, and the shortest
                            // `quoted-string` is its two DQUOTEs -- so the value
                            // as written derives from no `parameter-value`.
                            // (`x=""` is a different value and still conforms.)
                            Err(WordDefect::Empty) => {
                                out.push(ctx.by(party).report_with(&PARAMETER_VALUE_EMPTY, format!(
                                            "Empty parameter value in '{}' of media-range '{}' in {} header: a parameter-value is a token or a quoted-string, and neither derives the empty string",
                                            p, media, hdr
                                        )));
                            }
                            Err(WordDefect::NotQuotedString(defect)) => {
                                out.push(ctx.by(party).report_with(
                                    quoted_string_defect(defect),
                                    format!(
                                        "Invalid quoted-string parameter '{}' of media-range '{}' in {} header: {}",
                                        crate::helpers::shown::shown_in_finding(p),
                                        crate::helpers::shown::shown_in_finding(media),
                                        hdr,
                                        defect.message(v)
                                    ),
                                ));
                            }
                            Err(WordDefect::NotToken(c)) => {
                                // The whole parameter as written, not the
                                // value half alone: two parameters of one
                                // media-range can carry the same bad value,
                                // and a sentence naming only the value is one
                                // sentence printed twice with nothing in it to
                                // say which parameter to go and edit.
                                out.push(ctx.by(party).report_with(
                                    token_character(c),
                                    format!(
                                        "Invalid token {} in the value of parameter '{}' of media-range '{}' in {} header",
                                        crate::helpers::shown::describe_char(c),
                                        crate::helpers::shown::shown_in_finding(p),
                                        crate::helpers::shown::shown_in_finding(media),
                                        hdr
                                    ),
                                ));
                            }
                        }
                    }
                }
                out
            };

            let check_val = |hdr: &str, val: &str, party: crate::lint::Party| -> Vec<Violation> {
                // One finding per member. `#( media-range [ weight ] )` states
                // one preference per position, so a value offering three
                // malformed media-ranges is three preferences the operator has
                // to correct, and a walk that returned at the first told them
                // about one.
                let mut found = Vec::new();
                // A field line holding no element at all is the `#` construct's
                // zero-element list, and §12.5.1 has a meaning for it — a sender
                // that accepts anything. Only the *bracketing* is a recipient's
                // tolerance; an absent list is not an empty element, and the walk
                // below would otherwise read `Accept:` as one member the sender
                // left blank.
                // cite(RFC 9110 § 5.6.1.2): "#element => [ element ] *( OWS "," OWS [ element ] )"
                // cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
                if crate::helpers::headers::trim_ows(val).is_empty() {
                    return found;
                }
                // Quote-aware, because a comma inside a quoted parameter value is
                // not a list separator. A raw `split(',')` cut such a value in half
                // and handed the halves on as members, so `text/html;foo="a,b"` —
                // a conforming header — was reported for the malformed
                // quoted-string the splitting had just created. An unbalanced quote
                // is still reported, and reported here: this is the rule that owns
                // a malformed Accept, so it names the defect rather than declining.
                for member in crate::helpers::list::split_commas_respecting_quotes(val) {
                    // An empty element is a *recipient's* tolerance and never a
                    // sender's licence. This rule used to skip one and say the
                    // production brackets each element, so `a, , b` conforms — but
                    // the bracketed expansion is §5.6.1.2's, written for the peer
                    // reading the value, and the expansion §5.6.1.1 gives the
                    // sender brackets nothing. So `text/html, , text/plain` is a
                    // comma the sender may not have written, and skipping it left
                    // the one MUST NOT this field's list construct carries with no
                    // reporter on the field the catalogue's own list subject names
                    // first.
                    // cite(RFC 9110 § 5.6.1.1): "1#element => element *( OWS "," OWS element )"
                    // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
                    // cite(RFC 9110 § 5.6.1.2): "Empty elements do not contribute to the count of elements present."
                    if member.is_empty() {
                        found.push(ctx.by(party).report_with(
                            &LIST_MEMBER_EMPTY,
                            format!(
                                "{} holds an empty list element; the field line reads '{}'. Every position in `#( media-range [ weight ] )` holds a media range, and a comma with nothing beside it holds none",
                                hdr, val
                            ),
                        ));
                        continue;
                    }
                    found.extend(member_defect(hdr, member, party));
                }
                found
            };

            // Every Accept field line, not just the first. `Accept` is a list
            // field, so a sender may spread its members over several lines and a
            // malformed member on the second is as malformed as one on the first —
            // it was simply never read.
            //
            // Each line is validated on its own rather than after recombining them,
            // which is not the same thing: an unbalanced quote in one line would
            // otherwise swallow the members of every line after it, and this rule
            // would report the first line's defect against the last line's text.
            let check_all = |hdr: &str,
                             headers: &hyper::HeaderMap,
                             party: crate::lint::Party|
             -> Vec<Violation> {
                let mut lines = Vec::new();
                for hv in headers.get_all("accept").iter() {
                    // Decoded from the raw octets rather than through `to_str`,
                    // which refuses `obs-text` — legal inside a `quoted-string`, so
                    // a value carrying one is a value this rule still has to judge.
                    // Skipping it meant a bare `*` sitting on the same line as an
                    // obs-text parameter was reported by nothing at all.
                    let val = crate::helpers::headers::field_line_as_written(hv);
                    lines.extend(check_val(hdr, &val, party));
                }
                lines
            };

            out.extend(check_all(
                "Accept",
                &tx.request.headers,
                crate::lint::Party::Client,
            ));

            if let Some(resp) = &tx.response {
                out.extend(check_all(
                    "Accept",
                    &resp.headers,
                    crate::lint::Party::Server,
                ));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &AcceptHeaderMediaTypeSyntax;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// **Every media-range the sender offered is answered.** `#( media-range
    /// [ weight ] )` states one preference per position, so a value offering
    /// three malformed ranges is three preferences to correct — and a walk that
    /// returned at the first told the operator about one.
    #[test]
    fn every_defective_member_is_reported() {
        let rule = AcceptHeaderMediaTypeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_header_media_type_syntax",
        ]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers.insert(
            "accept",
            hyper::header::HeaderValue::from_static("text/, image/png;q=x, audio/mp3;=1"),
        );
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            found.len(),
            3,
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    /// The media-range is `OWS`-trimmed after the split on `;`, not
    /// `str::trim`-trimmed, and the two differ only on a value read one `char`
    /// per octet. %xA0 is `obs-text` and no `subtype` admits one, so
    /// `text/html<%xA0>` is a finding — `str::trim` removed it and left a
    /// conforming media-range behind. Invisible while the value came through
    /// `from_utf8_lossy`, which spelled the octet U+FFFD and left it in place.
    #[test]
    fn an_obs_text_octet_is_part_of_the_media_range() {
        let rule = AcceptHeaderMediaTypeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_header_media_type_syntax",
        ]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_octet_pairs(&[(
            "accept",
            b"text/html\xA0".as_slice(),
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some(), "text/html carrying %xA0 drew nothing");
    }

    /// The same octet one walk further in, among the parameters, where the
    /// member above had already been fixed. Trimmed away, it left a parameter
    /// named `q`, which then read as a second weight or as a weight out of
    /// range; the parameter's name is `<%xA0>q`, which is no token.
    #[rstest]
    #[case::before_a_name(
        b"text/html;\xa0q=0.9",
        "token_character_forbidden",
        "qvalue_malformed"
    )]
    #[case::second_q(
        b"text/html;q=0.5;\xa0q=1",
        "media_range_parameter_forbidden",
        "weight_duplicated"
    )]
    #[case::q_out_of_range(b"text/html;\x85q=2", "token_character_forbidden", "qvalue_malformed")]
    #[case::after_a_weight(b"text/html;q=0.9\xa0", "qvalue_malformed", "weight_duplicated")]
    #[case::after_a_quoted_string(
        b"text/html;level=\"1\"\xa0",
        "quoted_string_trailing_character_forbidden",
        "weight_duplicated"
    )]
    fn an_obs_text_octet_beside_a_parameter_is_part_of_it(
        #[case] value: &[u8],
        #[case] drawn: &str,
        #[case] not_drawn: &str,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("accept", value)]);
        let found = crate::test_helpers::run_rule_all(
            &AcceptHeaderMediaTypeSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_header_media_type_syntax",
            ]),
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(ids.contains(&drawn), "{value:?} -> {ids:?}");
        assert!(!ids.contains(&not_drawn), "{value:?} -> {ids:?}");
    }

    /// A media-range is a media type in another field, and a member's parts now
    /// say so by name: the same value read as an `Accept` member and as a
    /// `Content-Type` draws one id, out of two rules that share no code on this
    /// path — this one walks the member itself, `content_type_valid` reads it
    /// through the media type helper.
    ///
    /// The same three characters, read under two sentences, and the parameter's
    /// name is the whole of what chooses between them. `weight = OWS ";" OWS
    /// "q=" qvalue` prints both of its `OWS` *before* the literal and nothing
    /// optional inside it; `parameter = parameter-name "=" parameter-value`
    /// prints none anywhere. Neither admits the octet, so this test is about
    /// which requirement the finding names, not about whether there is one.
    #[rstest]
    #[case("text/html; charset = utf-8", "parameter_equals_whitespace_forbidden")]
    #[case("text/html; charset =utf-8", "parameter_equals_whitespace_forbidden")]
    #[case("text/html; charset= utf-8", "parameter_equals_whitespace_forbidden")]
    #[case("text/html; q =0.5", "weight_equals_whitespace_forbidden")]
    #[case("text/html; q= 0.5", "weight_equals_whitespace_forbidden")]
    #[case("text/html; Q = 0.5", "weight_equals_whitespace_forbidden")]
    fn the_parameters_name_chooses_which_sentence_the_finding_cites(
        #[case] value: &str,
        #[case] id: &str,
    ) {
        let history = crate::transaction_history::TransactionHistory::empty();
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("accept", value)]);
        let found = crate::test_helpers::run_rule(
            &AcceptHeaderMediaTypeSyntax,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_header_media_type_syntax",
            ]),
        )
        .expect("a finding about the whitespace");
        assert_eq!(found.violation, id, "Accept: {value}");
    }

    /// Seven rows: both halves of the slash, and every position a parameter has.
    ///
    /// The whitespace row is the one the two paths used to answer differently.
    /// Both trimmed it, so both were silent; the flag they now read is the same
    /// flag, handed back by the same walk.
    #[rstest]
    #[case("te@xt/html", "token_character_forbidden")]
    #[case("text/ht@ml", "token_character_forbidden")]
    #[case("text/html; charset", "parameter_equals_missing")]
    #[case("text/html; =value", "token_empty")]
    #[case("text/html; charset=", "parameter_value_empty")]
    #[case("text/html; charset = utf-8", "parameter_equals_whitespace_forbidden")]
    #[case("text/html; param=\"unterminated", "quoted_string_delimiter_missing")]
    fn an_accept_member_and_a_content_type_report_one_id(#[case] value: &str, #[case] id: &str) {
        let history = crate::transaction_history::TransactionHistory::empty();

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("accept", value)]);
        let member = crate::test_helpers::run_rule(
            &AcceptHeaderMediaTypeSyntax,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_header_media_type_syntax",
            ]),
        )
        .expect("a finding about the Accept member");
        assert_eq!(member.violation, id, "Accept: {value}");

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", value)]);
        let field = crate::test_helpers::run_rule(
            &crate::rules::content_type_valid::ContentTypeValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_valid"]),
        )
        .expect("a finding about the Content-Type");
        assert_eq!(field.violation, id, "Content-Type: {value}");
    }

    /// The two findings that are this field's own, and the one that stopped
    /// being. `*` looks like the wildcard's defect and is not: it holds no `/`,
    /// so it fails the pair the same way `text` does — while `*/json` derives
    /// from the ABNF perfectly well and fails a sentence instead. Splitting the
    /// first on what the sender probably meant would be a guess with an id on
    /// it.
    ///
    /// **What follows the weight is two questions, and the name answers both.**
    /// A `charset` past the weight is the extension grammar § 12.5.1 removed; a
    /// second `q` is a second weight, because the registry disallows a media
    /// type parameter of that name and a recipient reads any parameter so named
    /// as the weight wherever it sits. The duplicate used to be reported as the
    /// first, which told the sender about a production they were not writing.
    /// The name is read as a recipient reads it — case-folded, and up to the
    /// `=` whether or not one was written — so all three spellings below are the
    /// weight this member already has.
    #[rstest]
    #[case("*", "media_type_malformed")]
    #[case("*/json", "media_range_wildcard_invalid")]
    #[case("*/*", "")]
    #[case("text/*", "")]
    #[case("text/html;q=0.5;charset=utf-8", "media_range_parameter_forbidden")]
    #[case("text/html;charset=utf-8;q=0.5", "")]
    #[case("text/html;q=0.5;q=0.8", "weight_duplicated")]
    #[case("text/html;Q=0.5;q=0.8", "weight_duplicated")]
    #[case("text/html;q=0.5;q", "weight_duplicated")]
    #[case("text/html;q=0.5, text/plain;q=0.1;q=0.2", "weight_duplicated")]
    fn the_asterisks_two_positions_and_the_parameter_past_the_weight(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let rule = AcceptHeaderMediaTypeSyntax;
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[("accept", value)]);
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_header_media_type_syntax",
            ]),
        );
        match expected {
            "" => assert!(found.is_none(), "{value}: {found:?}"),
            id => assert_eq!(found.expect("a finding").violation, id, "{value}"),
        }
    }

    /// The four ways a member fails to be a `type "/" subtype` pair at all, and
    /// the ids they draw now that the shared reader answers all four. Three
    /// were rendered sentences at this rule's own sites; the fourth was a
    /// whitespace check standing in front of the parse, left over from when
    /// `parse_media_type` trimmed each half — it does not, so the space is
    /// inside the `type` when the character scan reaches it.
    #[rstest]
    #[case(";q=0.5", "media_type_empty")]
    #[case("text", "media_type_malformed")]
    #[case("text/", "media_type_malformed")]
    #[case("/plain", "media_type_malformed")]
    #[case("text /html", "token_whitespace_or_control_forbidden")]
    #[case("text/ html", "token_whitespace_or_control_forbidden")]
    fn a_member_that_is_no_pair_draws_the_shared_readers_ids(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let rule = AcceptHeaderMediaTypeSyntax;
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[("accept", value)]);
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_header_media_type_syntax",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, expected, "{value}");
    }

    #[rstest]
    #[case(Some("text/html"), false)]
    #[case(Some("text/*;q=0.8, application/json;q=0.9"), false)]
    #[case(Some("*/*;q=0.1"), false)]
    #[case(Some("application/json; charset=utf-8"), false)]
    #[case(Some("type/*;q=0.5"), false)]
    #[case(Some("text/html; param=token-with-hyphen"), false)]
    #[case(Some("text/html; param=\"ok\""), false)]
    #[case(Some("text/html; param=\"a\\\"b\""), false)]
    #[case(Some("text/*; param=\"ok\""), false)]
    #[case(Some("*"), true)]
    #[case(Some("text; q=0.8"), true)]
    #[case(Some("text/html; q=1.0000"), true)]
    #[case(Some("*/*; q=1.0000"), true)]
    #[case(Some("text/; q=0.8"), true)]
    #[case(Some("te@xt/html"), true)]
    #[case(Some("text/ht@ml"), true)]
    #[case(Some("text/html; charset"), true)]
    #[case(Some("text/html; param=\"unterminated"), true)]
    #[case(Some("text/html; bad name=value"), true)]
    #[case(Some("application/json; charset=bad@"), true)]
    // A comma or semicolon inside a quoted parameter value is not a separator.
    // Splitting on it produced the very malformed quoted-string it then
    // reported, out of a header that is conforming.
    #[case(Some("text/html;foo=\"a,b\""), false)]
    #[case(Some("text/html;foo=\"a;b\""), false)]
    #[case(Some("text/html;foo=\"a,b\", application/json"), false)]
    // Quoting that never closes is still a finding, and it is this rule's:
    // nothing downstream can read the members once the quoting breaks.
    #[case(Some("text/html;foo=\"a, application/json"), true)]
    // An empty list element is a recipient's tolerance and a sender's MUST NOT,
    // and this rule reads the sender. It used to skip one on §5.6.1.2's bracketed
    // expansion, which is the expansion written for the peer *reading* the value.
    #[case(Some("text/html, , application/json"), true)]
    #[case(Some("text/html,,application/json"), true)]
    #[case(Some("text/html,"), true)]
    #[case(Some(",text/html"), true)]
    // A field line holding no element at all is the zero-element list the `#`
    // construct generates, not an element left blank.
    #[case(Some(""), false)]
    #[case(Some("   "), false)]
    // A wildcard type with a concrete subtype names no set a recipient could
    // match against. The two shapes the asterisk does have still pass.
    #[case(Some("*/json"), true)]
    #[case(Some("text/html, */json"), true)]
    #[case(Some("*/*"), false)]
    #[case(Some("text/*"), false)]
    // The weight closes a media-range; the extension parameters that used to
    // follow it were removed from the grammar. A second `q` is not one of those
    // — it is a second weight, and which entry says so is asked by
    // `the_asterisks_two_positions_and_the_parameter_past_the_weight`, because
    // `true` here was satisfied by the wrong one for as long as it stood alone.
    #[case(Some("text/html;q=0.5;charset=utf-8"), true)]
    #[case(Some("text/html;q=0.5;q=0.8"), true)]
    #[case(Some("text/html;charset=utf-8;q=0.5"), false)]
    #[case(Some("text/html;charset=utf-8;q=0.5, text/plain;q=1"), false)]
    // The weight closes its own member, not the ones after it.
    #[case(Some("text/html;q=0.5, text/plain;charset=utf-8"), false)]
    // `token = 1*tchar`: a name with no characters is not a name, and scanning
    // for an invalid character cannot notice that there are none.
    #[case(Some("text/html; =value"), true)]
    // The same shape on the value half, which the audit that fixed the name half
    // left standing: `parameter-value = ( token / quoted-string )` derives no
    // empty string either, and `charset=` used to be clean for exactly the
    // reason `=value` used to be. `""` is a different value and conforms.
    #[case(Some("text/html; charset="), true)]
    #[case(Some("text/html; charset=\"\""), false)]
    // No whitespace inside a media-range. The OWS in these grammars sits around
    // list elements and around the `;`, never between a type and its subtype.
    #[case(Some("text /html"), true)]
    #[case(Some("text/ html"), true)]
    #[case(Some("*/ *"), true)]
    // OWS around the member and around the parameter separator is legal.
    #[case(Some(" text/html , application/json ; q=0.5"), false)]
    #[case(None, false)]
    fn check_accept_request(
        #[case] accept: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = AcceptHeaderMediaTypeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_header_media_type_syntax",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = accept {
            // Some test cases include control characters; construct header value from bytes in that case
            if v.chars()
                .any(|c| c == '\x01' || c == '\x7f' || c.is_control())
            {
                let mut hm = hyper::HeaderMap::new();
                let hv = hyper::header::HeaderValue::from_bytes(v.as_bytes())
                    .expect("should construct non-utf8 header");
                hm.insert("accept", hv);
                tx.request.headers = hm;
            } else {
                tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("accept", v)]);
            }
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some());
        } else {
            assert!(v.is_none());
        }
        Ok(())
    }

    /// Every published snippet is run through the rule, and each NonCompliant
    /// one is pinned to the finding it illustrates. The old NonCompliant
    /// example bundled four different defects into one snippet, of which a
    /// rule can only ever report the first — so three of them were published
    /// as illustrations of nothing.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = AcceptHeaderMediaTypeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let reasons: [(&str, &str); 8] = [
            ("Accept: *", "Invalid media-range '*'"),
            (
                "Accept: */json",
                "names the type '*' beside a concrete subtype",
            ),
            ("Accept: text; q=0.8", "missing '/'"),
            ("Accept: text/html; q=1.0000", "Invalid qvalue"),
            (
                "Accept: text/html; q=0.5; charset=utf-8",
                "follows the weight",
            ),
            ("Accept: text/html; q=0.5; q=0.8", "More than one weight"),
            ("Accept: text/html; charset", "missing '='"),
            (
                "Accept: text/html; foo=\"unterminated",
                "Invalid quoted-string parameter",
            ),
        ];

        for ex in rule.examples() {
            let (k, v) = ex
                .snippet
                .split_once(": ")
                .unwrap_or_else(|| panic!("example is not `Name: value`: {:?}", ex.snippet));
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(k, v)]);
            let found = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule rejects its Compliant example {:?}: {found:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    let found = found.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {:?}", ex.snippet)
                    });
                    let expected = *reasons
                        .iter()
                        .find(|(s, _)| *s == ex.snippet)
                        .map(|(_, reason)| reason)
                        .unwrap_or_else(|| {
                            panic!(
                                "NonCompliant example {:?} has no expected finding here",
                                ex.snippet
                            )
                        });
                    assert!(
                        found.message.contains(expected),
                        "NonCompliant example {:?} should fail with {expected:?}: {found:?}",
                        ex.snippet
                    );
                }
            }
        }
    }

    #[test]
    fn message_and_id() {
        let rule = AcceptHeaderMediaTypeSyntax;
        assert_eq!(rule.id(), "accept_header_media_type_syntax");
        // `Both`: the rule reads a response's Accept as well as a request's,
        // and §12.5.1 gives that one a meaning of its own.
        assert!(!rule.needs_response());
    }

    /// The empty-value branch, pinned rather than merely asserted to exist. A
    /// case that only checks `is_some()` cannot see a message whose subject and
    /// verb phrase disagree, and this one has to name the value half so it is
    /// not read as the parameter-name finding twelve lines above it.
    #[test]
    fn the_empty_parameter_value_finding_names_the_value_half() {
        let rule = AcceptHeaderMediaTypeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_header_media_type_syntax",
        ]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept", "text/html; charset=")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("an empty parameter-value derives from neither alternative");
        assert_eq!(
            v.message,
            "Empty parameter value in 'charset=' of media-range 'text/html' in Accept header: a parameter-value is a token or a quoted-string, and neither derives the empty string"
        );
    }

    /// Every finding one `Accept` value draws, in reader order.
    fn all_accept(value: &str) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("accept", value)]);
        crate::test_helpers::run_rule_all(
            &AcceptHeaderMediaTypeSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_header_media_type_syntax",
            ]),
        )
    }

    /// **Every defective parameter of one media-range is answered.**
    /// `parameters = *( OWS ";" OWS [ parameter ] )` writes them beside each
    /// other, so a media-range naming two badly is two things to correct. The
    /// walk over `#( media-range [ weight ] )` was closed already; this is the
    /// repetition one level down inside a member.
    #[test]
    fn every_defective_parameter_of_one_media_range_is_reported() {
        let found = all_accept("text/html;a=@;b=@");
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found
            .iter()
            .all(|v| v.violation == "token_character_forbidden"));
        assert_ne!(found[0].message, found[1].message);
        assert!(
            found[0].message.contains("parameter 'a=@'"),
            "{:?}",
            found[0].message
        );
        assert!(
            found[1].message.contains("parameter 'b=@'"),
            "{:?}",
            found[1].message
        );
    }

    /// A malformed half of the pair does not end the media-range: its
    /// parameters are still written, and still read. The type, the subtype and
    /// the wildcard each returned before the parameter walk, so the empty `a`
    /// here was reported by nothing.
    #[rstest]
    #[case("te@xt/plain;a=", &["token_character_forbidden", "parameter_value_empty"])]
    #[case("text/pl@in;a=", &["token_character_forbidden", "parameter_value_empty"])]
    #[case("*/json;a=", &["media_range_wildcard_invalid", "parameter_value_empty"])]
    #[case(
        "te@xt/pl@in;a=",
        &["token_character_forbidden", "token_character_forbidden", "parameter_value_empty"]
    )]
    // One parameter's `=`, name and value are still a chain answered once.
    #[case("text/plain;a =b@", &["parameter_equals_whitespace_forbidden"])]
    fn a_malformed_half_does_not_hide_the_parameters(#[case] value: &str, #[case] ids: &[&str]) {
        let found = all_accept(value);
        let found_ids: Vec<&str> = found.iter().map(|v| &*v.violation).collect();
        assert_eq!(found_ids, ids, "{value}: {found:?}");
    }

    /// Two media-ranges writing the same defective parameter are two sentences
    /// that can be told apart, because each names the media-range it is about.
    #[test]
    fn two_media_ranges_with_the_same_bad_parameter_name_their_own() {
        let found = all_accept("text/html;a=@, text/plain;a=@");
        assert_eq!(found.len(), 2, "{found:?}");
        assert_ne!(found[0].message, found[1].message);
        assert!(
            found[0].message.contains("media-range 'text/html'"),
            "{:?}",
            found[0].message
        );
        assert!(
            found[1].message.contains("media-range 'text/plain'"),
            "{:?}",
            found[1].message
        );
    }

    /// A member that is no `media-range` at all still answers once: the
    /// parameters hang off the `type "/" subtype` pair, and with no pair there
    /// is nothing for a parameter finding to be about.
    #[test]
    fn a_member_that_is_no_media_range_ends_at_that() {
        let found = all_accept("texthtml;a=@;b=@");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["media_type_malformed"],
            "{found:?}"
        );
    }

    /// A parameter past the weight is stated once and ends the reading. What is
    /// wrong is where the weight sits — one property of the member and one edit
    /// — and everything after it derives from nothing this grammar prints.
    #[test]
    fn parameters_after_the_weight_are_one_finding() {
        let found = all_accept("text/html;q=0.5;a=1;b=2");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["media_range_parameter_forbidden"],
            "{found:?}"
        );
    }

    /// The other direction: a media-range carrying several well-formed
    /// parameters and a weight draws nothing at all.
    #[test]
    fn a_conforming_media_range_with_several_parameters_is_silent() {
        assert!(all_accept("text/html;level=1;charset=utf-8;q=0.5").is_empty());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_header_media_type_syntax",
        ]);
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// A malformed member on the second Accept line is as malformed as one on
    /// the first; only the first was ever read.
    #[rstest]
    #[case(&["text/html", "*"], true)]
    #[case(&["*", "text/html"], true)]
    #[case(&["text/html", "application/json;q=0.5"], false)]
    // Each line is validated on its own, so an unbalanced quote is reported
    // against the line that carries it and does not swallow the next one.
    #[case(&["text/html;foo=\"x", "application/json"], true)]
    fn every_accept_field_line_is_read(#[case] values: &[&str], #[case] expect_violation: bool) {
        let rule = AcceptHeaderMediaTypeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction();
        let pairs: Vec<(&str, &str)> = values.iter().map(|v| ("accept", *v)).collect();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(v.is_some(), expect_violation, "{values:?} -> {v:?}");
    }

    /// obs-text is legal inside a quoted-string, so this is a value the rule
    /// still has to judge — and it carries a bare `*`, which is not a
    /// media-range. `to_str` refused the whole line and the `*` went unreported.
    #[test]
    fn obs_text_does_not_hide_the_rest_of_the_line() {
        use hyper::header::HeaderValue;
        let rule = AcceptHeaderMediaTypeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers.insert(
            "accept",
            HeaderValue::from_bytes(b"*, text/html;foo=\"\xe4\"").unwrap(),
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let v = v.expect("a bare '*' is not a media-range");
        assert!(v.message.contains("'*'"), "{v:?}");
    }

    #[test]
    fn check_accept_in_response() -> anyhow::Result<()> {
        let rule = AcceptHeaderMediaTypeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_header_media_type_syntax",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept", "text/html; q=1.0000")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        Ok(())
    }
}
