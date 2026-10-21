// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::{RFC_9113_8_2_2, RFC_9114_4_2};
use crate::violations::list::{LIST_MEMBER_EMPTY, RFC_9110_5_6_1_1};
use crate::violations::quoted_string::{QUOTED_STRING_DELIMITER_MISSING, RFC_9110_5_6_4};
use crate::violations::te::{RFC_9110_A, RFC_9112_7_4, TE_CHUNKED_FORBIDDEN};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::transfer_coding::{
    RFC_9112_7, RFC_9112_7_2, TRANSFER_CODING_PARAMETER_FORBIDDEN,
    TRANSFER_CODING_PARAMETER_MISSING, TRANSFER_CODING_UNREGISTERED,
};
use crate::violations::ViolationDef;

/// Every coding RFC 9112 says defines no parameters. The first five are § 7.2's
/// compression codings, defined there by reference to the content coding of the
/// same name -- the two `x-` forms are named as alternates rather than as a
/// general licence for an `x-` prefix. `chunked` is the sixth, and says it about
/// itself at the end of § 7.1.
const PARAMETERLESS_CODINGS: [&str; 6] = [
    "compress",
    "x-compress",
    "deflate",
    "gzip",
    "x-gzip",
    "chunked",
];

pub struct TransferCodingRegistered;

/// The transfer coding's name is a `token`, and this rule declares the three
/// ways one fails.
///
/// `transfer-coding = token *( OWS ";" OWS transfer-parameter )`, so a member
/// that is nothing but parameters names no coding — the `1*` floor, which is
/// arithmetic — and an octet outside `tchar` is the `token`'s defect wherever
/// it appears. The mirror rule reports the same ids for `content-coding` out of
/// two other fields.
///
/// What stays is the registry reading this rule is named for, `chunked` in a
/// `TE`, and the coding's parameters — which are `token BWS "=" BWS ( token /
/// quoted-string )`. Of those, a `Transfer-Encoding` member's `;` with no
/// parameter after it is read here, and so is each `transfer-parameter`, by
/// the shared reader; `TE`'s whole member syntax is `te_header_valid`'s.
static DECLARED: &[&ViolationDef] = &[
    &LIST_MEMBER_EMPTY,
    &TOKEN_EMPTY,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
    &QUOTED_STRING_DELIMITER_MISSING,
    &crate::violations::quoted_string::QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    &crate::violations::quoted_string::QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &crate::violations::quoted_string::QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    &crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED,
    &crate::violations::parameter::PARAMETER_EQUALS_MISSING,
    &crate::violations::parameter::PARAMETER_VALUE_EMPTY,
    &crate::violations::bws::BWS_FORBIDDEN,
    &TE_CHUNKED_FORBIDDEN,
    &TRANSFER_CODING_PARAMETER_FORBIDDEN,
    &TRANSFER_CODING_PARAMETER_MISSING,
    &TRANSFER_CODING_UNREGISTERED,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9112_6_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("6.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1",
    note: "Transfer-Encoding = #transfer-coding, and the 501 a recipient owes a coding it does not understand",
};
const RFC_9112_7_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("7.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1",
    note: "Chunked, which likewise defines no parameters",
};
const RFC_9110_10_1_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("10.1.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.4",
    note: "TE, and the grammar both fields share — including the quoted-string a transfer-parameter may carry",
};
const RFC_9113_8_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9113",
    section: Some("8.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1",
    note: "HTTP/2 carries content in DATA frames, and chunked cannot be used in it",
};
const RFC_9114_4_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9114",
    section: Some("4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1",
    note: "HTTP/3 defines no transfer codings and the Transfer-Encoding field must not be used",
};
const IANA_HTTP_PARAMETERS: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "IANA HTTP Parameters",
    section: None,
    url: "https://www.iana.org/assignments/http-parameters/http-parameters.xhtml#transfer-coding",
    note: "The registry this rule is named after and does not read: names are checked against the configured 'allowed' list instead",
};

impl RuleMeta for TransferCodingRegistered {
    fn id(&self) -> &'static str {
        "transfer_coding_registered"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
# The six names RFC 9112 defines: chunked (7.1) and the compression codings
# (7.2), which name x-compress and x-gzip beside compress and gzip. The registry
# also holds identity (withdrawn in an erratum to RFC 2616), left out so that
# using it is reported. "trailers" is registered as reserved and is not a coding
# name.
allowed = ["chunked", "compress", "x-compress", "deflate", "gzip", "x-gzip"]
"#
    }

    fn prepare(&self, cfg: &crate::config::Config) -> anyhow::Result<crate::rules::ResolvedRule> {
        // Entries are folded once at prepare time so the comparison site can fold
        // the wire value and be done. The fold is not a convenience: the names are
        // defined to be case-insensitive, so `GZIP` in a config file and `gzip` on
        // the wire are the same coding.
        // cite(RFC 9112 § 7): "All transfer-coding names are case-insensitive and ought to be registered within the HTTP Transfer Coding registry, as defined in Section 7.3."
        let allowed = crate::helpers::rule_config::parse_lowercased_list(
            cfg,
            self.id(),
            "allowed",
            "acceptable transfer-coding tokens",
            "['chunked','gzip','deflate']",
        )?;
        // The two standard keys, **after** this rule's own options, so a config
        // naming a bad option still fails on that option.
        crate::rules::validate_rule_table(cfg, self.id())?;
        Ok(crate::rules::ResolvedRule {
            state: Box::new(crate::helpers::rule_config::AllowedList { allowed }),
        })
    }

    fn description(&self) -> &'static str {
        "Validate `Transfer-Encoding` and `TE` header values: transfer-coding names must be syntactically valid `token`s and must appear in the configured `allowed` list. The `TE` header's `trailers` member is not a coding name and is skipped.\n\n**The rule is named after a registry it does not read.** Nothing here fetches IANA's HTTP Transfer Coding registry; names are compared against the configured `allowed` list, whose shipped default is the six names RFC 9112 defines: `chunked` (§7.1) and §7.2's compression codings, `compress`, `x-compress`, `deflate`, `gzip` and `x-gzip`. The two `x-` names are §7.2's own — it lists \"compress (and x-compress)\" and \"gzip (and x-gzip)\" — and the content codings they point to have a recipient consider each equivalent to the coding it aliases, so a recipient that understands `gzip` understands `x-gzip`, and the `501` below is not what either one earns. The registry marks both Deprecated, which is a note to a registrant rather than a sentence binding a sender. `identity` (withdrawn) is left out, so using it is reported. `trailers` is registered as reserved and never reaches the comparison. Widen or narrow the list to suit; an unregistered name is a configuration question, because RFC 9112 §7.3 puts registration behind IETF Review and no linter can stand in for that.\n\n**The strongest thing RFC 9112 §7 says about registration is \"ought to\"** — not MUST, not SHOULD. An unrecognised coding is therefore reported for its consequence rather than for disobedience: §6.1, \"A server that receives a request message with a transfer coding it does not understand SHOULD respond with 501 (Not Implemented).\"\n\n**Every field line of both fields is read**, since each is a list whose members may be spread across lines — and for `Transfer-Encoding` a second field line is the shape request smuggling arrives in, so reading only the first is the one omission this rule cannot afford. Values are decoded from the raw octets: an octet outside visible US-ASCII is not a `tchar`, so where a coding name belongs it is reported rather than used as a reason to skip the line.\n\n**Members are split on commas that are not inside a quoted-string.** `transfer-parameter = token BWS \"=\" BWS ( token / quoted-string )`, so `chunked;ext=\"a,b\"` is one coding carrying one parameter, not two members. Quoting that never closes leaves the members undelimitable. In `Transfer-Encoding` it is reported here rather than passed over, because no other rule reports a malformed `Transfer-Encoding`; in `TE` it is `te_header_valid`'s finding, since that rule owns the field's syntax, and the line is passed over.\n\n**`chunked` is reported in `TE` and only there.** RFC 9112 §7.4: \"A client MUST NOT send the chunked transfer coding name in TE; chunked is always acceptable for HTTP/1.1 recipients.\" It is a registered coding, so the registry check waves it through; this is the one place where a recognised name is still the wrong name. In `Transfer-Encoding` it is the ordinary case.\n\n**A parameter on a coding that defines none is reported.** RFC 9112 §7.2 defines `compress`, `x-compress`, `deflate`, `gzip` and `x-gzip`, states that they \"do not define any parameters\", and says their presence \"SHOULD be treated as an error\". §7.1 says the same of `chunked` in its own two sentences, so all six are covered. The `q` in `TE: deflate;q=0.5` is exempt — the grammar puts the `weight` outside `transfer-coding` and §7.3 calls it a pseudo-parameter — but `Transfer-Encoding` has no weight in its grammar, so a `q` there is an ordinary parameter. A coding you add to `allowed` is not reached: its parameters answer to whatever registered it.\n\n**Each `Transfer-Encoding` parameter is read against its production**, whatever the coding: a segment with no `=`, an empty or non-`token` name, whitespace beside the `=` (`BWS`, which a sender must not generate), and a value that is neither a `token` nor a `quoted-string` are each reported, through the reader `te_header_valid` reads `TE`'s parameters with.\n\n**An empty `Transfer-Encoding` list element is reported, and a field line holding no element at all is not.** §5.6.1.2 expands `#element` with every position bracketed and tells a recipient to ignore what that admits; §5.6.1.1 expands the same construct for a sender with nothing bracketed and forbids generating one. So `chunked,,gzip` is a comma the sender may not write, while a bare `Transfer-Encoding:` is the zero-element list `#transfer-coding` generates — and `TE:` is the spelling §7.4 gives a meaning of its own. `TE`'s empty *member* is silent here as well, because `te_header_valid` owns that field's syntax and reports the same comma.\n\n**HTTP/1.x only.** Transfer codings are HTTP/1.1's. HTTP/2 carries content in DATA frames and *\"The chunked transfer encoding defined in Section 7.1 of [HTTP/1.1] cannot be used in HTTP/2\"* (RFC 9113 §8.1); it forbids `Transfer-Encoding` and lets `TE` hold nothing but `trailers` (§8.2.2). HTTP/3 defines no transfer codings, and *\"the Transfer-Encoding header field MUST NOT be used\"* (RFC 9114 §4.1). `no_connection_specific_fields` reports the field, and every `TE` member other than `trailers`, on both; which coding a forbidden member names, and how it is spelt, is not a question the version leaves its sender. Each message is read against the version it travelled under."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9112_6_1,
            RFC_9112_7,
            RFC_9112_7_1,
            RFC_9112_7_2,
            RFC_9112_7_4,
            RFC_9110_10_1_4,
            RFC_9110_A,
            RFC_9110_5_6_4,
            IANA_HTTP_PARAMETERS,
            RFC_9110_5_6_2,
            RFC_9110_5_6_1_1,
            crate::violations::parameter::RFC_9110_5_6_6,
            crate::violations::bws::RFC_9110_5_6_3,
            RFC_9113_8_1,
            RFC_9113_8_2_2,
            RFC_9114_4_1,
            RFC_9114_4_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **One coding vocabulary read out of three field sections.** A
    /// `Transfer-Encoding` states what its own sender applied, so the response's
    /// is the origin's and the request's is the client's; the `TE` beside them
    /// is a request field throughout.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n0\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(TE request)"),
                snippet: "GET / HTTP/1.1\nHost: example.com\nTE: trailers\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(TE ranks a coding; the q is a weight, not a parameter)"),
                snippet: "GET / HTTP/1.1\nHost: example.com\nTE: trailers, deflate;q=0.5\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(x-gzip is the other name § 7.2 gives gzip)"),
                snippet: "GET / HTTP/1.1\nHost: example.com\nTE: trailers, x-gzip;q=0.5\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nTransfer-Encoding: x-custom\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a transfer-parameter's value is a token or a quoted-string, and x\"y\" is neither)"),
                snippet: "HTTP/1.1 200 OK\nTransfer-Encoding: x-custom;level=x\"y\", chunked\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(chunked is always acceptable, so TE cannot name it)"),
                snippet: "GET / HTTP/1.1\nHost: example.com\nTE: chunked;q=0.8\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(gzip defines no parameters)"),
                snippet: "HTTP/1.1 200 OK\nTransfer-Encoding: gzip;level=9, chunked\n",
            },
        ]
    }
}

impl Rule for TransferCodingRegistered {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and the finding it yields is kept. A
        // coding a request applied to its content is not one a response applied
        // to its own, and neither is the coding a client said it would accept
        // in `TE`: each is a different value written by a different peer about
        // a different message. Within a section the first unlisted coding is
        // still the one reported.
        let mut out = Vec::new();
        {
            let config: &crate::helpers::rule_config::AllowedList = ctx.state();
            // check a list-style header value (Transfer-Encoding or TE) against allowed list
            let check_value = |hdr_name: &str,
                               val: &str,
                               allowed: &[String],
                               party: crate::lint::Party|
             -> Vec<Violation> {
                // One finding per member. `#transfer-coding` names one coding
                // per position -- each a transformation applied to this
                // message's body, or one the client will accept -- so a value
                // naming two the recipient cannot act on is two names to
                // correct, and a walk that returned at the first named one.
                let mut found = Vec::new();
                // An odd number of unescaped DQUOTEs means the quoting never
                // closes, and then no comma after it is a separator: the splitter
                // below swallows the rest of the field into one member, and
                //
                //     Transfer-Encoding: gzip;ext="x, x-bogus
                //
                // would pass on the strength of `gzip` alone. The value is
                // malformed either way -- a `quoted-string` that never closes is
                // not one -- so this is reported rather than declined. The sibling
                // rules that decline an unbalanced value do so because another rule
                // owns the field's syntax and will report it; for
                // `Transfer-Encoding` no such rule exists, and silence here would
                // be the whole of the answer.
                if !crate::helpers::list::quoting_is_balanced(val) {
                    // `TE`'s is `te_header_valid`'s finding: that rule owns the
                    // field's syntax and reports the same unclosed quote, as it
                    // does the field's empty member below, and one quote
                    // answered twice under one id is two findings about one
                    // octet.
                    if hdr_name.eq_ignore_ascii_case("TE") {
                        return found;
                    }
                    // The one branch that still answers for the whole value,
                    // and it has to: with the quoting unclosed the splitter
                    // cannot say where the members are, so there is no second
                    // member to report on.
                    found.push(ctx.by(party).report_with(
                        &QUOTED_STRING_DELIMITER_MISSING,
                        format!(
                            "Unterminated quoted-string in {} header: '{}'",
                            hdr_name, val
                        ),
                    ));
                    return found;
                }
                // cite(RFC 9112 § 7.3): "The "HTTP Transfer Coding Registry" defines the namespace for transfer coding names."
                //
                // Quote-aware, because a comma inside a transfer-parameter's
                // quoted-string value is not a list separator. A raw `split(',')`
                // cut such a value apart and read the pieces as members of their
                // own, so `chunked;ext="a,b"` -- one coding, one parameter --
                // yielded a second "member" of `b"`, whose closing DQUOTE is not a
                // `tchar`, and the rule reported a conforming field.
                // cite(RFC 9110 § 10.1.4): "transfer-parameter = token BWS "=" BWS ( token / quoted-string )"
                // A field line holding no element at all is the zero-element
                // list both `#transfer-coding` and `#t-codings` generate, and
                // § 7.4 gives the `TE:` spelling of it a meaning of its own. So
                // the line is passed over rather than read as one member the
                // sender left blank.
                // cite(RFC 9110 § 5.6.1.2): "#element => [ element ] *( OWS "," OWS [ element ] )"
                // cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
                if crate::helpers::headers::trim_ows(val).is_empty() {
                    return found;
                }
                for part in crate::helpers::list::split_commas_respecting_quotes(val) {
                    // An empty member is a comma the sender wrote with nothing
                    // beside it, and this loop used to skip one on the sentence
                    // that tells a *recipient* to ignore it -- "`#element`
                    // admits empty members, and they are not elements". The
                    // expansion that admits them is § 5.6.1.2's, written for the
                    // peer reading the value; § 5.6.1.1 expands the same
                    // construct for the sender with nothing bracketed and
                    // forbids generating one. `Transfer-Encoding: chunked,,gzip`
                    // therefore said nothing at all.
                    //
                    // `TE`'s empty member is `te_header_valid`'s finding and not
                    // this rule's -- that rule owns the field's syntax and
                    // reports the same comma, and one stray comma answered twice
                    // would be two findings. What this shares with it is the
                    // walk, not the verdict.
                    // cite(RFC 9110 § 5.6.1.1): "1#element => element *( OWS "," OWS element )"
                    // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
                    if part.is_empty() {
                        if hdr_name.eq_ignore_ascii_case("TE") {
                            continue;
                        }
                        found.push(ctx.by(party).report_with(
                            &LIST_MEMBER_EMPTY,
                            format!(
                                "{hdr_name} holds an empty list element; the field line reads '{val}'. Every position in `#transfer-coding` holds a coding, and a comma with nothing beside it holds none"
                            ),
                        ));
                        continue;
                    }
                    // Splitting the name off at the first `;` needs no quote
                    // awareness: a `quoted-string` can only appear in a
                    // transfer-parameter value, which is behind a `;` already, so
                    // nothing quoted ever precedes the first one.
                    // `OWS` and not `str::trim`. The production prints `OWS` around
                    // the `;` and nothing wider, and the value reaching here is read
                    // one `char` per octet — so `str::trim` took %xA0 and %x85 off a
                    // coding name and handed the lookup below a name the sender did
                    // not write. It was invisible while the value came through
                    // `from_utf8_lossy`, which spelled those octets U+FFFD.
                    // cite(RFC 9110 § 10.1.4): "transfer-coding    = token *( OWS ";" OWS transfer-parameter )"
                    // cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
                    let token = crate::helpers::headers::trim_ows(part.split(';').next().unwrap());
                    // `trailers` occupies the first alternative of `t-codings`, so
                    // it is a member of TE that is not a coding name and has no
                    // registry question to answer. It is skipped rather than looked
                    // up. Its own constraints -- it takes neither parameters nor a
                    // weight, since the alternative that admits those is the other
                    // one -- are `te_header_valid`' subject, and that
                    // rule reports them.
                    // cite(RFC 9112 § 7.4): "The keyword "trailers" indicates that the sender will not discard trailer fields, as described in Section 6.5 of [HTTP]."
                    //
                    // The literal is matched case-insensitively because ABNF string
                    // literals are, and § 7's blanket sentence about coding names
                    // would not settle this one on its own -- `trailers` is not a
                    // coding name here.
                    if hdr_name.eq_ignore_ascii_case("TE") && token.eq_ignore_ascii_case("trailers")
                    {
                        continue;
                    }
                    // `token = 1*tchar` has no empty alternative, so a member that
                    // is nothing but parameters names no coding. `find_invalid_token_char`
                    // answers `None` for the empty string -- there is no offending
                    // character to point at -- and without this the member reached
                    // the registry check and was reported as an unrecognized coding
                    // named `''`, which describes the wrong defect.
                    // cite(RFC 9110 § 5.6.2): "token = 1*tchar tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA"
                    if token.is_empty() {
                        found.push(ctx.by(party).report_with(
                            &TOKEN_EMPTY,
                            format!(
                                "Missing transfer-coding name in {} header member '{}'",
                                hdr_name, part
                            ),
                        ));
                        continue;
                    }
                    if let Some(c) = crate::helpers::token::find_invalid_token_char(token) {
                        found.push(ctx.by(party).report_with(
                            token_character(c),
                            // The offending character alone does not locate itself
                            // on a field with several members -- `Invalid token
                            // '<'` says nothing about which coding carried it.
                            // The name goes in the message.
                            format!(
                                "Invalid token {} in transfer-coding '{}' of {} header",
                                crate::helpers::shown::describe_char(c),
                                crate::helpers::shown::shown_in_finding(token),
                                hdr_name
                            ),
                        ));
                        continue;
                    }
                    // `chunked` is a registered coding and sits in the default
                    // `allowed` list, so the registry check below waves it through
                    // wherever it appears. In TE it is forbidden outright, and for
                    // a reason the second half of the sentence gives: a client
                    // cannot decline it, so naming it says nothing. This is the one
                    // place where a name being *recognized* is not enough.
                    //
                    // Case-insensitively, like every other name comparison here.
                    // cite(RFC 9112 § 7): "All transfer-coding names are case-insensitive and ought to be registered within the HTTP Transfer Coding registry, as defined in Section 7.3."
                    if hdr_name.eq_ignore_ascii_case("TE") && token.eq_ignore_ascii_case("chunked")
                    {
                        found.push(ctx.by(party).report(&TE_CHUNKED_FORBIDDEN));
                        continue;
                    }
                    // The repetition prints the `;` and a `transfer-parameter`
                    // together, so a `;` with nothing after it -- trailing, or one
                    // of two in a row -- generates no `transfer-coding`. Asked of
                    // `Transfer-Encoding` alone: `TE`'s member syntax is
                    // `te_header_valid`'s, which reports the same `;` there. The
                    // name is still looked up below, since an unrecognized coding
                    // is a second thing wrong with the member.
                    // cite(RFC 9110 § A, label: transfer-coding): "transfer-coding = token *( OWS ";" OWS transfer-parameter )"
                    if !hdr_name.eq_ignore_ascii_case("TE")
                        && crate::helpers::list::split_semicolons_respecting_quotes(part)
                            .iter()
                            .skip(1)
                            .any(|param| param.is_empty())
                    {
                        found.push(ctx.by(party).report_with(
                            &TRANSFER_CODING_PARAMETER_MISSING,
                            format!(
                                "Transfer-Encoding member '{}' holds a ';' with no parameter \
                                 after it",
                                crate::helpers::shown::shown_in_finding(
                                    crate::helpers::headers::trim_ows(part)
                                )
                            ),
                        ));
                    }
                    // Each `transfer-parameter` of a `Transfer-Encoding` member,
                    // read whole by the reader `te_header_valid` reads `TE`'s with:
                    // the `=`, the name, the `BWS`, and `( token / quoted-string )`.
                    // Asked whatever the coding, since an unrecognized coding's
                    // parameter is still written in this production.
                    // cite(RFC 9110 § A): "transfer-parameter = token BWS "=" BWS ( token / quoted-string )"
                    if !hdr_name.eq_ignore_ascii_case("TE") {
                        found.extend(transfer_parameter_findings(part, token, party, ctx));
                    }
                    // § 7.2 defines exactly these five names by reference to the
                    // content codings of the same name, and then says outright what
                    // follows for their parameters. The rule stripped everything
                    // from the first `;` onward and never looked, so
                    // `Transfer-Encoding: gzip;level=9` passed as an ordinary gzip.
                    //
                    // `chunked` says the same thing about itself, in its own
                    // section and in two sentences rather than one. An earlier pass
                    // here claimed no sentence made a parameter on `chunked` an
                    // error and recorded that as a divergence of the
                    // specification's; the claim was wrong, and § 7.1 had said so
                    // all along at the end of the section that defines the coding.
                    // cite(RFC 9112 § 7.1): "The chunked coding does not define any parameters."
                    // cite(RFC 9112 § 7.1): "Their presence SHOULD be treated as an error."
                    //
                    // The list still stops at these six. A coding an operator adds
                    // to `allowed` is not reached: what its parameters mean is its
                    // own registration's business.
                    if PARAMETERLESS_CODINGS
                        .iter()
                        .any(|c| token.eq_ignore_ascii_case(c))
                    {
                        for param in crate::helpers::list::split_semicolons_respecting_quotes(part)
                            .into_iter()
                            .skip(1)
                        {
                            // The splitter has already taken the `OWS` off, and
                            // only that: `str::trim` here also took an `obs-text`
                            // %xA0, so `chunked;<%xA0>` read as an empty segment
                            // and the parameter nobody may write drew nothing.
                            if param.is_empty() {
                                continue;
                            }
                            // In TE the `q` is the rank, which the grammar puts
                            // outside `transfer-coding` as a `weight` and § 7.3
                            // calls a pseudo-parameter -- so it is not one of the
                            // parameters § 7.2 forbids, and `TE: deflate;q=0.5` is
                            // exactly the form § 7.4's own example uses. In
                            // `Transfer-Encoding` there is no weight in the grammar
                            // at all, so a `q` there is an ordinary parameter and is
                            // reported like any other.
                            // cite(RFC 9110 § 10.1.4): "TE                 = #t-codings t-codings          = "trailers" / ( transfer-coding [ weight ] ) transfer-coding    = token *( OWS ";" OWS transfer-parameter ) transfer-parameter = token BWS "=" BWS ( token / quoted-string )"
                            // cite(RFC 9112 § 7.4): "When multiple transfer codings are acceptable, the client MAY rank the codings by preference using a case-insensitive "q" parameter (similar to the qvalues used in content negotiation fields; see Section 12.4.2 of [HTTP])."
                            let name =
                                crate::helpers::headers::trim_ows(param.split('=').next().unwrap());
                            if hdr_name.eq_ignore_ascii_case("TE") && name.eq_ignore_ascii_case("q")
                            {
                                continue;
                            }
                            found.push(ctx.by(party).report_with(
                                &TRANSFER_CODING_PARAMETER_FORBIDDEN,
                                format!(
                                    "Transfer-coding '{}' defines no parameters, but '{}' is \
                                     present in the {} header",
                                    crate::helpers::shown::shown_in_finding(token),
                                    crate::helpers::shown::shown_in_finding(param),
                                    hdr_name
                                ),
                            ));
                            continue;
                        }
                    }
                    // The registry check, and the weakest sentence in the rule.
                    // § 7 says coding names "ought to be" registered -- not MUST,
                    // not even SHOULD -- so an unregistered name is not by itself a
                    // violation of anything. What gives the finding its point is
                    // what happens next to a coding the recipient does not know:
                    // cite(RFC 9112 § 6.1): "A server that receives a request message with a transfer coding it does not understand SHOULD respond with 501 (Not Implemented)."
                    //
                    // The comparison is against `allowed`, a configured list, and
                    // not against the registry the rule's name invokes -- nothing
                    // here fetches <https://www.iana.org/assignments/http-parameters>.
                    // That is a real divergence and the description says so. It is
                    // also why an operator's own coding is configuration rather
                    // than a finding: § 7.3's registration procedure is IETF
                    // Review, which no linter can stand in for.
                    //
                    // Lowercased on both sides. § 7 settles this outright, and it
                    // is the same sentence the config parser folds by.
                    // cite(RFC 9112 § 7): "All transfer-coding names are case-insensitive and ought to be registered within the HTTP Transfer Coding registry, as defined in Section 7.3."
                    if !allowed.contains(&token.to_ascii_lowercase()) {
                        // What it costs, on the one field that applies a
                        // coding: `TE` only offers what a client accepts, and an
                        // offer nobody knows is passed over. A request's coding
                        // meets § 6.1's 501; a response's recipient cannot take
                        // off a coding it does not implement.
                        // cite(RFC 9112 § 6.1): "A server that receives a request message with a transfer coding it does not understand SHOULD respond with 501 (Not Implemented)."
                        let cost = match (hdr_name.eq_ignore_ascii_case("Transfer-Encoding"), party) {
                            (true, crate::lint::Party::Client) => {
                                ": a server that does not understand it should answer 501 (Not Implemented)"
                            }
                            (true, _) => {
                                ": a recipient that does not implement it cannot remove it, and so cannot read the content"
                            }
                            (false, _) => "",
                        };
                        found.push(ctx.by(party).report_with(
                            &TRANSFER_CODING_UNREGISTERED,
                            format!(
                                "Unrecognized transfer-coding '{}' in {} header{cost}",
                                crate::helpers::shown::shown_in_finding(token),
                                hdr_name
                            ),
                        ));
                        continue;
                    }
                }
                found
            };
            // Both fields are lists, so a sender may spread their members over
            // several field lines and a recipient recombines them. `get_header_str`
            // returns the first line only, and of all the fields in HTTP,
            // `Transfer-Encoding` is the one where reading only the first is worst:
            // a second `Transfer-Encoding` line is the shape request smuggling
            // arrives in, and
            //
            //     Transfer-Encoding: chunked
            //     Transfer-Encoding: x-bogus
            //
            // reported nothing at all. Each line is walked on its own rather than
            // joined first, which for a per-member check is the same answer either
            // way and keeps a member from being described in terms of its
            // neighbour.
            // cite(RFC 9110 § 5.3): "A recipient MAY combine multiple field lines within a field section that have the same field name into one field line, without changing the semantics of the message, by appending each subsequent field line value to the initial field line value in order, separated by a comma (",") and optional whitespace (OWS, defined in Section 5.6.3).  For consistency, use comma SP."
            //
            // Decoded from the raw octets rather than through `to_str`, which
            // refuses everything outside visible US-ASCII and made the whole field
            // line vanish on one stray byte. Unlike the fields whose grammars are
            // ASCII throughout, `obs-text` *is* legal in this one — but only inside
            // a `quoted-string`, which the grammar admits only as a
            // transfer-parameter value, and this rule reads no parameter values.
            // The coding name in front of them is a `token`, every character of
            // which is ASCII, so the replacement character the decode leaves behind
            // can only ever reach the name check, where it is reported like any
            // other octet the production excludes.
            // cite(RFC 9110 § 5.6.4): "quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE"
            // cite(RFC 9110 § 5.6.4): "qdtext         = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text"
            // One `char` per octet, and not `String::from_utf8_lossy`: that decoder
            // reads the octets as UTF-8, so a sender's two `obs-text` octets arrive
            // as the one `char` they spell and an octet beginning no valid sequence
            // arrives as U+FFFD — a character no sender can write, and the one a
            // finding naming the character would then name.
            use crate::helpers::headers::field_line_as_written as decode;

            // Transfer codings are HTTP/1.1's, and both fields read here name them.
            // HTTP/2 carries content in its own frames and forbids
            // `Transfer-Encoding`, and lets `TE` hold nothing but `trailers`;
            // HTTP/3 defines no transfer codings at all. `no_connection_specific_fields`
            // reports the field, and every `TE` member other than `trailers`, on
            // both -- so a coding there is not unregistered, wrongly parameterised
            // or misspelt, it is not to be sent, and a finding about which coding
            // it names would be advice the version does not let its sender take.
            // Each message is asked against its own version: the client's leg and
            // the origin's need not share one.
            // cite(RFC 9113 § 8.1): "HTTP/2 uses DATA frames to carry message content. The chunked transfer encoding defined in Section 7.1 of [HTTP/1.1] cannot be used in HTTP/2; see Section 8.2.2."
            // cite(RFC 9113 § 8.2.2): "The only exception to this is the TE header field, which MAY be present in an HTTP/2 request; when it is, it MUST NOT contain any value other than "trailers"."
            // cite(RFC 9114 § 4.1): "Transfer codings (see Section 7 of [HTTP/1.1]) are not defined for HTTP/3; the Transfer-Encoding header field MUST NOT be used."
            // The major digit decides which versions define transfer codings at
            // all; `http_version` owns the production that reads it.
            let has_transfer_codings =
                |version: &str| !matches!(crate::http_version::major(version), Some(2 | 3));

            // Transfer-Encoding is defined for both directions: it names the codings
            // applied to *this message's* body, whichever way it is travelling.
            // cite(RFC 9112 § 6.1): "Transfer-Encoding = #transfer-coding"
            if let Some(resp) = tx
                .response
                .as_ref()
                .filter(|r| has_transfer_codings(&r.version))
            {
                for hv in resp.headers.get_all("transfer-encoding").iter() {
                    out.extend(check_value(
                        "Transfer-Encoding",
                        &decode(hv),
                        &config.allowed,
                        crate::lint::Party::Server,
                    ));
                }
            }

            if has_transfer_codings(&tx.request.version) {
                for hv in tx.request.headers.get_all("transfer-encoding").iter() {
                    out.extend(check_value(
                        "Transfer-Encoding",
                        &decode(hv),
                        &config.allowed,
                        crate::lint::Party::Client,
                    ));
                }

                // TE describes the client, so only the request side is read here. A TE
                // field on a response is `te_header_valid`' finding, not a
                // coding-name question.
                //
                // An empty TE is conforming and reaches no check: the splitter yields
                // one empty member and the § 5.6.1.2 filter drops it. That is a
                // deliberate silence rather than an accident of the loop -- § 7.4 lists
                // `TE:` among its three examples of TE use and says what it means.
                // cite(RFC 9112 § 7.4): "If the TE field value is empty or if no TE field is present, the only acceptable transfer coding is chunked."
                // cite(RFC 9110 § 10.1.4): "The TE field value is a list of members, with each member (aside from "trailers") consisting of a transfer coding name token with an optional weight indicating the client's relative preference for that transfer coding (Section 12.4.2) and optional parameters for that transfer coding."
                for hv in tx.request.headers.get_all("te").iter() {
                    out.extend(check_value(
                        "TE",
                        &decode(hv),
                        &config.allowed,
                        crate::lint::Party::Client,
                    ));
                }
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &TransferCodingRegistered;

/// Each `transfer-parameter` of one `Transfer-Encoding` member whose
/// production fails, one finding each, through the shared reader.
fn transfer_parameter_findings(
    member: &str,
    coding: &str,
    party: crate::lint::Party,
    ctx: &crate::rules::RuleContext<'_>,
) -> Vec<Violation> {
    crate::helpers::list::split_semicolons_respecting_quotes(member)
        .into_iter()
        .skip(1)
        .filter(|param| !param.is_empty())
        .filter_map(|param| {
            let read = crate::helpers::parameter::transfer_parameter(param);
            let defect = match &read {
                Err(defect) => Some(*defect),
                Ok(read) => read.defect(),
            }?;
            let value = read.as_ref().map_or("", |read| read.value);
            Some(ctx.by(party).report_with(
                crate::violations::transfer_coding::transfer_parameter(defect),
                format!(
                    "Transfer-Encoding parameter '{}' of coding '{}' {}",
                    crate::helpers::shown::shown_in_finding(param),
                    coding,
                    defect.clause(value)
                ),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    fn make_cfg() -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "transfer_coding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![
                        toml::Value::String("chunked".into()),
                        toml::Value::String("gzip".into()),
                        toml::Value::String("deflate".into()),
                    ]),
                );
                t
            }),
        );
        cfg
    }

    /// **A `Transfer-Encoding` member's parameters are read whole**, as `TE`'s
    /// are: `transfer-parameter = token BWS "=" BWS ( token / quoted-string )`.
    /// An unregistered coding's parameter is read too, and a registered one
    /// that takes none is still `transfer_coding_parameter_forbidden`'s.
    #[rstest]
    #[case::value_quote(r#"foo;a=x"b", chunked"#, &["token_character_forbidden", "transfer_coding_unregistered"])]
    #[case::no_equals("foo;a, chunked", &["parameter_equals_missing", "transfer_coding_unregistered"])]
    #[case::bws("foo;a = b, chunked", &["bws_forbidden", "transfer_coding_unregistered"])]
    #[case::empty_value("foo;a=, chunked", &["parameter_value_empty", "transfer_coding_unregistered"])]
    #[case::empty_name("foo;=b, chunked", &["token_empty", "transfer_coding_unregistered"])]
    #[case::name_char("foo;a@b=c, chunked", &["token_character_forbidden", "transfer_coding_unregistered"])]
    #[case::open_quote(r#"foo;a="x, chunked"#, &["quoted_string_delimiter_missing"])]
    #[case::quoted(r#"foo;a="x y", chunked"#, &["transfer_coding_unregistered"])]
    #[case::token("foo;a=b, chunked", &["transfer_coding_unregistered"])]
    #[case::q_is_ordinary("foo;q=0.5, chunked", &["transfer_coding_unregistered"])]
    #[case::parameterless(r#"gzip;a=x"b", chunked"#, &["token_character_forbidden", "transfer_coding_parameter_forbidden"])]
    fn a_transfer_encoding_parameter_is_read_whole(#[case] value: &str, #[case] ids: &[&str]) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("transfer-encoding", value)],
        );
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &TransferCodingRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ids, "{value}");
    }

    /// The finding names the parameter and the coding it hangs off.
    #[test]
    fn a_parameter_finding_names_the_parameter_and_the_coding() {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("transfer-encoding", "foo;a=x\"b\", chunked")],
        );
        let v = crate::test_helpers::run_rule_all(
            &TransferCodingRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        assert!(
            v[0].message
                .contains("parameter 'a=x\"b\"' of coding 'foo'"),
            "{}",
            v[0].message
        );
    }

    /// **Every coding the response named is answered.** `#transfer-coding`
    /// names one coding per position, each a transformation applied to this
    /// message's body, so a value naming two the recipient cannot act on is two
    /// names to correct.
    #[test]
    fn every_defective_coding_is_reported() {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("transfer-encoding", "g@zip, bogus, chunked")],
        );
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(ids.contains(&"token_character_forbidden"), "{ids:?}");
        assert!(ids.contains(&"transfer_coding_unregistered"), "{ids:?}");
    }

    /// **The shipped default recognises every name RFC 9112 defines.** § 7.2
    /// lists `x-compress` and `x-gzip` beside the codings they alias, and the
    /// default left them out, so either one drew *"Unrecognized
    /// transfer-coding"* beside this rule's own parameter check, which reads
    /// them as § 7.2's. `identity` is withdrawn and a private name is nobody's,
    /// so both are still reported.
    #[rstest]
    #[case::x_gzip_applied("transfer-encoding", "x-gzip, chunked", false)]
    #[case::x_compress_applied("transfer-encoding", "x-compress, chunked", false)]
    #[case::alias_in_capitals("transfer-encoding", "X-GZIP, chunked", false)]
    #[case::x_gzip_accepted("te", "x-gzip;q=0.5", false)]
    #[case::x_compress_accepted("te", "trailers, x-compress", false)]
    #[case::every_coding_defined("te", "compress, deflate, gzip", false)]
    #[case::identity_applied("transfer-encoding", "identity, chunked", true)]
    #[case::private_name_applied("transfer-encoding", "x-custom, chunked", true)]
    #[case::private_name_accepted("te", "x-custom", true)]
    fn the_shipped_default_recognises_what_rfc_9112_defines(
        #[case] field: &str,
        #[case] value: &str,
        #[case] reported: bool,
    ) {
        let rule = TransferCodingRegistered;
        let cfg = crate::test_helpers::make_shipped_config(&TransferCodingRegistered);
        let tx = if field == "te" {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
                ("te", value),
                ("connection", "TE"),
            ]);
            tx
        } else {
            crate::test_helpers::make_test_transaction_with_response(200, &[(field, value)])
        };
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            found
                .iter()
                .any(|v| v.violation == "transfer_coding_unregistered"),
            reported,
            "{field}: {value} -> {found:?}"
        );
    }

    fn cfg_allowing(codings: &[&str]) -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "transfer_coding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(
                        codings
                            .iter()
                            .map(|c| toml::Value::String((*c).into()))
                            .collect(),
                    ),
                );
                t
            }),
        );
        cfg
    }

    /// The coding name is `OWS`-trimmed and not `str::trim`-trimmed, and the
    /// difference is only visible on a value read one `char` per octet. %xA0 is
    /// `obs-text`, which no `token` admits, so `gzip<%xA0>` is a coding name this
    /// rule must report — `str::trim` removed it and looked up `gzip`, which is
    /// registered. It was hidden while the value came through `from_utf8_lossy`,
    /// where the same octet spelled U+FFFD and no trim touched it.
    #[test]
    fn an_obs_text_octet_after_a_semicolon_is_something_written_there() {
        // The splitter trims `OWS` and only `OWS`, so the %xA0 is a segment
        // with an octet in it, which `str::trim` would have called empty.
        let rule = TransferCodingRegistered;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_octet_pairs(
            &[("transfer-encoding", b"chunked;\xA0".as_slice())],
        );
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(
            !ids.contains(&"transfer_coding_parameter_missing"),
            "{ids:?}"
        );
        assert!(
            ids.contains(&"transfer_coding_parameter_forbidden"),
            "{ids:?}"
        );
    }

    #[test]
    fn an_obs_text_octet_is_part_of_the_coding_name() {
        let rule = TransferCodingRegistered;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_octet_pairs(
            &[("transfer-encoding", b"gzip\xA0".as_slice())],
        );

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        assert!(v.is_some(), "gzip carrying %xA0 drew nothing");
    }

    #[rstest]
    #[case(Some("chunked"), false)]
    #[case(Some("gzip"), false)]
    #[case(Some("x-custom"), true)]
    #[case(Some("chunked, x-custom"), true)]
    // § 7.1: the chunked coding defines no parameters.
    #[case(Some("chunked; param=1"), true)]
    #[case(None, false)]
    fn check_transfer_encoding_response_cases(
        #[case] te: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(v) = te {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", v)]);
        }

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(violation.is_some());
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    /// **A coding is read only on a version that has them.** HTTP/2 and HTTP/3
    /// forbid `Transfer-Encoding` and every `TE` member but `trailers`, and
    /// `no_connection_specific_fields` reports each; what the coding is called
    /// there is not the sender's to correct. Each message is read against its
    /// own version, so the two halves of one exchange are answered apart.
    #[rstest]
    #[case("transfer-encoding", "x-foo", "HTTP/1.1", "HTTP/1.1", true, true)]
    #[case("transfer-encoding", "x-foo", "HTTP/2.0", "HTTP/2.0", false, false)]
    #[case("transfer-encoding", "x-foo", "HTTP/3.0", "HTTP/3.0", false, false)]
    #[case(
        "transfer-encoding",
        "chunked;a=1",
        "HTTP/2.0",
        "HTTP/2.0",
        false,
        false
    )]
    #[case("transfer-encoding", "x-foo", "HTTP/2.0", "HTTP/1.1", false, true)]
    #[case("transfer-encoding", "x-foo", "HTTP/1.1", "HTTP/3.0", true, false)]
    #[case("te", "chunked", "HTTP/1.1", "HTTP/1.1", true, false)]
    #[case("te", "chunked", "HTTP/2.0", "HTTP/2.0", false, false)]
    #[case("te", "x-foo", "HTTP/3.0", "HTTP/3.0", false, false)]
    fn a_coding_is_read_only_on_a_version_that_has_them(
        #[case] field: &str,
        #[case] value: &str,
        #[case] request_version: &str,
        #[case] response_version: &str,
        #[case] request_reported: bool,
        #[case] response_reported: bool,
    ) {
        let rule = TransferCodingRegistered;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.version = request_version.into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        let resp = tx.response.as_mut().expect("a response");
        resp.version = response_version.into();
        if field == "transfer-encoding" {
            resp.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        }
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        let by = |party: crate::lint::Party| found.iter().any(|v| v.party == Some(party));
        assert_eq!(
            by(crate::lint::Party::Client),
            request_reported,
            "{found:?}"
        );
        assert_eq!(
            by(crate::lint::Party::Server),
            response_reported,
            "{found:?}"
        );
    }

    #[rstest]
    #[case(Some("trailers"), false)]
    #[case(Some("gzip;q=1.0"), false)]
    #[case(Some("x-custom;q=0.1"), true)]
    #[case(Some("x!bad"), true)]
    #[case(None, false)]
    fn check_te_request_cases(
        #[case] te: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = te {
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("te", v)]);
        }

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(violation.is_some());
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    #[test]
    fn invalid_token_in_transfer_encoding_is_reported() -> anyhow::Result<()> {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", "x@bad")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let v = v.unwrap();
        assert_eq!(v.rule, "transfer_coding_registered");
        assert!(
            v.message.contains("Invalid token")
                || v.message.contains("Unrecognized transfer-coding")
        );
        Ok(())
    }

    /// An octet outside visible US-ASCII is not a `tchar`, so where the grammar
    /// wants a coding name it is a finding rather than a reason to stop reading.
    /// This used to assert the opposite: `to_str` failed and the whole field
    /// line was dropped, unreported.
    #[test]
    fn non_ascii_octet_in_a_coding_name_is_reported() {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "transfer-encoding",
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        tx.response.as_mut().unwrap().headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.unwrap().message.contains("Invalid token"));

        let mut tx2 = crate::test_helpers::make_test_transaction();
        let mut hm2 = hyper::HeaderMap::new();
        hm2.insert("te", HeaderValue::from_bytes(b"\xff").unwrap());
        tx2.request.headers = hm2;
        let v2 = crate::test_helpers::run_rule(
            &rule,
            &tx2,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v2.unwrap().message.contains("Invalid token"));
    }

    /// The stray octet must not take its neighbours down with it: the member
    /// after it is still read and still reported.
    #[test]
    fn a_stray_octet_does_not_hide_the_rest_of_the_line() {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "transfer-encoding",
            HeaderValue::from_bytes(b"gzip, \xe4, x-bogus").unwrap(),
        );
        tx.response.as_mut().unwrap().headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    /// Two `Transfer-Encoding` field lines is the shape request smuggling
    /// arrives in. Reading only the first left the second unchecked.
    #[rstest]
    #[case("transfer-encoding", "chunked", "x-bogus")]
    #[case("te", "trailers", "x-bogus")]
    fn every_field_line_is_read(
        #[case] name: &'static str,
        #[case] first: &'static str,
        #[case] second: &'static str,
    ) {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = hyper::HeaderMap::new();
        hm.append(name, HeaderValue::from_static(first));
        hm.append(name, HeaderValue::from_static(second));
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v.is_some_and(|v| v.message.contains("x-bogus")),
            "the second {} field line went unread",
            name
        );
    }

    /// Every published snippet is run through the rule, each NonCompliant one
    /// pinned to the finding it illustrates. Nothing else in the project does
    /// this, so a `Compliant` example the rule rejects reaches the docs intact
    /// -- and `gendocs` publishes it.
    ///
    /// `make_cfg` and not `make_test_config_with_enabled_rules`: this rule
    /// requires an `allowed` array, and without one `parse_allowed_config`
    /// fails, `check_transaction` returns `None` for everything, and the whole
    /// test passes by declining to run.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = TransferCodingRegistered;
        // Under the list a user copies, which is the one the examples are
        // published beside.
        let cfg = crate::test_helpers::make_shipped_config(&TransferCodingRegistered);
        let reasons: [(&str, &str); 4] = [
            (
                "Transfer-Encoding: x-custom",
                "Unrecognized transfer-coding",
            ),
            ("TE: chunked;q=0.8", "must not send the chunked"),
            (
                "Transfer-Encoding: gzip;level=9, chunked",
                "defines no parameters",
            ),
            (
                "Transfer-Encoding: x-custom;level=x\"y\", chunked",
                "neither a token nor a quoted-string",
            ),
        ];

        for ex in rule.examples() {
            let mut lines = ex.snippet.lines();
            let start = lines.next().expect("empty snippet");
            let is_response = start.starts_with("HTTP/");
            // The header section ends at the first empty line; one example
            // carries a body after it.
            let pairs: Vec<(&str, &str)> = lines
                .take_while(|l| !l.trim().is_empty())
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();
            let subject = pairs
                .iter()
                .find(|(k, _)| {
                    k.eq_ignore_ascii_case("transfer-encoding") || k.eq_ignore_ascii_case("te")
                })
                .map(|(k, v)| format!("{k}: {v}"))
                .unwrap_or_else(|| panic!("example names neither field: {:?}", ex.snippet));

            let mut tx = if is_response {
                crate::test_helpers::make_test_transaction_with_response(200, &[])
            } else {
                crate::test_helpers::make_test_transaction()
            };
            let headers = crate::test_helpers::make_headers_from_pairs(&pairs);
            if is_response {
                tx.response.as_mut().unwrap().headers = headers;
            } else {
                tx.request.headers = headers;
            }

            let found = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule rejects its Compliant example {subject:?}: {found:?}"
                ),
                Compliance::NonCompliant => {
                    let found = found.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {subject:?}")
                    });
                    let expected = *reasons
                        .iter()
                        .find(|(v, _)| *v == subject)
                        .map(|(_, reason)| reason)
                        .unwrap_or_else(|| {
                            panic!("NonCompliant example {subject:?} has no expected finding here")
                        });
                    assert!(
                        found.message.contains(expected),
                        "NonCompliant example {subject:?} should fail with {expected:?}: {found:?}"
                    );
                }
            }
        }
    }

    /// A `;` with no `transfer-parameter` after it, in the field that carries
    /// the coding. `TE: gzip;` drew `transfer_coding_parameter_missing` from
    /// `te_header_valid` and `Transfer-Encoding: chunked;` drew nothing. `TE`
    /// is not read for it here, which is the other rule's half.
    #[rstest]
    #[case("chunked;", 1)]
    #[case("gzip;;x=1, chunked", 1)]
    #[case("gzip ; , chunked", 1)]
    #[case("chunked", 0)]
    #[case("gzip, chunked", 0)]
    fn a_semicolon_with_no_parameter_after_it_is_reported(
        #[case] value: &str,
        #[case] expected: usize,
    ) {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();
        let history = crate::transaction_history::TransactionHistory::empty();
        let missing = |field: &str, value: &str| {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
            crate::test_helpers::run_rule_all(&rule, &tx, &history, &cfg)
                .iter()
                .filter(|v| v.violation == "transfer_coding_parameter_missing")
                .count()
        };
        assert_eq!(missing("transfer-encoding", value), expected, "{value:?}");
        assert_eq!(
            missing("te", "gzip;"),
            0,
            "TE's member syntax is te_header_valid's"
        );
    }

    /// The codings that define no parameters -- § 7.2's five compression
    /// codings and § 7.1's `chunked` -- and the presence of one is to be treated
    /// as an error. Everything from the first `;` used to be discarded unread.
    #[rstest]
    #[case("transfer-encoding", "gzip;level=9")]
    #[case("transfer-encoding", "deflate;foo=\"a,b\"")]
    #[case("transfer-encoding", "chunked, gzip;x=1")]
    #[case("transfer-encoding", "GZIP;X=1")]
    // No `weight` exists in `Transfer-Encoding`'s grammar, so a `q` here is an
    // ordinary parameter and gets no exemption.
    #[case("transfer-encoding", "gzip;q=0.5")]
    #[case("te", "deflate;foo=1")]
    // § 7.1's sentence, which an earlier pass here read as absent.
    #[case("transfer-encoding", "chunked;ext=1")]
    #[case("transfer-encoding", "gzip, chunked;ext=\"a,b\"")]
    fn a_parameter_on_a_coding_that_defines_none_is_reported(
        #[case] field: &str,
        #[case] value: &str,
    ) {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v.is_some_and(|v| v.message.contains("defines no parameters")),
            "{field}: {value:?} carries a parameter § 7.2 forbids"
        );
    }

    /// The exemptions: the TE rank is a `weight` and not a transfer-parameter,
    /// and a configured coding's parameters belong to whatever defines it.
    #[rstest]
    #[case("te", "deflate;q=0.5")]
    #[case("te", "trailers, deflate;q=0.5")]
    fn parameters_that_are_not_a_finding(#[case] field: &str, #[case] value: &str) {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "{field}: {value:?}: {v:?}");
    }

    /// `chunked` is registered, and in the default `allowed` list, so the
    /// registry check passes it everywhere. TE is the one field where being
    /// recognized is not enough.
    #[rstest]
    #[case("chunked")]
    #[case("chunked;q=0.8")]
    #[case("CHUNKED")]
    #[case("trailers, chunked")]
    fn chunked_is_forbidden_in_te(#[case] value: &str) {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("te", value)]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v.is_some_and(|v| v.message.contains("must not send the chunked")),
            "TE: {value:?} is a MUST NOT"
        );
    }

    /// The prohibition belongs to TE alone. `Transfer-Encoding: chunked` is the
    /// ordinary case and must stay silent.
    #[test]
    fn chunked_is_ordinary_in_transfer_encoding() {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", "gzip, chunked")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "{v:?}");
    }

    /// A comma inside a transfer-parameter's quoted-string value is not a list
    /// separator. Cutting there invented a member out of the tail of the quoted
    /// value and reported a conforming field.
    #[rstest]
    #[case("x-custom;ext=\"a,b\"")]
    // `x-custom` rather than a coding § 7.1 or § 7.2 declares parameterless:
    // this case is about the splitter, not about the parameter. It is in
    // `allowed` below by way of the config the test builds.
    #[case("x-custom;ext=\"a,b\", deflate")]
    #[case("x-custom;ext=\"a\\\",b\"")]
    fn a_comma_inside_a_quoted_parameter_value_is_not_a_separator(#[case] value: &str) {
        let rule = TransferCodingRegistered;
        // Its own `allowed`, holding a coding that § 7.1 and § 7.2 say nothing
        // about -- every coding in `make_cfg` is one of the six that may carry
        // no parameters, which would report these for the parameter rather than
        // let them test the splitter.
        let cfg = cfg_allowing(&["x-custom", "deflate"]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", value)]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "{value:?} is conforming: {v:?}");
    }

    /// Quoting that never closes leaves every later comma inside it, so the
    /// members cannot be delimited at all. Reported, because no other rule
    /// reports a malformed `Transfer-Encoding`.
    #[test]
    fn unterminated_quoting_is_reported() {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "transfer-encoding",
            "gzip;ext=\"x, x-bogus",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.unwrap().message.contains("Unterminated quoted-string"));
    }

    /// The same quoting in a `TE` is reported once, by the rule that owns
    /// that field's syntax. This rule answered it as well, under the same id
    /// about the same octet.
    #[test]
    fn unterminated_quoting_in_te_is_the_fields_rule() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("te", "gzip;a=\"x"),
            ("connection", "te"),
        ]);
        let history = crate::transaction_history::TransactionHistory::empty();

        let here = crate::test_helpers::run_rule_all(
            &TransferCodingRegistered,
            &tx,
            &history,
            &make_cfg(),
        );
        assert!(here.is_empty(), "{here:?}");
        let field = crate::test_helpers::run_rule_all(
            &crate::rules::te_header_valid::TeHeaderValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["te_header_valid"]),
        );
        let ids: Vec<&str> = field.iter().map(|v| &*v.violation).collect();
        assert_eq!(ids, ["quoted_string_delimiter_missing"], "{field:?}");
    }

    /// A member that is nothing but parameters names no coding. It used to be
    /// reported as an unrecognized coding called `''`.
    #[test]
    fn a_member_with_no_coding_name_says_so() {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", ";ext=1")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.unwrap().message.contains("Missing transfer-coding name"));
    }

    /// An empty list member is a comma the sender wrote with nothing beside it,
    /// and this test used to say it was not an element at all — a reading of
    /// §5.6.1.2, which is the expansion written for the peer *reading* the
    /// value. §5.6.1.1 expands the same construct for the sender with nothing
    /// bracketed and forbids generating one, so `, chunked, ,` is three of them.
    ///
    /// A field line holding no element at all keeps its silence, and for `TE`
    /// §7.4 gives that spelling a meaning of its own. `TE`'s empty *member* is
    /// silent here too, and that is an ownership claim: `te_header_valid` owns
    /// the field's syntax and reports the same comma.
    #[rstest]
    #[case("transfer-encoding", ", chunked, ,", Some("list_member_empty"))]
    #[case("transfer-encoding", "chunked,,gzip", Some("list_member_empty"))]
    #[case("transfer-encoding", "chunked,", Some("list_member_empty"))]
    #[case("transfer-encoding", "", None)]
    #[case("transfer-encoding", "  ", None)]
    #[case("transfer-encoding", "chunked", None)]
    #[case("te", "trailers,,", None)]
    #[case("te", ",", None)]
    #[case("te", "", None)]
    fn an_empty_member_is_a_comma_the_sender_wrote(
        #[case] field: &str,
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if field == "te" {
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        } else {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        match expected {
            Some(id) => assert_eq!(
                v.map(|v| v.violation),
                Some(id.to_string()),
                "{field}: {value:?}"
            ),
            None => assert!(v.is_none(), "{field}: {value:?} drew {v:?}"),
        }
    }

    /// The same, for a response's `Transfer-Encoding`.
    #[test]
    fn every_response_transfer_encoding_line_is_read() {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.append("transfer-encoding", HeaderValue::from_static("gzip"));
        hm.append("transfer-encoding", HeaderValue::from_static("x-bogus"));
        tx.response.as_mut().unwrap().headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some_and(|v| v.message.contains("x-bogus")));
    }

    #[test]
    fn needs_no_response() {
        let rule = TransferCodingRegistered;
        assert!(!rule.needs_response());
    }

    #[test]
    fn parse_config_allows_custom_list() -> anyhow::Result<()> {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "transfer_coding_registered",
        ]);
        cfg.rules.insert(
            "transfer_coding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("x-custom".into())]),
                );
                t
            }),
        );

        let parsed = TransferCodingRegistered.prepare(&cfg)?;
        let parsed: &crate::helpers::rule_config::AllowedList =
            parsed.state.downcast_ref().expect("allowed list state");
        assert_eq!(parsed.allowed, vec!["x-custom".to_string()]);
        Ok(())
    }

    #[test]
    fn parse_config_rejects_empty_allowed_array() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "transfer_coding_registered",
        ]);
        cfg.rules.insert(
            "transfer_coding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert("allowed".into(), toml::Value::Array(vec![]));
                t
            }),
        );

        let res = TransferCodingRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_rejects_non_string_allowed_item() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "transfer_coding_registered",
        ]);
        cfg.rules.insert(
            "transfer_coding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::Integer(1)]),
                );
                t
            }),
        );

        let res = TransferCodingRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_requires_allowed_array() {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "transfer_coding_registered",
        ]);
        let res = TransferCodingRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn validate_parses_config() -> anyhow::Result<()> {
        let mut full_cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "transfer_coding_registered",
        ]);
        full_cfg.rules.insert(
            "transfer_coding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("chunked".into())]),
                );
                t
            }),
        );

        let arc = TransferCodingRegistered.prepare(&full_cfg)?;
        let arc: &crate::helpers::rule_config::AllowedList =
            arc.state.downcast_ref().expect("allowed list state");
        assert!(arc.allowed.contains(&"chunked".to_string()));
        Ok(())
    }

    #[test]
    fn request_custom_allowed_is_accepted() -> anyhow::Result<()> {
        let rule = TransferCodingRegistered;
        let mut full_cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "transfer_coding_registered",
        ]);
        full_cfg.rules.insert(
            "transfer_coding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("x-custom".into())]),
                );
                t
            }),
        );

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("te", "x-custom;q=0.5")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &full_cfg,
        );
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn response_custom_allowed_is_accepted() -> anyhow::Result<()> {
        let rule = TransferCodingRegistered;
        let mut full_cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "transfer_coding_registered",
        ]);
        full_cfg.rules.insert(
            "transfer_coding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("x-custom".into())]),
                );
                t
            }),
        );

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", "x-custom")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &full_cfg,
        );
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn unrecognized_transfer_coding_message_and_severity() -> anyhow::Result<()> {
        let rule = TransferCodingRegistered;
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "transfer_coding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("chunked".into())]),
                );
                t
            }),
        );

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", "x-foo")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let v = v.expect("a finding");
        assert_eq!(v.violation, "transfer_coding_unregistered");
        // A response's coding is one its recipient has to remove to read the
        // content, and the sentence says what happens when it cannot.
        assert_eq!(
            v.message,
            "Unrecognized transfer-coding 'x-foo' in Transfer-Encoding header: a recipient that does not implement it cannot remove it, and so cannot read the content"
        );
        // The rule's `severity = "error"` above no longer reaches a converted
        // finding: the entry's own default is what arrives, and an operator
        // raising it says so under the violation id.
        assert_eq!(v.severity, crate::lint::Severity::Warn);
        Ok(())
    }

    #[test]
    fn parse_config_rejects_non_table_rule_cfg() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "transfer_coding_registered",
        ]);
        cfg.rules
            .insert("transfer_coding_registered".into(), toml::Value::Integer(1));
        let res = TransferCodingRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_rejects_allowed_not_array() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "transfer_coding_registered",
        ]);
        cfg.rules.insert(
            "transfer_coding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert("allowed".into(), toml::Value::String("chunked".into()));
                t
            }),
        );

        let res = TransferCodingRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[rstest]
    #[case(Some("chunked"), false)]
    #[case(Some("x-custom"), true)]
    #[case(Some("chunked, x-custom"), true)]
    #[case(Some("chunked; param=1"), true)]
    #[case(None, false)]
    fn check_transfer_encoding_request_cases(
        #[case] te: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = te {
            tx.request.headers =
                crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", v)]);
        }

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(violation.is_some());
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    #[test]
    fn parse_config_requires_named_rule_cfg() {
        // No rule entry present at all should produce an error stating configuration is required
        let cfg = crate::config::Config::default();
        let res = TransferCodingRegistered.prepare(&cfg);
        assert!(res.is_err());
        let e = res.unwrap_err();
        // Depending on which helper fails first the message may reference "missing configuration"
        // or the older phrasing "requires configuration". Accept either.
        assert!(
            format!("{}", e).contains("missing configuration")
                || format!("{}", e).contains("requires configuration")
        );
    }

    #[test]
    fn te_trailers_with_unknown_reports_violation() -> anyhow::Result<()> {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("te", "trailers, x-custom")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let v = v.unwrap();
        assert!(
            v.message.contains("Unrecognized transfer-coding")
                || v.message.contains("Invalid token")
        );
        Ok(())
    }

    #[test]
    fn invalid_token_in_transfer_encoding_request_is_reported() -> anyhow::Result<()> {
        let rule = TransferCodingRegistered;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", "x@bad")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let v = v.unwrap();
        assert!(v.message.contains("Invalid token"));
        Ok(())
    }
}
