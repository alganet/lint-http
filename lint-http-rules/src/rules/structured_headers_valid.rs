// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::structured_fields::*;
use crate::lint::Violation;
use crate::registries::StructuredType;
use crate::rules::{Rule, RuleMeta};
use crate::violations::structured_fields::{
    structured_field_defect, RFC_9651_4_2, RFC_9651_4_2_1_2, RFC_9651_4_2_2, RFC_9651_4_2_3_1,
    RFC_9651_4_2_3_3, STRUCTURED_FIELD_CHARACTER_FORBIDDEN, STRUCTURED_FIELD_INNER_LIST_MALFORMED,
    STRUCTURED_FIELD_KEY_DUPLICATED, STRUCTURED_FIELD_KEY_MALFORMED, STRUCTURED_FIELD_MALFORMED,
    STRUCTURED_FIELD_MEMBER_EMPTY, STRUCTURED_FIELD_VALUE_EMPTY, STRUCTURED_FIELD_VALUE_MALFORMED,
};
use crate::violations::ViolationDef;

pub struct StructuredHeadersValid;

/// Two readers' entries. A field whose type is known is parsed as that type,
/// and a failure names the member it stopped on, through the five entries
/// `structured_field_defect` maps a parse failure to; a Dictionary that parsed
/// can still carry a key twice. A configured field whose type is not known is
/// tried as all three, and past the octet check § 4.2 runs before it chooses
/// an algorithm, the coarse entry is all it can say: naming a member would
/// mean naming a type the field may not have been defined as.
static DECLARED: &[&ViolationDef] = &[
    &STRUCTURED_FIELD_CHARACTER_FORBIDDEN,
    &STRUCTURED_FIELD_MALFORMED,
    &STRUCTURED_FIELD_MEMBER_EMPTY,
    &STRUCTURED_FIELD_KEY_MALFORMED,
    &STRUCTURED_FIELD_VALUE_EMPTY,
    &STRUCTURED_FIELD_VALUE_MALFORMED,
    &STRUCTURED_FIELD_INNER_LIST_MALFORMED,
    &STRUCTURED_FIELD_KEY_DUPLICATED,
    &crate::violations::structured_fields::STRUCTURED_FIELD_PARAMETER_DUPLICATED,
];

/// The fields whose registry cell is blank and whose own document states the
/// type. The registry is asked first, so a cell filled later takes over.
// cite(Reporting API § 3.2): "Reporting-Endpoints is a Dictionary Structured Field [STRUCTURED-FIELDS]."
// cite(Fetch § 3.8): "The `Sec-Purpose` header field is a structured header whose value must be a token."
// cite(RFC 9421 § 5.1): "The Accept-Signature field is a Dictionary Structured Field"
// cite(RFC 9652 § 2): "The Link-template header field's value is a List of Strings"
const TYPED_BY_THEIR_DOCUMENT: &[(&str, StructuredType)] = &[
    ("accept-signature", StructuredType::Dictionary),
    ("link-template", StructuredType::List),
    ("reporting-endpoints", StructuredType::Dictionary),
    ("sec-purpose", StructuredType::Item),
];

/// The `field_type` § 4.2 is run with for the lowercased field name `hdr`, if
/// anything publishes one.
fn field_type(hdr: &str) -> Option<StructuredType> {
    crate::registries::structured_type(hdr).or_else(|| {
        TYPED_BY_THEIR_DOCUMENT
            .iter()
            .find_map(|(name, ty)| (*name == hdr).then_some(*ty))
    })
}

impl StructuredHeadersValid {
    /// Judge one header field across one section, from its joined value.
    ///
    /// Not one field line at a time, which is what this used to do. A List or a
    /// Dictionary is a structure over the whole field, its members may be spread
    /// across lines on purpose, and a line taken alone can fail in ways the field
    /// does not: split a String and each half is an unterminated quoted-string
    /// while the joined value is a String containing a comma. § 4.2 makes the
    /// combining a MUST and says why.
    ///
    // cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
    fn check_section(
        &self,
        headers: &hyper::HeaderMap,
        hdr: &str,
        section: &str,
        party: crate::lint::Party,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let mut lines: Vec<&str> = Vec::new();
        for hv in headers.get_all(hdr).iter() {
            // Not "not valid UTF-8", which this used to claim and is a different
            // statement: a well-formed multi-byte character fails here too.
            // Structured Fields are ASCII, and step 1 fails before any type is
            // considered -- which is what makes this the one failure a rule
            // holding no `field_type` can put a name to.
            let Ok(v) = hv.to_str() else {
                return vec![self.parse_failure(
                    ctx,
                    &STRUCTURED_FIELD_CHARACTER_FORBIDDEN,
                    hdr,
                    section,
                    party,
                    &format!(
                        "it holds {}, outside US-ASCII",
                        crate::helpers::shown::first_octet_outside_ascii(hv.as_bytes())
                    ),
                )];
            };
            lines.push(v);
        }
        if lines.is_empty() {
            return Vec::new();
        }
        let joined = lines.join(", ");
        let Some(ty) = field_type(hdr) else {
            return Vec::from_iter(validate_structured_field(&joined).map(|msg| {
                self.parse_failure(ctx, &STRUCTURED_FIELD_MALFORMED, hdr, section, party, &msg)
            }));
        };
        match parse_as(&joined, ty) {
            Err(defect) => vec![self.parse_failure(
                ctx,
                structured_field_defect(defect.kind),
                hdr,
                section,
                party,
                &format!(
                    "as the {} the field is defined as, {}",
                    type_name(ty),
                    defect.message
                ),
            )],
            Ok(keys) => {
                let mut out: Vec<Violation> = repeated(&keys)
                    .into_iter()
                    .map(|key| {
                        ctx.by(party).report_with(
                            &STRUCTURED_FIELD_KEY_DUPLICATED,
                            format!(
                                "The {} header '{}' gives the Dictionary key '{}' more than once; \
                                 a recipient keeps the last and ignores the others, so the earlier \
                                 ones have no effect",
                                section, hdr, key
                            ),
                        )
                    })
                    .collect();
                // A member's parameters are keyed too, one level down, and
                // § 4.2.3.2 resolves a repeated one the same way.
                let members = match ty {
                    StructuredType::Item => vec![joined.as_str()],
                    _ => crate::helpers::structured_fields::split_commas_outside_quotes(&joined),
                };
                for member in members {
                    for key in crate::helpers::structured_fields::repeated_parameter_keys(member) {
                        out.push(ctx.by(party).report_with(
                            &crate::violations::structured_fields::STRUCTURED_FIELD_PARAMETER_DUPLICATED,
                            format!(
                                "The {} header '{}' gives the parameter '{}' more than once on the member '{}'; \
                                 a recipient keeps the last and ignores the others, so the earlier \
                                 ones have no effect",
                                section,
                                hdr,
                                key,
                                crate::helpers::shown::shown_in_finding(crate::helpers::headers::trim_ows(member))
                            ),
                        ));
                    }
                }
                out
            }
        }
    }

    /// The finding, framed as what a recipient does about it.
    ///
    /// "Invalid" is not what either half of this costs. A parse failure takes
    /// the entire field with it -- every member, not the malformed one -- and
    /// RFC 9651 forbids field specifications from softening that, so the price
    /// of one stray character is the whole header. That sentence is the
    /// catalogue's now: both entries carry it, and what is left here is the
    /// half of the wording only the site knows -- which field, and in which
    /// section, was lost.
    ///
    /// Named for the failure rather than for the `Violation` it returns: an
    /// inherent `violation` would shadow `Rule::violation` without saying so.
    fn parse_failure(
        &self,
        ctx: &crate::rules::RuleContext<'_>,
        def: &'static ViolationDef,
        hdr: &str,
        section: &str,
        party: crate::lint::Party,
        msg: &str,
    ) -> Violation {
        ctx.by(party).report_with(
            def,
            format!(
                "The {} header '{}' fails Structured Fields parsing, so a recipient discards \
                 the whole field or treats the message as malformed: {}",
                section, hdr, msg
            ),
        )
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9651_3_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9651",
    section: Some("3.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9651.html#section-3.3",
    note: "The bare item types, including the Date and Display String added over RFC 8941",
};
const RFC_9651_2_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9651",
    section: Some("2.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9651.html#section-2.4",
    note: "Why a 9651 parser must accept the two new types: it parses everything an 8941 parser does, and more",
};
const REPORTING_3_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "Reporting API",
    section: Some("3.2"),
    url: "https://www.w3.org/TR/reporting-1/#header",
    note: "`Reporting-Endpoints` defined as a Dictionary, one of the configured fields whose registry cell is blank",
};
const FETCH_3_8: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "Fetch",
    section: Some("3.8"),
    url: "https://fetch.spec.whatwg.org/#sec-purpose-header",
    note: "`Sec-Purpose` defined as a structured header whose value is a token, an Item: a configured field whose registry cell is blank",
};
const RFC_9421_5_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9421",
    section: Some("5.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9421.html#section-5.1",
    note: "`Accept-Signature` defined as a Dictionary: a configured field whose registry cell is blank",
};
const RFC_9652_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9652",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc9652.html#section-2",
    note: "`Link-Template` defined as a List of Strings: a configured field whose registry cell is blank",
};
const RFC_9651_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9651",
    section: Some("5"),
    url: "https://www.rfc-editor.org/rfc/rfc9651.html#section-5",
    note: "The registry's \"Structured Type\" column — where the field_type each field is parsed as is published, for the fields that have one",
};

impl RuleMeta for StructuredHeadersValid {
    fn id(&self) -> &'static str {
        "structured_headers_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
# Every field the HTTP Field Name Registry lists as a Structured Field and that
# no other rule here owns -- read off the registry rather than recalled, because
# a list that names a criterion is a claim about a set and this one had drifted
# to four of it. A field is on this list when the registry's "Structured Type"
# column gives it one, or -- where that column is blank -- when the document the
# registry points at declares the type itself: `Reporting-Endpoints` is
# registered with an empty column and its own specification writes
# `Reporting-Endpoints = sf-dictionary`; Fetch defines `Sec-Purpose`, a request
# field, as one whose value must be a token, RFC 9421 `Accept-Signature` as a
# Dictionary and RFC 9652 `Link-Template` as a List. Registry membership is what
# bounds the list; a field nobody registered is not on it however its draft
# describes the value, which is why `Critical-CH` and the `Sec-CH-UA-*` client
# hints are absent.
#
# Each field is parsed as the type that column (or its document) gives it; a
# name added here that nothing types is accepted if it parses as any of the
# three. Where a field has its own rule -- Priority, Permissions-Policy, the four
# `Sec-Fetch-*` and `Sec-Fetch-Storage-Access` -- that rule reads its members
# too, and listing it here only doubles the finding.
headers = ["Accept-CH", "Accept-Query", "Accept-Signature",
    "Activate-Storage-Access", "Available-Dictionary", "Cache-Group-Invalidation", "Cache-Groups",
    "Cache-Status", "Capsule-Protocol", "CDN-Cache-Control", "Client-Cert",
    "Client-Cert-Chain", "Concealed-Auth-Export", "Connect-UDP-Bind",
    "Cross-Origin-Embedder-Policy-Report-Only",
    "Cross-Origin-Opener-Policy-Report-Only", "Dictionary-ID",
    "Incremental", "Link-Template", "Proxy-Public-Address", "Proxy-Status",
    "Reporting-Endpoints", "Sec-Purpose", "Signature", "Signature-Input",
    "Unencoded-Digest", "Use-As-Dictionary", "Want-Unencoded-Digest"]
"#
    }

    fn prepare(&self, cfg: &crate::config::Config) -> anyhow::Result<crate::rules::ResolvedRule> {
        let headers = crate::helpers::rule_config::parse_lowercased_list(
            cfg,
            self.id(),
            "headers",
            "header field-names to validate",
            "['Cache-Status','Proxy-Status']",
        )?;
        // The two standard keys, **after** this rule's own options, so a config
        // naming a bad option still fails on that option.
        crate::rules::validate_rule_table(cfg, self.id())?;
        Ok(crate::rules::ResolvedRule {
            state: Box::new(crate::helpers::rule_config::HeaderNameList { headers }),
        })
    }

    fn description(&self) -> &'static str {
        "Reports a configured header field whose value fails RFC 9651 Structured Fields parsing. The finding is not that a member is malformed but that the **whole field is gone**: §4.2, \"If parsing fails, either the entire field value MUST be ignored … or alternatively the complete HTTP message MUST be treated as malformed\", and field specifications are explicitly not allowed to loosen it. One uppercase letter in a Dictionary key costs every other member of the field.\n\n**Each field is parsed as the type it is defined as.** §4.2's algorithm takes a `field_type` — Dictionary, List or Item — and nothing on the wire carries it; the HTTP Field Name Registry's Structured Type column publishes it, and this rule carries that column. `Reporting-Endpoints` has a blank cell, and the Reporting API's §3.2 defines it as a Dictionary; `Sec-Purpose` has one too, and Fetch's §3.8 defines it as a token, an Item; so do `Accept-Signature`, a Dictionary by RFC 9421 §5.1, and `Link-Template`, a List of Strings by RFC 9652 §2. So `Reporting-Endpoints: \"https://example.com/r\"` is reported: it is a perfectly good String Item, and a Dictionary cannot begin with a DQUOTE, so a browser registers no endpoint. A failure names the member the parse stopped on, under the entry for what went wrong there. A name added to `headers` that nothing types is tried as all three instead, and passes if any of them parses it; when all three fail, the message says what each reading complained about, under `structured_field_malformed`. Point this rule at fields that have no rule of their own — one that reads the members will always say more.\n\n**Every field line is joined first**, as §4.2 requires. A List or Dictionary is a structure over the whole field and its members may be split across lines on purpose; a line judged alone can fail in ways the field does not, and a defect spread across two lines is invisible in either.\n\n**All seven bare-item types**, including the Date (`@1659578233`) and Display String (`%\"caf%c3%a9\"`) that RFC 9651 added over RFC 8941 — §2.4 is explicit that a parser implementing 9651 also parses everything an 8941 one does. A parameter value is any of them.\n\n**A Dictionary key written twice is reported** although the field parses: §4.2.2 keeps the last and ignores the others, so the earlier ones have no effect and the header still reads as though they did.\n\n**Not reported:** an empty List or Dictionary, which §4.2.1 and §4.2.2 parse into an empty structure rather than failing, and which RFC 9651 spells by leaving the field out — whether writing one anyway is worth saying is each field's question. An empty Item is reported, since §4.2.3 finds no bare item in it and the field is discarded."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9651_4_2,
            RFC_9651_4_2_2,
            RFC_9651_4_2_1_2,
            RFC_9651_4_2_3_1,
            RFC_9651_4_2_3_3,
            crate::violations::structured_fields::RFC_9651_4_2_3_2,
            RFC_9651_3_3,
            RFC_9651_2_4,
            RFC_9651_5,
            REPORTING_3_2,
            FETCH_3_8,
            RFC_9421_5_1,
            RFC_9652_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **A configured field is parsed out of whichever half carried it**, and a
    /// value that fails Structured Fields parsing was written by the peer that
    /// wrote the section — the same `section` the reader words its findings with.
    ///
    /// Both directions. Structured Fields is a way of writing a field value,
    /// not a property of requests or of responses, and the configured names are
    /// whatever the operator listed -- several registered Structured types are
    /// defined for one direction and several for both.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("a List, a Dictionary and their parameters"),
                snippet: "HTTP/1.1 200 OK\nCache-Status: ExampleCache; hit; ttl=376\nCDN-Cache-Control: max-age=60, stale-while-revalidate=30\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("the two types RFC 9651 added to RFC 8941"),
                snippet: "HTTP/1.1 200 OK\nProxy-Status: revdns; received-at=@1659578233\nCache-Status: ExampleCache; fwd=stale; detail=%\"caf%c3%a9\"\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an uppercase Dictionary key discards every directive beside it"),
                snippet: "HTTP/1.1 200 OK\nCDN-Cache-Control: Max-Age=60, stale-while-revalidate=30\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a String is written with DQUOTE; nothing here starts an sf-item with an apostrophe"),
                snippet: "HTTP/1.1 200 OK\nReporting-Endpoints: csp-endpoint='/csp-reports'\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a trailing comma leaves a member with nothing in it"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Platform, Sec-CH-UA-Model,\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a quoted-string with no closing DQUOTE"),
                snippet: "HTTP/1.1 200 OK\nCache-Status: ExampleCache; key=\"unterminated\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a Byte Sequence needs the second colon"),
                snippet: "HTTP/1.1 200 OK\nProxy-Status: revdns; digest=:YWJj\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a String is an Item, and Reporting-Endpoints is a Dictionary"),
                snippet: "HTTP/1.1 200 OK\nReporting-Endpoints: \"https://example.com/reports\"\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("one parameter key twice on a member: a recipient keeps the last, so ttl=-10 has no effect"),
                snippet: "HTTP/1.1 200 OK\nCache-Status: ExampleCache; hit; ttl=-10; ttl=60\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Fetch defines Sec-Purpose as a token, and two of them are a List"),
                snippet: "GET /next-page HTTP/1.1\nSec-Purpose: prefetch, prefetch\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("a prefetch for a prerender, the token with a parameter"),
                snippet: "GET /next-page HTTP/1.1\nSec-Purpose: prefetch;prerender\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Link-Template is a List of Strings, and Link's angle brackets start no item"),
                snippet: "HTTP/1.1 200 OK\nLink-Template: </{username}>; rel=\"item\"\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an Item that opens on its parameters has no bare item"),
                snippet: "HTTP/1.1 200 OK\nIncremental: ;a\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a Dictionary keeps the last of a repeated key"),
                snippet: "HTTP/1.1 200 OK\nCDN-Cache-Control: max-age=60, max-age=5\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an Inner List needs its closing parenthesis"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: (Sec-CH-UA-Model Sec-CH-UA-Platform\n",
            },
        ]
    }
}

impl Rule for StructuredHeadersValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let config: &crate::helpers::rule_config::HeaderNameList = ctx.state();
        // Every configured field is judged, and every failing one is its own
        // finding: the fields are independent — §4.2 parses each field value
        // on its own — so stopping at the first failure reported one defect
        // and silently swallowed the rest of the configured list.
        // cite(RFC 9651): "This document describes a set of data types and associated algorithms that are intended to make it easier and safer to define and handle HTTP header and trailer fields,"
        let mut out = Vec::new();
        for hdr in &config.headers {
            // The two sections are joined separately, never across the pair: the
            // sentence cited on `check_section` gathers the lines "in the same
            // section", so a request's field and a response's field of the same
            // name are two field values, not one.
            out.extend(self.check_section(
                &tx.request.headers,
                hdr,
                "request",
                crate::lint::Party::Client,
                ctx,
            ));
            if let Some(resp) = &tx.response {
                out.extend(self.check_section(
                    &resp.headers,
                    hdr,
                    "response",
                    crate::lint::Party::Server,
                    ctx,
                ));
            }
        }
        out
    }
}

/// Parse a joined field value as the `field_type` it is defined as, the way
/// § 4.2 does: the keys of a Dictionary that parsed, in the order written, and
/// nothing for a List or an Item that did.
///
/// **An empty value is the one place the three types part.** A List and a
/// Dictionary end on an empty structure, which RFC 9651 spells by leaving the
/// field out; whether writing one anyway is worth reporting is a field's own
/// question, and this reader serves many fields. An Item has no empty form:
/// § 4.2.3 finds no bare item, and the field is discarded.
///
// cite(RFC 9651 § 4.2.1): "No structured data has been found; return members (which is empty)."
// cite(RFC 9651 § 4.2.2): "No structured data has been found; return dictionary (which is empty)."
fn parse_as(s: &str, ty: StructuredType) -> Result<Vec<&str>, SfDefect> {
    // The same leniency as the untyped reading below: surrounding space is
    // discarded by step 2 and steps 6-7, and a tab is an artifact of the join.
    // cite(RFC 9651 § 4.2): "Discard any leading SP characters from input_string."
    let s = s.trim();
    let failed = |defect: Option<SfDefect>| defect.map_or(Ok(Vec::new()), Err);
    match ty {
        // cite(RFC 9651 § 4.2): "If field_type is "item", let output be the result of running Parsing an Item (Section 4.2.3) with input_string."
        StructuredType::Item => failed(parse_item(s)),
        // Not "nothing on it" for every List: an empty `Accept-CH` is how a
        // site empties the hint set a browser keeps for its origin.
        // cite(Client Hints Infrastructure § 3.2): "for its origin by sending an empty Accept-CH header in a response"
        StructuredType::List if s.is_empty() => Ok(Vec::new()),
        // cite(RFC 9651 § 4.2): "If field_type is "list", let output be the result of running Parsing a List (Section 4.2.1) with input_string."
        StructuredType::List => failed(parse_list(s)),
        // cite(RFC 9651 § 4.2): "If field_type is "dictionary", let output be the result of running Parsing a Dictionary (Section 4.2.2) with input_string."
        StructuredType::Dictionary => {
            parse_dictionary(s).map(|members| members.into_iter().map(|m| m.key).collect())
        }
    }
}

/// Each key written more than once, once, in the order it first repeats.
/// `u=1, u=2, u=3` is one fact about `u`.
// cite(RFC 9651 § 4.2.2): "Note that when duplicate Dictionary keys are encountered, all but the last instance are ignored."
fn repeated<'a>(keys: &[&'a str]) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        if keys[..i].contains(key) && !out.contains(key) {
            out.push(key);
        }
    }
    out
}

fn type_name(ty: StructuredType) -> &'static str {
    match ty {
        StructuredType::Item => "Item",
        StructuredType::List => "List",
        StructuredType::Dictionary => "Dictionary",
    }
}

/// Validate a joined field value as a Structured Field of no known type.
/// `Some(msg)` on failure.
///
/// The reading for a configured name nothing types: § 4.2 takes a
/// `field_type`, nothing on the wire carries one, and neither the registry's
/// Structured Type column nor [`TYPED_BY_THEIR_DOCUMENT`] names one for this
/// field. So all three are tried and the value passes if any of them parses
/// it. That is a real weakening -- `Priority: "u"` is a perfectly good String
/// Item and no Dictionary -- which is why a field with a published type is
/// parsed by [`parse_as`] instead.
///
// cite(RFC 9651 § 4.2): "Given an array of bytes as input_bytes that represent the chosen field's field-value (which is empty if that field is not present) and field_type (one of "dictionary", "list", or "item"), return the parsed field value."
fn validate_structured_field(s: &str) -> Option<String> {
    // The two byte-level checks § 4.2 makes before any field_type is chosen.
    //
    // Neither fires behind `check_section`, and that is worth saying rather
    // than discovering twice: a value only reaches here through
    // `HeaderValue::to_str`, which refuses %x00-%x1F, %x7F and everything at or
    // above %x80 alike, so the octet failure is caught one level up where it
    // has an entry of its own. What is left of this guard is a direct caller --
    // the tests below -- and the shape of the algorithm.
    if let Some(msg) = sf_field_bytes_invalid(s) {
        return Some(msg.into());
    }

    // Step 2 discards SP, and steps 6-7 require what is left to be empty, so
    // surrounding space is not a defect. `trim` also takes HTAB, where the
    // algorithm at this outermost level would not; that leniency is deliberate,
    // for the same reason the tab check above is -- a tab here is an artifact of
    // whatever joined the lines, not of the field's author.
    // cite(RFC 9651 § 4.2): "Discard any leading SP characters from input_string."
    let s = s.trim();

    // An empty value is not a parse failure. Two of the three algorithms end by
    // returning an empty structure, so a field-type-blind check cannot call it
    // one. A field whose own definition makes it an Item is the exception, and
    // only a reading that knows the type can make it: `parse_as` does.
    // cite(RFC 9651 § 4.2.1): "No structured data has been found; return members (which is empty)."
    // cite(RFC 9651 § 4.2.2): "No structured data has been found; return dictionary (which is empty)."
    if s.is_empty() {
        return None;
    }

    // cite(RFC 9651 § 4.2): "If field_type is "item", let output be the result of running Parsing an Item (Section 4.2.3) with input_string."
    let as_item = parse_item(s);
    // cite(RFC 9651 § 4.2): "If field_type is "list", let output be the result of running Parsing a List (Section 4.2.1) with input_string."
    let as_list = parse_list(s);
    // Only whether it parsed is wanted here; the members it yields are for a
    // caller that knows the field was defined as a Dictionary, which this
    // reading does not.
    // cite(RFC 9651 § 4.2): "If field_type is "dictionary", let output be the result of running Parsing a Dictionary (Section 4.2.2) with input_string."
    let as_dictionary = parse_dictionary(s).err();

    // No message from any one of the three means that reading consumed the
    // whole value, and one type accepting it is as much as this rule can ask.
    let (Some(as_item), Some(as_list), Some(as_dictionary)) = (as_item, as_list, as_dictionary)
    else {
        return None;
    };

    // Three typed answers arrive here and none of them is taken, which is the
    // same limit stated once more: each names the defect *its* reading stopped
    // on, and nothing in the message says which reading the field was written
    // for. A rule that knows its field is a Dictionary keeps the one answer it
    // asked for and reports the entry behind it; this reading keeps the wording of
    // all three and reports the coarse entry, which is what that entry is for.
    let (as_item, as_list, as_dictionary) =
        (as_item.message, as_list.message, as_dictionary.message);

    // All three readings failed, so all three are reported. Picking one would
    // be picking a field_type, and choosing the shortest complaint or the first
    // one would name a type the field may well not have -- a Dictionary told it
    // is an invalid Item has been told nothing.
    Some(format!(
        "as an Item, {}; as a List, {}; as a Dictionary, {}",
        as_item, as_list, as_dictionary
    ))
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &StructuredHeadersValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn make_cfg_with_headers(headers: &[&str]) -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "structured_headers_valid".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "headers".into(),
                    toml::Value::Array(
                        headers
                            .iter()
                            .map(|s| toml::Value::String(s.to_string()))
                            .collect(),
                    ),
                );
                t
            }),
        );
        cfg
    }

    /// The names the shipped default carries, parsed out of `config_example()`
    /// rather than retyped: a second copy of this list is a second thing to
    /// drift, which is the defect the list itself had.
    fn shipped_default_headers() -> Vec<String> {
        let cfg: toml::Table = toml::from_str(StructuredHeadersValid.config_example())
            .expect("the shipped config example is TOML");
        cfg.get("headers")
            .expect("the shipped config example sets `headers`")
            .as_array()
            .expect("`headers` is an array")
            .iter()
            .map(|v| {
                v.as_str()
                    .expect("every entry is a string")
                    .to_ascii_lowercase()
            })
            .collect()
    }

    /// The list's comment states a criterion, so the list is a claim about a
    /// set. It had drifted to four members of that set, and every field named
    /// here was absent while the registry gave it a Structured Type.
    #[rstest]
    #[case("reporting-endpoints")]
    #[case("signature")]
    #[case("signature-input")]
    #[case("client-cert")]
    #[case("capsule-protocol")]
    #[case("cross-origin-embedder-policy-report-only")]
    #[case("cross-origin-opener-policy-report-only")]
    #[case("incremental")]
    #[case("use-as-dictionary")]
    #[case("sec-purpose")]
    #[case("accept-signature")]
    #[case("link-template")]
    fn the_default_list_carries_the_field(#[case] name: &str) {
        assert!(
            shipped_default_headers().iter().any(|h| h == name),
            "`{}` meets the criterion the list states and is not on it",
            name
        );
    }

    /// § 4.2.3.2 keeps the last of a repeated parameter key, as § 4.2.2 keeps
    /// the last Dictionary key: each repeated key is reported once per member,
    /// and an Inner List's items' own parameters are not the member's.
    #[rstest]
    #[case::item_in_a_list("cache-status", "ExampleCache; hit; ttl=-10; ttl=60", &["ttl"])]
    #[case::proxy_status("proxy-status", "ExampleProxy; error=foo; error=http_protocol_error", &["error"])]
    #[case::second_member("cache-status", "A; hit, B; fwd=uri-miss; fwd=miss", &["fwd"])]
    #[case::distinct("cache-status", "ExampleCache; hit; ttl=60", &[])]
    #[case::inner_items_own("link-template", r#"("/a";x=1 "/b";x=2);y=1"#, &[])]
    fn a_parameter_key_given_twice_on_a_member_is_reported(
        #[case] name: &str,
        #[case] value: &str,
        #[case] keys: &[&str],
    ) {
        let found: Vec<_> = typed_findings(name, value)
            .into_iter()
            .filter(|v| v.violation == "structured_field_parameter_duplicated")
            .collect();
        assert_eq!(found.len(), keys.len(), "{value}: {found:?}");
        for (v, key) in found.iter().zip(keys) {
            assert!(
                v.message.contains(&format!("parameter '{key}'")),
                "{}",
                v.message
            );
        }
    }

    /// The other half of the same claim, and the half a list can only get wrong
    /// by growing. **Three kinds may not appear**, and the third is the one
    /// this comment used to fold into the other two: a field no registry lists,
    /// however its own draft describes the value; a field another rule owns,
    /// where listing it here doubles the finding and says less than that rule
    /// does; and a field the registry lists whose value is not a Structured
    /// Field at all, which this rule would report every well-formed instance of.
    ///
    /// The third kind is worth naming because it is not a decision — it is a
    /// field nothing reads. It held two entries until `Referrer-Policy` gained
    /// a rule of its own; `NEL` is what is left of it, and its value is a JSON
    /// object no rule in this tree parses.
    #[rstest]
    #[case("critical-ch")] // not registered at all
    #[case("sec-ch-ua")] // not registered at all
    #[case("nel")] // registered, and its value is a JSON object nothing reads
    #[case("referrer-policy")] // owned by referrer_policy_valid
    #[case("priority")] // owned by priority_header_syntax
    #[case("permissions-policy")] // owned by permissions_policy_directives_valid
    #[case("sec-fetch-dest")] // owned by sec_fetch_dest_value_valid
    #[case("sec-fetch-storage-access")] // owned by sec_fetch_storage_access_value_valid
    #[case("content-digest")] // owned by digest_header_syntax
    #[case("origin-agent-cluster")] // owned by origin_isolated_header_valid
    #[case("cross-origin-opener-policy")] // owned by cross_origin_opener_policy_valid
    fn the_default_list_leaves_the_field_out(#[case] name: &str) {
        assert!(
            !shipped_default_headers().iter().any(|h| h == name),
            "`{}` does not meet the criterion the list states and is on it",
            name
        );
    }

    /// The shape the widened list actually reaches, written as five origins
    /// send it: an apostrophe starts no `sf-item`, so the whole Dictionary is
    /// discarded and the response configures no reporting endpoint at all.
    #[test]
    fn an_apostrophe_is_not_a_string_delimiter() {
        let v = validate_structured_field(
            "csp-report-to-endpoint='/w/api.php?action=cspreport&format=json';",
        );
        assert!(
            v.is_some(),
            "a single-quoted member value must fail all three readings"
        );
    }

    /// And the half that must stay silent, because a rule that reported both
    /// spellings would report the field's commonest legal form.
    #[test]
    fn a_dquoted_string_member_is_a_dictionary() {
        assert!(
            validate_structured_field("csp-endpoint=\"https://example.com/reports\"").is_none(),
            "the legal spelling of the same member must draw nothing"
        );
    }

    #[rstest]
    #[case("foo", false)]
    #[case("\"string\"", false)]
    #[case("?1", false)]
    #[case("123", false)]
    #[case(":YWJj:", false)]
    fn parse_simple_item(#[case] value: &str, #[case] expect_err: bool) {
        let v = validate_structured_field(value);
        if expect_err {
            assert!(v.is_some());
        } else {
            assert!(v.is_none(), "unexpected parse error: {:?}", v);
        }
    }

    #[rstest]
    fn list_of_items_valid() {
        let v = validate_structured_field("u=1, i");
        assert!(v.is_none(), "unexpected parse error: {:?}", v);
    }

    #[rstest]
    fn dictionary_valid() {
        let v = validate_structured_field("sha-256=:YWJj:,");
        // trailing comma makes it invalid
        assert!(v.is_some());

        let v = validate_structured_field("sha-256=:YWJj:");
        assert!(v.is_none(), "unexpected parse error: {:?}", v);
    }

    #[rstest]
    fn bad_token_is_rejected() {
        let v = validate_structured_field("bad!token");
        // '!' is allowed as a tchar per the token grammar; accept as valid token
        assert!(v.is_none());
    }

    #[rstest]
    fn unbalanced_quotes_rejected() {
        let v = validate_structured_field("\"unterminated");
        assert!(v.is_some());
    }

    #[rstest]
    fn non_utf8_header_values_are_reported() {
        let rule = StructuredHeadersValid;
        let cfg = make_cfg_with_headers(&["x-struct"]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "x-struct",
            hyper::header::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        tx.request.headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        // header.to_str() will error and we expect a violation reporting invalid utf-8
        assert!(v.is_some());
    }

    #[rstest]
    fn validate_parses_config() -> anyhow::Result<()> {
        let mut full_cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["structured_headers_valid"]);
        full_cfg.rules.insert(
            "structured_headers_valid".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "headers".into(),
                    toml::Value::Array(vec![toml::Value::String("X-Struct".into())]),
                );
                t
            }),
        );

        let arc = StructuredHeadersValid.prepare(&full_cfg)?;
        let arc: &crate::helpers::rule_config::HeaderNameList =
            arc.state.downcast_ref().expect("header name list state");
        assert!(arc.headers.contains(&"x-struct".to_string()));
        Ok(())
    }

    #[rstest]
    fn invalid_byte_sequence_rejected() {
        let v = validate_structured_field(":???:");
        assert!(v.is_some());
    }

    #[rstest]
    fn empty_list_member_is_rejected() {
        let v = validate_structured_field("a,,b");
        assert!(v.is_some());
    }

    #[rstest]
    fn invalid_parameter_value_reports_violation() {
        let v = validate_structured_field("foo;bar=??");
        assert!(v.is_some());
    }

    #[rstest]
    fn empty_parameter_key_is_rejected() {
        let v = validate_structured_field("foo;=1");
        assert!(v.is_some());
    }

    #[rstest]
    fn response_header_invalid_is_reported() {
        let rule = StructuredHeadersValid;
        let cfg = make_cfg_with_headers(&["x-struct"]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("x-struct", "\"unterminated")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    #[rstest]
    fn quoted_comma_inside_quotes_is_allowed() {
        let v = validate_structured_field("a=\"x,y\", b");
        assert!(v.is_none());
    }

    #[rstest]
    fn semicolon_inside_quoted_param_allowed() {
        let v = validate_structured_field("t;note=\"a;b=;c\"");
        assert!(v.is_none());
    }

    #[rstest]
    fn control_chars_are_rejected() {
        let v = validate_structured_field("good\nbad");
        assert!(v.is_some());
    }

    #[rstest]
    fn token_like_with_colon_and_slash_valid() {
        let v = validate_structured_field("x:abc/def");
        assert!(v.is_none());
    }

    #[rstest]
    fn sf_key_uppercase_is_rejected_in_dictionary() {
        let v = validate_structured_field("BadKey=1");
        assert!(v.is_some());
    }

    #[rstest]
    fn dictionary_flag_with_param_valid() {
        let v = validate_structured_field("flag;foo=1");
        assert!(v.is_none());
    }

    #[rstest]
    fn list_of_dict_members_valid() {
        let v = validate_structured_field("a=1, b=2");
        assert!(v.is_none());
    }

    #[rstest]
    fn inner_list_empty_is_valid() {
        let v = validate_structured_field("interest-cohort=()");
        assert!(v.is_none());
    }

    #[rstest]
    fn inner_list_with_members_valid() {
        let v = validate_structured_field("a=(foo bar;baz=1)");
        assert!(v.is_none(), "unexpected parse error: {:?}", v);
    }

    #[rstest]
    fn inner_list_with_quoted_member_valid() {
        let v = validate_structured_field("x=(\"a b\" bar)");
        assert!(v.is_none());
    }

    #[rstest]
    fn invalid_inner_list_member_is_rejected() {
        let _v = validate_structured_field("a=(bad!token)");
        // bad!token is accepted as token by token grammar so this example uses an invalid form
        // instead use an actual invalid member such as an unbalanced quoted-string inside
        let v2 = validate_structured_field("a=(\"unterminated)");
        assert!(v2.is_some());
    }

    #[rstest]
    fn unrecognized_value_reports_violation() {
        // Value that is neither a valid Item, List nor Dictionary should be rejected
        let v = validate_structured_field("foo bar");
        assert!(v.is_some());
    }

    #[rstest]
    fn inner_list_param_invalid_key_is_rejected() {
        // inner-list with an invalid parameter key (digit) should be rejected
        let v = validate_structured_field("(foo);1=1");
        assert!(v.is_some());
    }

    #[rstest]
    fn inner_list_member_starting_with_digit_is_rejected() {
        // inner-list member starting with a digit is invalid as an item head
        let v = validate_structured_field("a=(1abc)");
        assert!(v.is_some());
    }

    #[rstest]
    fn quoted_param_with_escaped_quote_is_ok() {
        let v = validate_structured_field("foo;bar=\"a\\\"b\"");
        assert!(v.is_none());
    }

    #[rstest]
    fn numeric_variants() {
        assert!(validate_structured_field("-1").is_none());
        assert!(validate_structured_field("3.14").is_none());
    }

    #[rstest]
    fn byte_sequence_with_padding_valid() {
        let v = validate_structured_field(":YWJj=:");
        assert!(v.is_none());
    }

    // Config validation failures
    #[rstest]
    fn parse_config_rejects_missing_headers() -> anyhow::Result<()> {
        let rule = StructuredHeadersValid;
        let mut full_cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["structured_headers_valid"]);
        full_cfg.rules.insert(
            "structured_headers_valid".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t
            }),
        );

        assert!(rule.prepare(&full_cfg).is_err());
        Ok(())
    }

    #[rstest]
    fn parse_config_rejects_headers_not_array() -> anyhow::Result<()> {
        let rule = StructuredHeadersValid;
        let mut full_cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["structured_headers_valid"]);
        full_cfg.rules.insert(
            "structured_headers_valid".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert("headers".into(), toml::Value::String("x".into()));
                t
            }),
        );

        assert!(rule.prepare(&full_cfg).is_err());
        Ok(())
    }

    #[rstest]
    fn parse_config_rejects_empty_headers_array() -> anyhow::Result<()> {
        let rule = StructuredHeadersValid;
        let mut full_cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["structured_headers_valid"]);
        full_cfg.rules.insert(
            "structured_headers_valid".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert("headers".into(), toml::Value::Array(vec![]));
                t
            }),
        );

        assert!(rule.prepare(&full_cfg).is_err());
        Ok(())
    }

    #[rstest]
    fn parse_config_rejects_non_string_item() -> anyhow::Result<()> {
        let rule = StructuredHeadersValid;
        let mut full_cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["structured_headers_valid"]);
        full_cfg.rules.insert(
            "structured_headers_valid".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "headers".into(),
                    toml::Value::Array(vec![toml::Value::Integer(1)]),
                );
                t
            }),
        );

        assert!(rule.prepare(&full_cfg).is_err());
        Ok(())
    }

    #[rstest]
    fn invalid_list_member_is_rejected() {
        let v = validate_structured_field("a, \"unterminated");
        assert!(v.is_some());
    }

    #[rstest]
    fn invalid_dictionary_key_in_list_member_is_rejected() {
        let v = validate_structured_field("a, BadKey=1");
        // BadKey is invalid because of uppercase letter
        assert!(v.is_some());
    }

    #[rstest]
    fn invalid_parameter_key_in_item_is_rejected() {
        let v = validate_structured_field("foo;1=1");
        assert!(v.is_some());
    }

    #[rstest]
    fn invalid_bare_parameter_key_in_item_is_rejected() {
        let v = validate_structured_field("foo;1");
        assert!(v.is_some());
    }

    #[rstest]
    fn empty_parameter_in_dictionary_is_rejected() {
        let v = validate_structured_field("flag;");
        assert!(v.is_some());
    }

    #[rstest]
    fn empty_item_is_rejected() {
        let v = validate_structured_field(";a=1");
        assert!(v.is_some());
    }

    #[rstest]
    fn item_head_starting_with_digit_is_invalid() {
        let v = validate_structured_field("1abc");
        assert!(v.is_some());
    }

    #[rstest]
    fn invalid_dictionary_value_for_key_is_rejected() {
        let v = validate_structured_field("a=??");
        assert!(v.is_some());
    }

    #[rstest]
    fn dict_member_with_invalid_param_key_is_rejected() {
        let v = validate_structured_field("flag;1=1");
        assert!(v.is_some());
    }

    #[rstest]
    fn empty_dictionary_member_is_rejected() {
        let v = validate_structured_field("a=1, ,b=2");
        assert!(v.is_some());
    }

    #[rstest]
    fn dict_member_invalid_param_value_is_rejected() {
        let v = validate_structured_field("flag;foo=??");
        assert!(v.is_some());
    }

    #[rstest]
    fn empty_byte_sequence_is_accepted() {
        let v = validate_structured_field("::");
        assert!(v.is_none(), "unexpected parse error: {:?}", v);
    }

    #[rstest]
    fn quoted_string_with_control_char_is_rejected() {
        let v = validate_structured_field("\"bad\n\"");
        assert!(v.is_some());
    }

    #[rstest]
    fn number_edge_cases_are_rejected() {
        assert!(validate_structured_field("-").is_some());
        assert!(validate_structured_field(".5").is_some());
        assert!(validate_structured_field("1.").is_some());
    }

    #[rstest]
    fn sf_key_star_is_accepted() {
        let v = validate_structured_field("*=1");
        assert!(v.is_none());
    }

    #[rstest]
    fn token_like_starting_with_star_is_valid() {
        let v = validate_structured_field("*token");
        assert!(v.is_none());
    }

    #[rstest]
    fn equals_inside_quotes_is_ignored() {
        let v = validate_structured_field("a=\"b=c\"");
        assert!(v.is_none());
    }

    #[rstest]
    fn bare_parameter_is_accepted() {
        let v = validate_structured_field("foo;bar");
        assert!(v.is_none());
    }

    #[rstest]
    fn parameter_boolean_is_accepted() {
        let v = validate_structured_field("foo;bar=?1");
        assert!(v.is_none());
    }

    #[rstest]
    fn empty_quoted_string_is_accepted() {
        let v = validate_structured_field("\"\"");
        assert!(v.is_none());
    }

    #[rstest]
    fn parameter_value_token_is_accepted() {
        let v = validate_structured_field("t;foo=bar_baz-1");
        assert!(v.is_none());
    }

    #[rstest]
    fn parameter_key_with_dot_is_accepted() {
        let v = validate_structured_field("t;foo.bar=1");
        assert!(v.is_none());
    }

    #[rstest]
    fn dict_wildcard_key_with_param_is_accepted() {
        let v = validate_structured_field("*;p=1");
        assert!(v.is_none());
    }

    #[rstest]
    fn empty_dictionary_value_is_rejected() {
        let v = validate_structured_field("a=");
        assert!(v.is_some());
    }

    /// Nothing runs a rule's own `examples()` through it, so a Compliant one it
    /// rejects ships to the docs unchallenged. This rule published
    /// `Content-Digest: sha-256=:BASE64=` as compliant -- a Byte Sequence
    /// missing its closing colon, which the rule reports -- and three of the
    /// four non-compliant lines were non-compliant because of the `#` comment
    /// explaining why, which is part of the field value.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = StructuredHeadersValid;
        // The shipped default, not a copy of it. A second list here is a second
        // thing to drift, and it did: this test held four names while the
        // default had grown, so an example naming any other field was judged
        // against a config that did not read the field it named.
        let shipped = shipped_default_headers();
        let cfg = make_cfg_with_headers(&shipped.iter().map(String::as_str).collect::<Vec<_>>());

        let mut saw_a_finding = false;
        for ex in rule.examples() {
            assert!(
                !ex.snippet.contains('#'),
                "example carries a comment no HTTP message has: {:?}",
                ex.snippet
            );
            let pairs: Vec<(&str, &str)> = ex
                .snippet
                .lines()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();

            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&pairs);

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
                    // A repeated key, a Dictionary's or a member's parameter's, is
                    // the one finding on a field that parsed.
                    let said = if found.violation == STRUCTURED_FIELD_KEY_DUPLICATED.id
                        || found.violation
                            == crate::violations::structured_fields::STRUCTURED_FIELD_PARAMETER_DUPLICATED.id
                    {
                        "keeps the last"
                    } else {
                        "fails Structured Fields"
                    };
                    assert!(found.message.contains(said), "{found:?}");
                    saw_a_finding = true;
                }
            }
        }
        // The guard is only green because it ran: a config that fails to parse
        // makes every check_transaction here return None and proves nothing.
        assert!(saw_a_finding, "no example produced a finding");
    }

    #[rstest]
    fn needs_no_response() {
        let r = StructuredHeadersValid;
        assert!(!r.needs_response());
    }

    #[rstest]
    fn request_header_invalid_structured_is_reported() {
        let rule = StructuredHeadersValid;
        let cfg = make_cfg_with_headers(&["x-struct"]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "x-struct",
            hyper::header::HeaderValue::from_static("\"unterminated"),
        );
        tx.request.headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        if let Some(vi) = v {
            assert!(vi.message.contains("request header"));
        }
    }

    #[rstest]
    fn response_header_non_utf8_is_reported() {
        let rule = StructuredHeadersValid;
        let cfg = make_cfg_with_headers(&["x-struct"]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        // set response header to invalid bytes
        let mut rh = hyper::HeaderMap::new();
        rh.insert(
            "x-struct",
            hyper::header::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        if let Some(resp) = &mut tx.response {
            resp.headers = rh;
        }
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        if let Some(vi) = v {
            assert!(
                vi.message.contains("response header") || vi.message.contains("not valid UTF-8")
            );
        }
    }

    #[rstest]
    fn invalid_dictionary_value_in_list_member_is_rejected() {
        let v = validate_structured_field("a=??, b=1");
        assert!(v.is_some());
    }

    #[rstest]
    fn inner_list_param_key_invalid() {
        // parameter key after inner-list must be a valid sf-key
        let v = validate_structured_field("a=(foo);1=1");
        assert!(v.is_some());
    }

    #[rstest]
    fn inner_list_param_value_invalid() {
        // parameter value after inner-list must be token/quoted/boolean/number
        let v = validate_structured_field("a=(foo);baz=??");
        assert!(v.is_some());
    }

    #[rstest]
    #[case("a=(foo )")]
    #[case("a=( foo)")]
    #[case("a=(foo  bar)")]
    #[case("a=( )")]
    fn spaces_around_inner_list_members_are_discarded(#[case] value: &str) {
        // Section 4.2.1.2 discards leading SP before deciding whether the list
        // has ended, so a run of spaces -- or one before ")" -- is not a member.
        let v = validate_structured_field(value);
        assert!(v.is_none(), "unexpected parse error: {:?}", v);
    }

    #[rstest]
    fn comma_inside_inner_list_is_rejected() {
        // commas inside inner-lists should not split members and will produce invalid members
        let v = validate_structured_field("a=(foo,bar)");
        assert!(v.is_some());
    }

    #[rstest]
    fn token_like_with_question_mark_rejected() {
        // '?' is not accepted in token-like values
        let v = validate_structured_field("bad?token");
        assert!(v.is_some());
    }

    #[rstest]
    fn split_spaces_trailing_space_produces_empty_member() {
        let parts = split_spaces_outside_quotes("a ");
        assert_eq!(parts, vec!["a", ""]);
    }

    #[rstest]
    fn split_commas_respects_parentheses() {
        let parts = split_commas_outside_quotes("a,(b,c),d");
        assert_eq!(parts, vec!["a", "(b,c)", "d"]);
    }

    #[rstest]
    fn split_semicolons_respects_parentheses() {
        let parts = split_semicolons_outside_quotes("a;(b;c);d");
        assert_eq!(parts, vec!["a", "(b;c)", "d"]);
    }

    #[rstest]
    fn find_char_outside_quotes_ignores_quoted() {
        // '=' only inside a quoted-string should be ignored
        let s = "\"x=y\"";
        assert_eq!(find_char_outside_quotes(s, '='), None);
        // '=' outside quotes should be found at its position
        let s2 = "a=1,b=2";
        assert_eq!(find_char_outside_quotes(s2, '='), Some(1));
    }

    #[rstest]
    fn invalid_list_member_without_eq_is_rejected() {
        // list member that is neither an item nor a key=value should be rejected
        let v = validate_structured_field("a, ???");
        assert!(v.is_some());
        if let Some(message) = v {
            assert!(message.contains("invalid list member"));
        }
    }

    #[rstest]
    fn parse_item_invalid_item_reports_invalid_item_message() {
        // an unrecognized bare-item type is reported as an invalid item
        let v = parse_item("@foo");
        assert!(v.is_some());
        let defect = v.unwrap();
        assert!(defect.message.contains("invalid item"));
        assert_eq!(defect.kind, SfDefectKind::ValueMalformed);
    }

    #[rstest]
    fn parse_item_empty_parameter_is_rejected() {
        // trailing semicolon after an item should be treated as an empty parameter
        let v = parse_item("foo;");
        assert!(v.is_some());
        let defect = v.unwrap();
        assert!(defect.message.contains("empty parameter"));
        assert_eq!(defect.kind, SfDefectKind::MemberEmpty);
    }

    #[rstest]
    fn empty_input_is_an_empty_list_or_dictionary() {
        // Both Section 4.2.1 and Section 4.2.2 end by returning an empty
        // structure, so an empty value is only a failure for a field whose
        // definition makes it an Item -- which this rule does not know.
        let v = validate_structured_field("");
        assert!(v.is_none(), "unexpected parse error: {:?}", v);
    }

    #[rstest]
    fn single_comma_is_rejected_as_empty_list_members() {
        let v = validate_structured_field(",");
        assert!(v.is_some());
        if let Some(msg) = v {
            assert!(msg.contains("empty list member") || msg.contains("empty dictionary member"));
        }
    }

    #[rstest]
    fn item_param_with_empty_key_is_rejected() {
        // parameter name after semicolon cannot be empty when expressed as key=value
        let v = validate_structured_field("a=1;=1");
        assert!(v.is_some());
    }

    // The two types RFC 9651 added over RFC 8941. This rule names 9651 and a
    // 9651 parser is required to accept everything an 8941 one does *and* these.
    #[rstest]
    #[case("@1659578233")]
    #[case("a=@1659578233")]
    #[case("foo;when=@1659578233")]
    #[case("a=(@1 @2)")]
    #[case("%\"This is intended for display to %c3%bcsers.\"")]
    #[case("a=%\"caf%c3%a9\"")]
    #[case("foo;label=%\"caf%c3%a9\"")]
    fn dates_and_display_strings_are_accepted(#[case] value: &str) {
        let v = validate_structured_field(value);
        assert!(
            v.is_none(),
            "unexpected parse error for {:?}: {:?}",
            value,
            v
        );
    }

    #[rstest]
    #[case("@1.5")]
    #[case("%\"%C3%BC\"")]
    #[case("%\"unterminated")]
    fn malformed_dates_and_display_strings_are_rejected(#[case] value: &str) {
        assert!(validate_structured_field(value).is_some(), "{value:?}");
    }

    // Every bare-item type is a legal parameter value. Byte sequences were
    // rejected outright, which made an ordinary parameterized token a finding.
    #[rstest]
    #[case("foo;bar=:YWJj:")]
    #[case("u=3;x=:YWJj:")]
    #[case("a=(foo;h=:YWJj:)")]
    fn byte_sequence_parameter_values_are_accepted(#[case] value: &str) {
        let v = validate_structured_field(value);
        assert!(
            v.is_none(),
            "unexpected parse error for {:?}: {:?}",
            value,
            v
        );
    }

    // Every field value RFC 9651 prints as an example of a well-formed
    // Structured Field. The one that broke was `("foo"; a=1;b=2)`, where the
    // space belongs to a parameter and the member split took it as a separator.
    #[rstest]
    #[case("?1")]
    #[case(":cHJldGVuZCB0aGlzIGlzIGJpbmFyeSBjb250ZW50Lg==:")]
    #[case("@1659578233")]
    #[case("4.5")]
    #[case("a=?0, b, c; foo=bar")]
    #[case("a=(1 2), b=3, c=4;aa=bb, d=(5 6);valid")]
    #[case("en=\"Applepie\", da=:w4ZibGV0w6ZydGU=:")]
    #[case("foo=1, bar=2")]
    #[case("rating=1.5, feelings=(joy sadness)")]
    #[case("%\"This is intended for display to %c3%bcsers.\"")]
    #[case("1; a; b=?0")]
    #[case("5; foo=bar")]
    #[case("abc;a=1;b=2; cde_456, (ghi;jk=4 l);q=\"9\";r=w")]
    #[case("(\"foo\"; a=1;b=2);lvl=5, (\"bar\" \"baz\");lvl=1")]
    #[case("(\"foo\" \"bar\"), (\"baz\"), (\"bat\" \"one\"), ()")]
    #[case("sugar, tea, rum")]
    #[case("\"hello world\"")]
    #[case("foo123/456")]
    fn examples_printed_by_the_rfc_all_parse(#[case] value: &str) {
        let v = validate_structured_field(value);
        assert!(
            v.is_none(),
            "unexpected parse error for {:?}: {:?}",
            value,
            v
        );
    }

    #[rstest]
    fn a_space_before_a_parameter_semicolon_is_still_a_finding() {
        // Section 4.2.3.2 exits its loop unless the next character is ";", so
        // the space belongs to the inner list and what follows is a member
        // with no bare item in front of it.
        assert!(validate_structured_field("a=(\"foo\" ;b=2)").is_some());
    }

    #[rstest]
    fn nested_inner_lists_are_rejected() {
        // Section 4.2.1.2 parses each member as an Item, and the bare-item
        // dispatch has no branch for "(".
        assert!(validate_structured_field("a=((b))").is_some());
    }

    #[rstest]
    fn parameterized_key_is_not_read_as_a_dictionary_key() {
        // The "=" that follows a key is the one right after it; the first "="
        // anywhere in the member belongs to a parameter, and blaming a key of
        // "flag;p" describes something that is not a key.
        let v = validate_structured_field("flag;p=??");
        assert!(v.is_some());
        let msg = v.unwrap();
        assert!(!msg.contains("'flag;p'"), "{msg}");
        assert!(msg.contains("invalid parameter value"), "{msg}");
    }

    #[rstest]
    fn failure_message_names_each_reading_it_tried() {
        // No field_type is available, so a value that fails as all three has
        // three complaints; when they differ the message says which is which.
        let msg = validate_structured_field("a, ???").expect("should fail");
        assert!(msg.contains("as an Item,"), "{msg}");
        assert!(msg.contains("as a List,"), "{msg}");
        assert!(msg.contains("as a Dictionary,"), "{msg}");
    }

    #[rstest]
    fn a_dictionary_member_names_the_member_not_a_second_key() {
        let msg = validate_structured_field("u=3;q=?2").expect("should fail");
        assert!(msg.contains("for key 'q' on member 'u'"), "{msg}");
    }

    #[rstest]
    fn field_lines_are_joined_before_parsing() {
        let rule = StructuredHeadersValid;
        let cfg = make_cfg_with_headers(&["x-struct"]);

        // A String split across two lines: each line alone is an unterminated
        // quoted-string, and the joined value is a String containing a comma.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.append("x-struct", hyper::header::HeaderValue::from_static("\"foo"));
        hm.append("x-struct", hyper::header::HeaderValue::from_static("bar\""));
        tx.request.headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "unexpected finding: {:?}", v);
    }

    #[rstest]
    fn a_member_split_across_field_lines_is_still_a_finding() {
        let rule = StructuredHeadersValid;
        let cfg = make_cfg_with_headers(&["x-struct"]);

        // Joined, this is `a=1, BadKey=2` -- a defect neither line shows alone,
        // because "BadKey=2" on its own is a fine List of one Token.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.append("x-struct", hyper::header::HeaderValue::from_static("a=1"));
        hm.append(
            "x-struct",
            hyper::header::HeaderValue::from_static("BadKey=2"),
        );
        tx.request.headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    #[rstest]
    fn finding_says_what_a_recipient_does_with_the_field() {
        let rule = StructuredHeadersValid;
        let cfg = make_cfg_with_headers(&["x-struct"]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("x-struct", "\"unterminated")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("should report");
        // The coarse entry, and it is the right one here: three readings
        // failed and naming a member would mean naming a type this rule was
        // never told the field has.
        assert_eq!(v.violation, "structured_field_malformed");
        assert!(
            v.message.contains("discards the whole field"),
            "{}",
            v.message
        );
        assert!(
            !v.message.contains("Invalid structured-field"),
            "{}",
            v.message
        );
    }

    #[rstest]
    fn non_ascii_is_not_reported_as_invalid_utf8() {
        let rule = StructuredHeadersValid;
        let cfg = make_cfg_with_headers(&["x-struct"]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        // Well-formed UTF-8, and still outside the ASCII that step 1 requires.
        hm.insert(
            "x-struct",
            hyper::header::HeaderValue::from_bytes("caf\u{e9}".as_bytes()).unwrap(),
        );
        tx.request.headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("should report");
        assert_eq!(v.violation, "structured_field_character_forbidden");
        assert!(v.message.contains("outside US-ASCII"), "{}", v.message);
        assert!(v.message.contains("0xC3 after 'caf'"), "{}", v.message);
        assert!(!v.message.contains("UTF-8"), "{}", v.message);
    }

    /// Two configured fields, both malformed, are two findings — the split
    /// the Vec return exists for. Asserted through the all-findings helper;
    /// the single-finding tests above still read the first.
    #[test]
    fn each_failing_configured_field_is_its_own_finding() {
        let cfg = make_cfg_with_headers(&["x-first", "x-second"]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("x-first", "\"unterminated"),
            ("x-second", "\"also unterminated"),
        ]);
        let all = crate::test_helpers::run_rule_all(
            &StructuredHeadersValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(all[0].message.contains("x-first"), "{}", all[0].message);
        assert!(all[1].message.contains("x-second"), "{}", all[1].message);
    }

    /// Every finding one response header draws under the shipped default.
    fn typed_findings(name: &str, value: &str) -> Vec<crate::lint::Violation> {
        let shipped = shipped_default_headers();
        let cfg = make_cfg_with_headers(&shipped.iter().map(String::as_str).collect::<Vec<_>>());
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[(name, value)]);
        crate::test_helpers::run_rule_all(
            &StructuredHeadersValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
    }

    /// A registered field is parsed as the type its registry row gives it,
    /// and each value here parses as some other type: the any-of-three reading
    /// accepted every one, and a recipient running § 4.2 with the field's own
    /// type discards the field.
    #[rstest]
    // A String Item, and the field is a Dictionary (its document says so).
    #[case(
        "reporting-endpoints",
        "\"https://example.com/reports\"",
        "structured_field_key_malformed"
    )]
    // Two Items are a List, and the field is an Item.
    #[case("incremental", "?1, ?0", "structured_field_value_malformed")]
    // A Dictionary member, and the field is a List.
    #[case("accept-ch", "sec-ch-ua-model=?1", "structured_field_value_malformed")]
    // An Integer Item, and the field is a Dictionary, whose keys start with a
    // letter. (A bare `max-age` is a Dictionary: a key set to Boolean true.)
    #[case("cdn-cache-control", "60", "structured_field_key_malformed")]
    // A String Item, and the field is a Dictionary (RFC 9421 § 5.1).
    #[case("accept-signature", "\"sig1\"", "structured_field_key_malformed")]
    // Link's angle brackets, and the field is a List of Strings (RFC 9652 § 2):
    // `<` starts no sf-item.
    #[case(
        "link-template",
        "</{username}>; rel=\"item\"",
        "structured_field_value_malformed"
    )]
    // An Item has no empty form, where a List and a Dictionary do.
    #[case("incremental", "", "structured_field_value_empty")]
    #[case("dictionary-id", ";a", "structured_field_value_empty")]
    // The shape five origins send, read as the Dictionary it is: the key
    // parses, and the apostrophe starts no bare item.
    #[case(
        "reporting-endpoints",
        "csp-report-to-endpoint='/w/api.php?action=cspreport&format=json';",
        "structured_field_value_malformed"
    )]
    fn a_registered_field_is_parsed_as_its_own_type(
        #[case] name: &str,
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let all = typed_findings(name, value);
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].violation, expected, "{}", all[0].message);
        assert!(
            all[0].message.contains("the field is defined as"),
            "{}",
            all[0].message
        );
    }

    /// The other direction: each field's own type, written legally, including
    /// the empty List and Dictionary § 4.2.1 and § 4.2.2 return.
    #[rstest]
    #[case("reporting-endpoints", "a=\"https://example.com/r\", b=\"/r\"")]
    #[case("incremental", "?1")]
    #[case("dictionary-id", "\"abc\";x=1")]
    #[case("accept-ch", "Sec-CH-UA-Model, Sec-CH-UA-Platform-Version")]
    #[case("accept-ch", "")]
    #[case("cdn-cache-control", "max-age=60, no-store")]
    #[case("cdn-cache-control", "")]
    #[case("cache-status", "ExampleCache; hit, (a b)")]
    #[case(
        "accept-signature",
        "sig1=(\"@method\" \"@target-uri\");keyid=\"test-key-rsa-pss\""
    )]
    #[case("link-template", "\"/{username}\"; rel=\"item\"")]
    fn a_registered_field_in_its_own_type_draws_nothing(#[case] name: &str, #[case] value: &str) {
        let all = typed_findings(name, value);
        assert!(all.is_empty(), "{all:?}");
    }

    /// `Sec-Purpose` is a request field, typed by Fetch and not by the
    /// registry, and every user agent sends it on a prefetch: the field is an
    /// Item, so two of them are a List it cannot be, a space ends the bare
    /// item before the value does, and a parameter needs a bare item to sit on.
    #[rstest]
    #[case("prefetch, prefetch", Some("structured_field_value_malformed"))]
    #[case("pre fetch", Some("structured_field_value_malformed"))]
    #[case(";prerender", Some("structured_field_value_empty"))]
    #[case("prefetch", None)]
    #[case("prefetch;prerender", None)]
    fn a_purpose_is_read_as_the_item_fetch_defines(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let shipped = shipped_default_headers();
        let cfg = make_cfg_with_headers(&shipped.iter().map(String::as_str).collect::<Vec<_>>());
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-purpose", value)]);
        let all = crate::test_helpers::run_rule_all(
            &StructuredHeadersValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            all.iter().map(|v| v.violation.as_str()).collect::<Vec<_>>(),
            expected.into_iter().collect::<Vec<_>>(),
            "{all:?}"
        );
        if expected.is_some() {
            assert!(
                all[0].message.contains("request header"),
                "{}",
                all[0].message
            );
        }
    }

    /// A Dictionary that parsed keeps the last of a repeated key, so the
    /// earlier ones are dead text: one finding per key, however often it
    /// repeats, and none for a key written once.
    #[test]
    fn a_repeated_dictionary_key_is_reported_once_per_key() {
        let all = typed_findings(
            "cdn-cache-control",
            "max-age=1, no-store, max-age=2, max-age=3",
        );
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].violation, "structured_field_key_duplicated");
        assert!(all[0].message.contains("'max-age'"), "{}", all[0].message);

        let all = typed_findings(
            "reporting-endpoints",
            "a=\"/1\", b=\"/2\", a=\"/3\", b=\"/4\"",
        );
        assert_eq!(all.len(), 2, "{all:?}");
    }

    /// A List's members are not keyed, so a repetition there is two members.
    #[test]
    fn a_repeated_list_member_is_not_a_repeated_key() {
        assert!(typed_findings("accept-ch", "Sec-CH-UA, Sec-CH-UA").is_empty());
    }

    /// A configured name nothing types keeps the any-of-three reading: a
    /// String is a legal Item, and it draws nothing.
    #[test]
    fn an_untyped_name_is_accepted_as_any_type() {
        let cfg = make_cfg_with_headers(&["x-struct"]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("x-struct", "\"https://example.com/reports\"")],
        );
        let all = crate::test_helpers::run_rule_all(
            &StructuredHeadersValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(all.is_empty(), "{all:?}");
    }
}
