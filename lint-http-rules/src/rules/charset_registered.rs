// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::charset::{
    CHARSET_EMPTY, CHARSET_LABEL_UNREGISTERED, CHARSET_UNREGISTERED, ENCODING_4_2,
    JAVASCRIPT_CHARSET_UNREGISTERED, RFC_9110_8_3_2, RFC_9239_4_1,
};
use crate::violations::parameter::RFC_9110_5_6_6;
use crate::violations::quoted_string::RFC_9110_5_6_4;
use crate::violations::token::RFC_9110_5_6_2;
use crate::violations::ViolationDef;

pub struct CharsetRegistered;

/// What this rule is named for, and nothing else: a name that is in neither
/// the registry nor the configured list, and a `charset=""` whose quoting is
/// well formed and whose *name* is empty. The second is the pair worth keeping
/// apart: `charset=` is a parameter with no value and `charset=""` is a
/// parameter whose value is a `quoted-string` deriving exactly as it should,
/// holding a charset name of nothing. One is § 5.6.6's defect and the other is
/// § 8.3.2's.
///
/// **The parameter's form is not here.** `charset=` with nothing after it, a
/// `quoted-string` that does not close, an unquoted value holding an octet no
/// `tchar` admits: none of those is about character sets, and each is a defect
/// `content_type_valid` reports about the same field line, since that rule
/// reads every part of the `media-type`. This rule declared the seven too and
/// reported them a second time; a value that is no `parameter-value` names no
/// charset to look up, and it is passed over.
///
/// **A response's name the Encoding Standard labels is its own entry**, at
/// `info`: the user agent decoding the response gets the encoding from that
/// table, so the guessing `charset_unregistered` argues its level from does
/// not happen.
static DECLARED: &[&ViolationDef] = &[
    &CHARSET_EMPTY,
    &CHARSET_UNREGISTERED,
    &CHARSET_LABEL_UNREGISTERED,
    &JAVASCRIPT_CHARSET_UNREGISTERED,
];

/// The specification references this rule declares beyond the catalogue's
/// § 8.3.2, each named so a finding site can cite the one it enforces.
/// `specifications()` below is built from exactly these, so the docs and the
/// citations cannot name different text.
const RFC_2978_2_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 2978",
    section: Some("2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc2978.html#section-2.3",
    note: "`mime-charset`, the production a charset name actually follows. It and `token` are incomparable — `{`/`}` on one side, `*`/`.`/`|` on the other — so checking `token` is stricter in one direction and looser in the other, and neither direction changes a verdict",
};
const IANA_CHARACTER_SETS: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "IANA Character Sets",
    section: None,
    url: "https://www.iana.org/assignments/character-sets/character-sets.xhtml",
    note: "The registry this rule reads, as the snapshot this crate carries, names and aliases alike; the configured `allowed` array adds to it",
};

impl RuleMeta for CharsetRegistered {
    fn id(&self) -> &'static str {
        "charset_registered"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
# The IANA Character Sets registry is the check, every name and alias it lists,
# and this crate carries a snapshot of it. `allowed` names what this deployment
# knowingly uses beyond it, and adds to the registry rather than replacing it.
allowed = []
"#
    }

    fn prepare(&self, cfg: &crate::config::Config) -> anyhow::Result<crate::rules::ResolvedRule> {
        // Entries are folded once at prepare time rather than at every
        // comparison, which is sound because the matching itself is defined to
        // ignore case.
        // cite(RFC 9110 § 8.3.2): "In both cases, charset names are matched case-insensitively."
        let allowed = crate::helpers::rule_config::parse_lowercased_additions(
            cfg,
            self.id(),
            "allowed",
            "['utf8']",
        )?;
        // The two standard keys, **after** this rule's own options, so a config
        // naming a bad option still fails on that option.
        crate::rules::validate_rule_table(cfg, self.id())?;
        Ok(crate::rules::ResolvedRule {
            state: Box::new(crate::helpers::rule_config::AllowedList { allowed }),
        })
    }

    fn description(&self) -> &'static str {
        "Check charset names against the IANA Character Sets registry, wherever HTTP writes one. A `Content-Type`'s `charset` parameter is one site and an `Accept-Charset` member is the other; the rule also reports a quoted charset name of nothing (`charset=\"\"`).\n\n**Two fields, one question, and that is what the rule is named after.** RFC 9110 §8.3.2 defines charset names once and §12.5.2 sends a reader there for the ones an `Accept-Charset` carries, so the same name reached through a `parameter` value and through a bare `token` is the same name. Reading only `Content-Type` left a field whose every member *is* a charset name unasked. **Every unregistered member of an `Accept-Charset` is reported**, unlike the `Content-Type` walk, which picks the first of however many lines: `#( ( token / \"*\" ) [ weight ] )` states a preference per position, so three names nobody registered are three names to correct. The `*` is exempt, being the production's other alternative rather than a charset; an empty member and a name that is not a `token` are `accept_charset_valid`'s findings, since a name that does not derive is not a name to look up.\n\n**The registry is the check.** RFC 9110 §8.3.2 says charset names *ought to* be registered in the IANA \"Character Sets\" registry, and this crate carries a snapshot of it: every name, preferred MIME name and alias, so `latin1` is as registered as `ISO-8859-1`. It used to ask a three-name list in its configuration instead, which reported `Shift_JIS`, `windows-1252` and every other registered charset as unregistered. **`allowed` adds to the registry**: a deployment that knowingly sends a name nobody registered names it there. **A response's name the Encoding Standard labels is reported at `info`** (`charset_label_unregistered`), naming the encoding a user agent decodes it as: `charset=utf8` is no registered name, and every browser reads it as UTF-8 by the standard's table, so nothing is guessed. A request's name is read by a server, which the table does not bind, and stays `charset_unregistered`. **A JavaScript type's name is its registration's**: RFC 9239 §4.1 has the parameter on those types name a registered charset, so there an unlisted name, in either direction, is `javascript_charset_unregistered` in place of either. Whether a registered name is one a type's own document allows is `media_type_charset_valid`'s question. Matching is case-insensitive, as §8.3.2 requires, and a quoted value is compared after unescaping, since the quoted and unquoted forms are equivalent.\n\n**`token` is not the charset production.** An unquoted name is checked against `token`, while a charset name follows `mime-charset` (RFC 2978 §2.3). The two sets are *incomparable*: `mime-charset` admits `{` and `}` that `token` rejects, and `token` admits `*`, `.` and `|` that `mime-charset` rejects — so `charset=utf.8` reaches the registry check rather than being called malformed. Neither direction changes a verdict: RFC 9110 §8.3.2 says no registered charset name uses braces, and a name carrying `.` or `*` is reported by the registry check unless the registry or `allowed` holds it. Only which rule says so differs.\n\n**Scope:** this rule reports only on charsets. A `Content-Type` that does not parse as a `media-type`, a `charset` parameter whose value is no `token` or `quoted-string` (`charset=`, `charset=\"utf-8`, `charset=utf@8`), and the presence of more than one `Content-Type` field line are all `content_type_valid`'s findings, since that rule reads every part of the `media-type`, and a value that is not a `parameter-value` names no charset to look up; everything about an `Accept-Charset` member other than its name — the weight, the empty element, the deprecation — is `accept_charset_valid`'s. It reads every `Content-Type` and every `Accept-Charset` line in the header section of each message, in both directions, and attributes each to whoever wrote it; trailers are not read, since a `Content-Type` there is malformed framing rather than a charset question.\n\n**One silence worth knowing about:** an unbalanced quote in an *earlier* parameter swallows the rest of the value, so `boundary=\"unterminated; charset=bogus` yields no charset finding here. The value is malformed and `content_type_valid` reports it; there is genuinely no parameter list left to read once the quoting breaks."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_8_3_2,
            crate::violations::accept_charset::RFC_9110_12_5_2,
            RFC_9110_5_6_6,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
            RFC_2978_2_3,
            IANA_CHARACTER_SETS,
            ENCODING_4_2,
            RFC_9239_4_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The `which` this reader already threads for its wording is the same
    /// fork the answer takes.** A `charset` parameter is read out of the
    /// request's `Content-Type` and then out of the response's, and the peer
    /// that wrote the field section is the one that wrote the parameter.
    ///
    /// The parameter this rule reads lives in `Content-Type`, and it is that
    /// field's definition — not the charset section — that puts both directions
    /// in reach: a request and a response each carry a representation.
    /// cite(RFC 9110 § 8.3): "The "Content-Type" header field indicates the media type of the associated representation: either the representation enclosed in the message content or the selected representation, as determined by the message semantics."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET / HTTP/1.1\nHost: example.com\nContent-Type: text/plain; charset=utf-8",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/html; charset=\"UTF-8\"\nX-Content-Type-Options: nosniff\n\n<html>...</html>",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(registered, and on no list a deployment keeps)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/plain; charset=Shift_JIS",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/plain; charset=unknown-charset",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a label the Encoding Standard reads, which IANA does not hold)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/html; charset=utf8\nX-Content-Type-Options: nosniff\n\n<html>...</html>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a JavaScript type, whose registration requires a registered name)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/javascript; charset=utf8\nX-Content-Type-Options: nosniff",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a quoted charset name of nothing)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/plain; charset=\"\"",
            },
        ]
    }
}

impl Rule for CharsetRegistered {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and the finding it yields is kept. A
        // charset the request names is not the one the response names, and an
        // unrecognized one in each is two peers' defects. Within a section the
        // first unregistered charset is still the one reported — that choice
        // among equals is this rule's and is unchanged.
        let mut out = Vec::new();
        {
            let config: &crate::helpers::rule_config::AllowedList = ctx.state();
            use crate::helpers::media_type::parse_media_type;

            // Registered, or named by the operator as a name this deployment
            // uses beyond the registry. An alias counts: the registry lists it
            // so that a recipient can recognise it.
            let listed = |name: &str| {
                crate::registries::charset_registered(name)
                    || config.allowed.contains(&name.to_ascii_lowercase())
            };
            let unregistered = |name: &str, site: &str| {
                format!(
                    "Charset '{name}' in {site} is not in the IANA Character Sets registry, and this rule's `allowed` list does not name it"
                )
            };
            // What a user agent decodes a response's label as, and the name
            // both documents give that encoding, where the registry holds it.
            let labelled = |name: &str, encoding: &str| {
                let registered = if crate::registries::charset_registered(encoding) {
                    format!(", and '{encoding}' names that encoding in both")
                } else {
                    String::new()
                };
                format!(
                    "Charset '{name}' in the response Content-Type is not in the IANA Character Sets registry, and this rule's `allowed` list does not name it; the Encoding Standard labels it {encoding}, which a user agent decodes the response as{registered}"
                )
            };

            // A JavaScript type's unregistered name: the value it sits in,
            // and what a user agent decodes it as where the Encoding Standard
            // labels it, since a label is no guess and the registered name
            // for that encoding is the repair.
            let javascript_unregistered =
                |val: &str, name: &str, which: &str, decoded: Option<&str>| {
                    let decoded = decoded
                        .map(|encoding| {
                            let repair = if crate::registries::charset_registered(encoding) {
                                format!(", so '{encoding}' is the name to write")
                            } else {
                                String::new()
                            };
                            format!(
                                "; the Encoding Standard labels it {encoding}, which a user agent decodes the script as{repair}"
                            )
                        })
                        .unwrap_or_default();
                    format!(
                        "Charset '{name}' in the {which} Content-Type '{}' is not in the IANA Character Sets registry, and RFC 9239 has a JavaScript type's charset parameter name a registered charset{decoded}",
                        crate::helpers::shown::shown_in_finding(val.trim_matches([' ', '\t']))
                    )
                };

            let check_header = |which: &str,
                                val: &str,
                                party: crate::lint::Party|
             -> Option<Violation> {
                // A value that is not a media-type at all has no parameters to read,
                // and saying so is `content_type_valid`'s finding, not
                // this one's. The `media-type` grammar is the helper's.
                let parsed = match parse_media_type(val) {
                    Ok(p) => p,
                    Err(_) => return None,
                };

                // The walk over the parameters is the shared reader's, which
                // owns the quote-aware split, the cut at the first `=`, the
                // unescaping of a `quoted-string`, and the `token` check that
                // passes over a value deriving from neither. A value that is
                // no `parameter-value` names no charset, and the defect is
                // `content_type_valid`'s, which reads every parameter of the
                // same `media-type`.
                let javascript = crate::helpers::media_type::is_javascript(&parsed);
                for value in parsed
                    .params
                    .map(crate::helpers::media_type::charset_names)
                    .unwrap_or_default()
                {
                    // `charset=""` reaches here and `charset=` does not: the
                    // value *is* a `parameter-value`, a `quoted-string`
                    // deriving exactly as it should, and what is empty is the
                    // charset name inside it. So this is § 8.3.2's defect
                    // rather than § 5.6.6's, and it waits for a `charset`
                    // subject — the two look like one finding and are two.
                    if value.is_empty() {
                        return Some(ctx.by(party).report_with(
                                &CHARSET_EMPTY,
                                format!(
                                    "Invalid Content-Type in {}: empty 'charset' parameter, which names no charset, so a recipient decodes the content as it would with no charset parameter at all",
                                    which
                                ),
                            ));
                    }

                    // The registry, and then what the operator adds to it. The
                    // "ought to" that motivates the whole rule is quoted on
                    // `charset_unregistered`, which is what this reports. The
                    // fold is the matching rule, not a convenience, and that
                    // sentence stays here because it is what this comparison
                    // does rather than what the defect is.
                    // cite(RFC 9110 § 8.3.2): "In both cases, charset names are matched case-insensitively."
                    if listed(&value) {
                        continue;
                    }

                    // A response is decoded by a user agent, which gets the
                    // encoding from the Encoding Standard's table; a label
                    // there names one to it, whatever IANA holds. A request is
                    // read by a server, which the table does not bind, and a
                    // label getting the replacement encoding has none of its
                    // content decoded.
                    // cite(Encoding § 4.2): "If label is an ASCII case-insensitive match for any of the labels listed in the table below, then return the corresponding encoding; otherwise return failure."
                    let decoded = (party == crate::lint::Party::Server)
                        .then(|| crate::registries::encoding_for_label(&value))
                        .flatten()
                        .filter(|encoding| *encoding != "replacement");

                    // **A JavaScript type's registration binds the name
                    // harder**, so on those types its entry is the one
                    // reported, in either direction: where § 8.3.2's name
                    // *ought to* be registered, RFC 9239's MUST be. What a
                    // user agent decodes a label as is still said, since it
                    // is still true.
                    // cite(RFC 9239 § 4.1): "If present, the value of the charset parameter MUST be a registered charset [CHARSETS] and is considered valid if it matches the mime-charset production defined in Section 2.3 of [RFC2978]."
                    if javascript {
                        return Some(ctx.by(party).report_with(
                            &JAVASCRIPT_CHARSET_UNREGISTERED,
                            javascript_unregistered(val, &value, which, decoded),
                        ));
                    }
                    return Some(match decoded {
                        Some(encoding) => ctx
                            .by(party)
                            .report_with(&CHARSET_LABEL_UNREGISTERED, labelled(&value, encoding)),
                        // A label the table gives the replacement encoding is
                        // one a user agent knows and decodes nothing by, which
                        // is the cost the operator needs: the whole content.
                        // cite(Encoding § 14.1.1): "If replacement error returned is false, then set replacement error returned to true and return error."
                        // cite(Encoding § 4.2): "If label is an ASCII case-insensitive match for any of the labels listed in the table below, then return the corresponding encoding; otherwise return failure."
                        None => {
                            let refused = if party == crate::lint::Party::Server
                                && crate::registries::encoding_for_label(&value)
                                    == Some("replacement")
                            {
                                "; the Encoding Standard maps it to the replacement encoding, so a user agent decodes none of the content, showing a single replacement character in its place"
                            } else {
                                ""
                            };
                            ctx.by(party).report_with(
                                &CHARSET_UNREGISTERED,
                                format!(
                                    "{}{refused}",
                                    unregistered(&value, &format!("the {which} Content-Type"))
                                ),
                            )
                        }
                    });
                }
                None
            };

            // Every Content-Type field line, not just the first. `get_header_str`
            // returns one value, and §8.3 is explicit that implementations differ
            // over which member of a duplicated Content-Type they act on — so no
            // line can be dismissed as the one nobody reads. The loop reports the
            // first unregistered charset it finds, which is a choice among equals
            // rather than a claim about precedence.
            //
            // That there is more than one line is `content_type_valid`'s
            // finding to report; this rule adds nothing by repeating it, and says
            // only what it owns: whether a charset it can see is recognized.
            let check_all = |which: &str,
                             headers: &hyper::HeaderMap,
                             party: crate::lint::Party|
             -> Option<Violation> {
                for hv in headers.get_all("content-type").iter() {
                    // Decoded from the raw octets, not through `to_str`, which
                    // refuses `obs-text` — legal in a `quoted-string`, so
                    // `charset="<0xE4>bogus"` and any value with obs-text in a
                    // *neighbouring* parameter are well-formed media-types whose
                    // charset still has to be judged. Skipping them meant an
                    // unregistered charset alongside an obs-text parameter was
                    // reported by nothing at all. Where obs-text is not legal, in an
                    // unquoted `token`, the check below already rejects it.
                    // cite(RFC 9110 § 5.5): "A recipient SHOULD treat other allowed octets in field content (i.e., obs-text) as opaque data."
                    let s = crate::helpers::headers::field_line_as_written(hv);
                    if let Some(v) = check_header(which, &s, party) {
                        return Some(v);
                    }
                }
                None
            };

            // The second site of the one question this rule is named after.
            // § 12.5.2 sends a reader to § 8.3.2 for the names an
            // `Accept-Charset` carries, and its production spells them as a
            // bare `token` rather than as a `parameter` value — so the same
            // name, the same registry and the same configured list, reached
            // through a different grammar. Reading only `Content-Type` left a
            // field whose every member *is* a charset name unasked.
            //
            // **Every unregistered member is reported, and that differs from
            // the `Content-Type` walk above on purpose.** A `Content-Type`
            // states one charset and the loop there picks the first of however
            // many lines as a choice among equals; `#( ( token / "*" ) [ weight ] )`
            // states a preference per position, so a client naming three
            // charsets nobody registered has three names to correct.
            // cite(RFC 9110 § 12.5.2): "Accept-Charset = #( ( token / "*" ) [ weight ] )"
            // cite(RFC 9110 § 12.5.2): "Charset names are defined in Section 8.3.2."
            let check_accept_charset =
                |headers: &hyper::HeaderMap, party: crate::lint::Party| -> Vec<Violation> {
                    let mut found = Vec::new();
                    for line in
                        crate::helpers::headers::field_lines_as_written(headers, "accept-charset")
                    {
                        for member in crate::helpers::list::sender_list_members(line.as_str()) {
                            // The primary, which is everything before the weight's
                            // `;`. What follows it is `accept_charset_valid`'s.
                            let name = crate::helpers::headers::trim_ows(
                                member.split(';').next().unwrap_or(""),
                            );
                            // Three members this rule has nothing to say about, and
                            // each is already somebody's finding. The asterisk is
                            // the production's other alternative rather than a
                            // charset called `*`; an empty primary and a name that
                            // is not a `token` are `accept_charset_valid`'s, which
                            // reads the same members for the same field — and a
                            // name that does not derive is not a name to look up.
                            // cite(RFC 9110 § 12.5.2): "The special value "*", if present in the Accept-Charset header field, matches every charset that is not mentioned elsewhere in the field."
                            if name.is_empty()
                                || name == "*"
                                || crate::helpers::token::find_invalid_token_char(name).is_some()
                            {
                                continue;
                            }
                            // Matched case-insensitively, which is § 8.3.2's
                            // sentence about charset names wherever they appear.
                            // cite(RFC 9110 § 8.3.2): "In both cases, charset names are matched case-insensitively."
                            if !listed(name) {
                                found.push(ctx.by(party).report_with(
                                    &CHARSET_UNREGISTERED,
                                    unregistered(name, "Accept-Charset"),
                                ));
                            }
                        }
                    }
                    found
                };

            out.extend(check_all(
                "request",
                &tx.request.headers,
                crate::lint::Party::Client,
            ));
            out.extend(check_accept_charset(
                &tx.request.headers,
                crate::lint::Party::Client,
            ));
            if let Some(resp) = &tx.response {
                out.extend(check_all(
                    "response",
                    &resp.headers,
                    crate::lint::Party::Server,
                ));
                out.extend(check_accept_charset(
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
static REGISTRATION: &dyn crate::rules::Rule = &CharsetRegistered;

#[cfg(test)]
mod accept_charset_site {
    use super::*;

    /// The shipped configuration, spelled out: the rule enabled and `allowed`
    /// empty, so the registry alone decides.
    fn cfg() -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "charset_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert("allowed".into(), toml::Value::Array(vec![]));
                t
            }),
        );
        cfg
    }

    fn run(field: &str, value: &str) -> Vec<crate::lint::Violation> {
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[(field, value)]);
        crate::test_helpers::run_rule_all(
            &CharsetRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg(),
        )
    }

    fn ids(found: &[crate::lint::Violation]) -> Vec<&str> {
        found.iter().map(|v| v.violation.as_str()).collect()
    }

    /// **One question, two fields.** § 8.3.2 defines charset names once and
    /// § 12.5.2 sends a reader there for the ones an `Accept-Charset` carries,
    /// so a name the configured list does not cover is the same finding
    /// whichever grammar spelled it — a `parameter` value or a bare `token`.
    #[test]
    fn the_same_name_is_the_same_finding_in_either_field() {
        assert_eq!(
            ids(&run("content-type", "text/plain;charset=utf8")),
            vec!["charset_unregistered"]
        );
        assert_eq!(
            ids(&run("accept-charset", "utf8")),
            vec!["charset_unregistered"]
        );
    }

    /// **Every unregistered member, not the first.** The field states one
    /// preference per position, so a client naming three charsets nobody
    /// registered has three names to correct — and a walk that stopped at the
    /// first told it about one. The `Content-Type` walk above picks the first
    /// of however many *lines* for a different reason: that field states one
    /// charset, and which duplicated line a recipient acts on is undefined.
    #[test]
    fn every_unregistered_member_is_reported() {
        let found = run("accept-charset", "utf8, x-sjis;q=0.5, cp1252");
        assert_eq!(
            ids(&found).len(),
            3,
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        for name in ["utf8", "x-sjis", "cp1252"] {
            assert!(
                found.iter().any(|v| v.message.contains(name)),
                "{name} unreported"
            );
        }
    }

    /// **Three members this rule has nothing to say about.** The `*` is the
    /// production's other alternative rather than a charset called `*`; an
    /// empty primary and a name that is not a `token` are
    /// `accept_charset_valid`'s, and a name that does not derive is not a name
    /// to look up. Reporting any of them here would be a second finding on a
    /// value another rule already names.
    #[rstest::rstest]
    #[case("*")]
    #[case("*;q=0.1")]
    #[case("utf-8, *;q=0.1")]
    #[case(";q=0.5")]
    #[case("utf@8")]
    #[case("utf-8,,us-ascii")]
    fn a_member_that_is_not_a_name_is_not_looked_up(#[case] value: &str) {
        assert!(
            run("accept-charset", value).is_empty(),
            "{value} drew {:?}",
            ids(&run("accept-charset", value))
        );
    }

    /// The shipped list, matched case-insensitively as § 8.3.2 requires, and
    /// the weight does not reach the name.
    #[rstest::rstest]
    #[case("utf-8")]
    #[case("UTF-8")]
    #[case("utf-8;q=0.8")]
    #[case("utf-8, iso-8859-1;q=0.5, us-ascii")]
    fn a_configured_name_draws_nothing(#[case] value: &str) {
        assert!(run("accept-charset", value).is_empty(), "{value}");
    }

    /// A response carrying the field was written by a server, and naming the
    /// client would send the operator to the wrong peer.
    #[test]
    fn a_responses_member_is_the_servers() {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("accept-charset", "utf8")],
        );
        let found = crate::test_helpers::run_rule_all(
            &CharsetRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg(),
        );
        assert_eq!(ids(&found), vec!["charset_unregistered"]);
        assert_eq!(found[0].party, Some(crate::lint::Party::Server));
    }

    /// **A registered name is silent under any of its registered spellings.**
    /// The registry lists a preferred MIME name, a name and aliases for most
    /// charsets, and a recipient is meant to recognise each; § 12.5.2's own
    /// example (`iso-8859-5, unicode-1-1`) is two of them. Every one of these
    /// was reported while a three-name list stood in for the registry.
    #[rstest::rstest]
    #[case("iso-8859-5, unicode-1-1;q=0.8")]
    #[case("Shift_JIS, windows-1252")]
    #[case("latin1, csISOLatin1, ISO_8859-1:1987")]
    #[case("EUC-JP, GB2312, Big5, KOI8-R")]
    fn a_registered_name_is_not_reported(#[case] value: &str) {
        let found = run("accept-charset", value);
        assert!(found.is_empty(), "{value}: {found:?}");
    }

    /// Every line of the section, not the first: repeated field lines are one
    /// list, and a name written on the second is a name the sender wrote.
    #[test]
    fn every_field_line_is_read() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers.append(
            "accept-charset",
            hyper::header::HeaderValue::from_static("utf8"),
        );
        tx.request.headers.append(
            "accept-charset",
            hyper::header::HeaderValue::from_static("x-sjis"),
        );
        let found = crate::test_helpers::run_rule_all(
            &CharsetRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg(),
        );
        assert_eq!(ids(&found).len(), 2, "{found:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    fn make_cfg() -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "charset_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![
                        toml::Value::String("utf-8".into()),
                        toml::Value::String("iso-8859-1".into()),
                        toml::Value::String("us-ascii".into()),
                    ]),
                );
                t
            }),
        );
        cfg
    }

    /// A parameter's form is one defect, reported once, by the rule that reads
    /// every part of the `media-type`. The charset and boundary readers used to
    /// re-read it on their way to the name and report it a second time, under
    /// the same id about the same octets; a value that is no `parameter-value`
    /// names no charset and no boundary, so they now pass it over.
    #[rstest]
    #[case("text/plain; charset=", "parameter_value_empty")]
    #[case("text/plain; charset=\"utf-8", "quoted_string_delimiter_missing")]
    #[case("text/plain; charset=\"ut\"f8\"", "quoted_string_quote_escape_missing")]
    #[case("text/plain; charset=ut@f8", "token_character_forbidden")]
    #[case("multipart/mixed; boundary=", "parameter_value_empty")]
    #[case("multipart/mixed; boundary=\"abcd", "quoted_string_delimiter_missing")]
    #[case(
        "multipart/mixed; boundary=\"ab\"cd\"",
        "quoted_string_quote_escape_missing"
    )]
    #[case("multipart/mixed; boundary=ab@cd", "token_character_forbidden")]
    fn a_parameters_form_is_reported_once(#[case] ct: &str, #[case] id: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", ct)]);
        let history = crate::transaction_history::TransactionHistory::empty();
        let run = |rule: &dyn Rule, cfg: &crate::config::Config| {
            crate::test_helpers::run_rule_all(rule, &tx, &history, cfg)
        };

        let grammar = run(
            &crate::rules::content_type_valid::ContentTypeValid,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_valid"]),
        );
        let ids: Vec<&str> = grammar.iter().map(|v| &*v.violation).collect();
        assert_eq!(ids, [id], "{ct}: {grammar:?}");

        let charset = run(&CharsetRegistered, &make_cfg());
        assert!(charset.is_empty(), "{ct}: {charset:?}");
        let boundary = run(
            &crate::rules::multipart_boundary_syntax::MultipartBoundarySyntax,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "multipart_boundary_syntax",
            ]),
        );
        assert!(boundary.is_empty(), "{ct}: {boundary:?}");
    }

    /// `charset=""` is the pair that must not collapse into the one above: the
    /// value is a `quoted-string` and derives exactly as § 5.6.6 says, so what
    /// is empty is the charset name — a defect of the name and not of the
    /// parameter carrying it, which is why the two answer under different ids.
    #[test]
    fn a_quoted_empty_charset_is_not_the_parameters_defect() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[(
                "content-type",
                "text/plain; charset=\"\"",
            )]);
        let found = crate::test_helpers::run_rule(
            &CharsetRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .expect("a finding");
        assert_eq!(found.violation, "charset_empty");
        assert_ne!(found.violation, "parameter_value_empty");
        assert!(
            found.message.ends_with(
                "a recipient decodes the content as it would with no charset parameter at all"
            ),
            "{}",
            found.message
        );
    }

    #[rstest]
    #[case(Some("text/plain; charset=utf-8"), false)]
    #[case(Some("text/html; charset=ISO-8859-1"), false)]
    #[case(Some("text/plain; charset=us-ascii"), false)]
    #[case(Some("text/plain"), false)]
    #[case(Some("text/plain; charset=unknown-charset"), true)]
    #[case(Some("text/plain; charset=us!ascii"), true)]
    #[case(Some("text/plain; charset=\"UTF-8\""), false)]
    #[case(Some("text/plain; charset=\"\""), true)]
    // A ";" inside a quoted parameter value does not start a new parameter.
    // These have no charset parameter at all, so there is nothing to report.
    #[case(Some("multipart/form-data; boundary=\"x; charset=bogus\""), false)]
    #[case(Some("multipart/form-data; boundary=\"x; charset=utf-8\""), false)]
    // A real charset whose quoted value contains ";" is read whole, so the
    // verdict is "unrecognized", not "malformed quoted-string".
    #[case(Some("text/plain; charset=\"a;b\""), true)]
    // Still found when it follows a quoted value carrying a ";".
    #[case(Some("multipart/form-data; boundary=\"a;b\"; charset=utf-8"), false)]
    #[case(Some("multipart/form-data; boundary=\"a;b\"; charset=bogus"), true)]
    #[case(None, false)]
    fn check_response_cases(
        #[case] ct: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = CharsetRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(v) = ct {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-type", v)]);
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

    /// Every published snippet is run through this rule and, for the Compliant
    /// ones, through the other rules that inspect `Content-Type` on the side of
    /// the message the example shows. Nothing else does this, so a snippet this
    /// rule accepts but a sibling rejects would ship in the docs as the
    /// recommended spelling. Four families have now published one.
    ///
    /// Deliberately not in the list: `content_type_present`, which fires
    /// on a request-side example only because the synthetic response carries no
    /// Content-Type — a fixture artefact, not a disagreement about the snippet.
    #[test]
    fn published_examples_survive_the_other_content_type_rules() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = CharsetRegistered;
        // The example config is the one the docs describe, so the allowlist the
        // examples are judged against is the one a reader would have.
        let toml_src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../lint-http/config_example.toml"),
        )
        .expect("config_example.toml must be readable");
        let cfg: crate::config::Config =
            toml::from_str(&toml_src).expect("config_example.toml must parse");
        let siblings: [(&str, &dyn Rule); 4] = [
            (
                "well-formed",
                &crate::rules::content_type_valid::ContentTypeValid,
            ),
            (
                "charset presence",
                &crate::rules::charset_present::CharsetPresent,
            ),
            (
                "media-type allowlist",
                &crate::rules::content_type_registered::ContentTypeRegistered,
            ),
            (
                "nosniff",
                &crate::rules::x_content_type_options_present::XContentTypeOptionsPresent,
            ),
        ];

        for ex in rule.examples() {
            // Every header line is fed in, not just Content-Type: dropping one
            // silently would mean judging a message the example does not show.
            let mut pairs: Vec<(&str, &str)> = Vec::new();
            let mut in_headers = true;
            for line in ex.snippet.lines() {
                if line.starts_with("HTTP/") || line.contains(" HTTP/1.1") {
                    continue;
                }
                if line.is_empty() {
                    in_headers = false;
                    continue;
                }
                if !in_headers {
                    continue; // message body
                }
                let (k, v) = line.split_once(": ").unwrap_or_else(|| {
                    panic!("example header line is not `Name: value`: {line:?}")
                });
                pairs.push((k, v));
            }
            assert!(
                pairs
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type")),
                "example carries no Content-Type: {}",
                ex.snippet
            );

            // Examples are written as whole messages, so honour the start-line.
            let on_response = ex.snippet.starts_with("HTTP/");
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            if on_response {
                tx.response.as_mut().unwrap().headers =
                    crate::test_helpers::make_headers_from_pairs(&pairs);
            } else {
                tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
            }
            let history = crate::transaction_history::TransactionHistory::empty();

            let v = crate::test_helpers::run_rule(&rule, &tx, &history, &cfg);
            match ex.compliance {
                Compliance::Compliant => {
                    assert!(
                        v.is_none(),
                        "rule rejects its Compliant example {:?}: {v:?}",
                        ex.snippet
                    );
                    for (name, sibling) in siblings {
                        let other = crate::test_helpers::run_rule(sibling, &tx, &history, &cfg);
                        assert!(
                            other.is_none(),
                            "the {name} rule rejects a Compliant example {:?}: {other:?}",
                            ex.snippet
                        );
                    }
                }
                Compliance::NonCompliant => {
                    let v = v.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {:?}", ex.snippet)
                    });
                    // The example must fail for *this* rule's reason.
                    assert_eq!(v.rule, rule.id(), "{:?} -> {v:?}", ex.snippet);
                }
            }
        }
    }

    #[rstest]
    // An unbalanced quote in an earlier parameter swallows the rest of the
    // value, so no charset parameter survives to be judged. The value is
    // malformed and `content_type_valid` reports it; there is
    // genuinely nothing left to read here. Pinned so the silence is a decision.
    #[case("text/plain; boundary=\"unterminated; charset=bogus")]
    #[case("text/plain; boundary=x\"; charset=bogus")]
    #[case("text/plain; x=\"a\"b\"; charset=bogus")]
    #[case("text/plain; boundary=\"q\\\"; charset=bogus")]
    fn an_unbalanced_quote_earlier_in_the_value_leaves_no_charset(#[case] val: &str) {
        let rule = CharsetRegistered;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", val)]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "{val} -> {v:?}");

        // ...and the sibling that owns malformed values does report it.
        let sibling_cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_valid"]);
        let other = crate::test_helpers::run_rule(
            &crate::rules::content_type_valid::ContentTypeValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &sibling_cfg,
        );
        assert!(other.is_some(), "{val} is unreported by both rules");
    }

    #[rstest]
    // obs-text is legal in a quoted-string, so these are well-formed media
    // types whose charset still has to be judged. `to_str` refused them and the
    // rule went silent, which meant nothing in the linter reported the charset.
    #[case(b"text/plain; charset=bogus; x=\"\xe4\"", true)]
    #[case(b"text/plain; charset=\"\xe4bogus\"", true)]
    #[case(b"text/plain; charset=\"\xe4\"; x=1", true)]
    // obs-text does not make a registered charset unregistered.
    #[case(b"text/plain; charset=utf-8; x=\"\xe4\"", false)]
    fn obs_text_does_not_hide_the_charset(#[case] raw: &[u8], #[case] expect_violation: bool) {
        use hyper::header::HeaderValue;
        let rule = CharsetRegistered;
        let cfg = make_cfg();
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.insert("content-type", HeaderValue::from_bytes(raw).unwrap());
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.is_some(),
            expect_violation,
            "{:?} -> {v:?}",
            String::from_utf8_lossy(raw)
        );
    }

    #[rstest]
    #[case(&["text/plain; charset=utf-8", "text/plain; charset=bogus"], true)]
    #[case(&["text/plain; charset=bogus", "text/plain; charset=utf-8"], true)]
    #[case(&["text/plain; charset=utf-8", "text/plain; charset=us-ascii"], false)]
    fn every_field_line_is_checked(#[case] values: &[&str], #[case] expect_violation: bool) {
        // An unregistered charset on a second Content-Type line used to be
        // invisible, though RFC 9110 §8.3 says a recipient may well be the one
        // acting on it. That two lines are present is a different rule's
        // finding, so this rule stays quiet about the count.
        let rule = CharsetRegistered;
        let cfg = make_cfg();
        let pairs: Vec<(&str, &str)> = values.iter().map(|v| ("content-type", *v)).collect();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&pairs);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(v.is_some(), expect_violation, "{values:?} -> {v:?}");
        if let Some(v) = v {
            assert!(!v.message.contains("Multiple"), "{}", v.message);
        }
    }

    #[rstest]
    #[case(Some("text/plain; charset=utf-8"), false)]
    #[case(Some("text/plain; charset=unknown-charset"), true)]
    #[case(Some("text/plain; charset=us!ascii"), true)]
    // Not a `parameter-value`, so no name to look up: `content_type_valid`'s.
    #[case(Some("text/plain; charset=\"broken"), false)]
    #[case(None, false)]
    fn check_request_cases(
        #[case] ct: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = CharsetRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = ct {
            tx.request.headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-type", v)]);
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

    /// A response labelled with a name the Encoding Standard gives the
    /// replacement encoding says what that costs a user agent: the content.
    /// The same label in a request, which a server reads, does not.
    #[rstest]
    #[case(false, true)]
    #[case(true, false)]
    fn a_replacement_label_names_its_cost(#[case] request: bool, #[case] said: bool) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "text/plain; charset=replacement",
        )]);
        if request {
            tx.request.headers = headers;
        } else {
            tx.response.as_mut().unwrap().headers = headers;
        }
        let got = crate::test_helpers::run_rule_all(
            &CharsetRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&CharsetRegistered),
        );
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].violation, "charset_unregistered");
        assert_eq!(
            got[0].message.contains("decodes none of the content"),
            said,
            "{}",
            got[0].message
        );
    }

    /// The `Content-Type` site asks the same registry: a registered name in
    /// either section is silent, an unregistered one is reported about the
    /// section's writer. A response's name the Encoding Standard labels is
    /// `charset_label_unregistered`, since the user agent decoding it gets
    /// its encoding from that table; the same name in a request, which a
    /// server reads, and a label getting the replacement encoding, which
    /// decodes nothing, are `charset_unregistered`.
    #[rstest]
    #[case(false, "text/html; charset=Shift_JIS", None)]
    #[case(false, "text/plain; charset=\"windows-1252\"", None)]
    #[case(false, "text/plain; charset=latin1", None)]
    #[case(false, "text/plain; charset=utf8", Some("charset_label_unregistered"))]
    #[case(
        false,
        "text/plain; charset=cp1252",
        Some("charset_label_unregistered")
    )]
    #[case(
        false,
        "text/plain; charset=\"x-mac-roman\"",
        Some("charset_label_unregistered")
    )]
    #[case(false, "text/plain; charset=replacement", Some("charset_unregistered"))]
    #[case(
        false,
        "text/plain; charset=unknown-charset",
        Some("charset_unregistered")
    )]
    #[case(true, "text/plain; charset=utf8", Some("charset_unregistered"))]
    #[case(
        true,
        "text/plain; charset=unknown-charset",
        Some("charset_unregistered")
    )]
    fn the_content_type_site_asks_the_registry(
        #[case] request: bool,
        #[case] ct: &str,
        #[case] expected: Option<&str>,
    ) {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["charset_registered"]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers = crate::test_helpers::make_headers_from_pairs(&[("content-type", ct)]);
        if request {
            tx.request.headers = headers;
        } else {
            tx.response.as_mut().expect("a response").headers = headers;
        }
        let found = crate::test_helpers::run_rule_all(
            &CharsetRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected.into_iter().collect::<Vec<_>>(), "{ct}");
        if let Some(v) = found.first() {
            let party = if request {
                crate::lint::Party::Client
            } else {
                crate::lint::Party::Server
            };
            assert_eq!(v.party, Some(party));
        }
    }

    /// The sentence names what a user agent decodes the label as, and the
    /// name both documents give that encoding where IANA holds it.
    #[rstest]
    #[case(
        "utf8",
        "Charset 'utf8' in the response Content-Type is not in the IANA Character Sets registry, and this rule's `allowed` list does not name it; the Encoding Standard labels it UTF-8, which a user agent decodes the response as, and 'UTF-8' names that encoding in both"
    )]
    #[case(
        "x-mac-ukrainian",
        "Charset 'x-mac-ukrainian' in the response Content-Type is not in the IANA Character Sets registry, and this rule's `allowed` list does not name it; the Encoding Standard labels it x-mac-cyrillic, which a user agent decodes the response as"
    )]
    fn a_label_is_named_with_what_it_decodes_as(#[case] name: &str, #[case] message: &str) {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["charset_registered"]);
        let ct = format!("text/plain; charset={name}");
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", ct.as_str())],
        );
        let found = crate::test_helpers::run_rule_all(
            &CharsetRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].message, message);
    }

    /// `allowed` adds to the registry, so leaving it out asks the registry
    /// alone. It used to be required, and a configuration that only enabled
    /// the rule left it unprepared.
    #[test]
    fn parse_config_accepts_an_absent_allowed_array() -> anyhow::Result<()> {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["charset_registered"]);
        let parsed = CharsetRegistered.prepare(&cfg)?;
        let parsed: &crate::helpers::rule_config::AllowedList =
            parsed.state.downcast_ref().expect("allowed list state");
        assert!(parsed.allowed.is_empty());
        Ok(())
    }

    /// And an empty one is the shipped default rather than a rule that would
    /// report every name: the registry is still there to answer.
    #[test]
    fn parse_config_accepts_an_empty_allowed_array() -> anyhow::Result<()> {
        let mut cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["charset_registered"]);
        cfg.rules.insert(
            "charset_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert("allowed".into(), toml::Value::Array(vec![]));
                t
            }),
        );

        let parsed = CharsetRegistered.prepare(&cfg)?;
        let parsed: &crate::helpers::rule_config::AllowedList =
            parsed.state.downcast_ref().expect("allowed list state");
        assert!(parsed.allowed.is_empty());
        Ok(())
    }

    #[test]
    fn parse_config_rejects_non_string_allowed_item() {
        let mut cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["charset_registered"]);
        cfg.rules.insert(
            "charset_registered".into(),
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

        let res = CharsetRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_rejects_allowed_not_array() {
        let mut cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["charset_registered"]);
        cfg.rules.insert(
            "charset_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert("allowed".into(), toml::Value::String("utf-8".into()));
                t
            }),
        );
        let res = CharsetRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_rejects_non_table_rule_cfg() {
        let mut cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["charset_registered"]);
        cfg.rules.insert(
            "charset_registered".into(),
            toml::Value::String("not-a-table".into()),
        );
        let res = CharsetRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn malformed_content_type_is_ignored() {
        // If Content-Type fails to parse, this rule should return None (other rules handle well-formedness)
        let rule = CharsetRegistered;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn charset_name_case_and_spacing_ok() {
        let rule = CharsetRegistered;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "text/plain; CHARSET = UTF-8",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn param_without_equals_is_ignored_response() {
        // A parameter without an '=' should be ignored, producing no violation
        let rule = CharsetRegistered;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "text/plain; charset",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn param_without_equals_is_ignored_request() {
        // Same as response, but for requests
        let rule = CharsetRegistered;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "text/plain; charset",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn trailing_semicolon_is_ignored() {
        // Trailing semicolons should not cause errors
        let rule = CharsetRegistered;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "text/plain; charset=utf-8;",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn duplicate_charset_param_reports_violation() {
        let rule = CharsetRegistered;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "text/plain; charset=utf-8; charset=unknown-charset",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    #[test]
    fn parse_allowed_config_missing_rule_errors() {
        let cfg = crate::config::Config::default();
        let res = CharsetRegistered.prepare(&cfg);
        assert!(res.is_err());
        let msg = res.unwrap_err().to_string();
        assert!(msg.contains("requires configuration") || msg.contains("missing"));
    }

    #[test]
    fn validate_parses_config() -> anyhow::Result<()> {
        let mut full_cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["charset_registered"]);
        full_cfg.rules.insert(
            "charset_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("utf-8".into())]),
                );
                t
            }),
        );

        let arc = CharsetRegistered.prepare(&full_cfg)?;
        let arc: &crate::helpers::rule_config::AllowedList =
            arc.state.downcast_ref().expect("allowed list state");
        assert!(arc.allowed.contains(&"utf-8".to_string()));
        Ok(())
    }

    #[test]
    fn obs_text_in_an_unquoted_charset_is_the_media_type_readers() {
        // An unquoted value must satisfy `token`, which admits no octet above
        // %x7F, so a bare obs-text byte here is not a charset name at all. This
        // rule reported it too, under the same id as the rule reading every
        // parameter; it is that rule's alone now.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let bad = HeaderValue::from_bytes(b"text/plain; charset=\xff").unwrap();
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .insert("content-type", bad);
        let history = crate::transaction_history::TransactionHistory::empty();

        let here = crate::test_helpers::run_rule(&CharsetRegistered, &tx, &history, &make_cfg());
        assert!(here.is_none(), "{here:?}");
        let msg = crate::test_helpers::run_rule(
            &crate::rules::content_type_valid::ContentTypeValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_valid"]),
        )
        .expect("must be reported")
        .message;
        assert!(msg.contains("invalid character"), "{msg}");
    }

    #[test]
    fn id_and_scope_are_expected() {
        let rule = CharsetRegistered;
        assert_eq!(rule.id(), "charset_registered");
        assert!(!rule.needs_response());
    }
}

#[cfg(test)]
mod javascript_site {
    use super::*;

    fn cfg(allowed: &[&str]) -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "charset_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(
                        allowed
                            .iter()
                            .map(|a| toml::Value::String(a.to_string()))
                            .collect(),
                    ),
                );
                t
            }),
        );
        cfg
    }

    fn found(
        request: bool,
        ct: &str,
        allowed: &[&str],
    ) -> Vec<(String, Option<crate::lint::Party>, String)> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers = crate::test_helpers::make_headers_from_pairs(&[("content-type", ct)]);
        if request {
            tx.request.headers = headers;
        } else {
            tx.response.as_mut().unwrap().headers = headers;
        }
        crate::test_helpers::run_rule_all(
            &CharsetRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg(allowed),
        )
        .into_iter()
        .map(|v| (v.violation.to_string(), v.party, v.message))
        .collect()
    }

    /// **RFC 9239's MUST stands where § 8.3.2's "ought to" stands**, on the
    /// JavaScript names and on nothing else, and the one name is reported once.
    /// A label the Encoding Standard reads still says what a user agent decodes
    /// it as, and names the registered spelling where the registry has one.
    #[rstest::rstest]
    #[case(false, "text/javascript; charset=utf8", "javascript_charset_unregistered", Some("labels it UTF-8, which a user agent decodes the script as, so 'UTF-8' is the name to write"))]
    #[case(
        false,
        "Application/JavaScript; charset=\"utf8\"",
        "javascript_charset_unregistered",
        Some("labels it UTF-8")
    )]
    #[case(
        false,
        "text/ecmascript; charset=no-such-charset",
        "javascript_charset_unregistered",
        None
    )]
    // A request is read by a server, which the label table does not bind.
    #[case(
        true,
        "text/javascript; charset=utf8",
        "javascript_charset_unregistered",
        None
    )]
    // A name browsers run and RFC 9239 does not register is any other type.
    #[case(
        false,
        "text/x-javascript; charset=utf8",
        "charset_label_unregistered",
        Some("labels it UTF-8")
    )]
    #[case(
        false,
        "text/plain; charset=utf8",
        "charset_label_unregistered",
        Some("labels it UTF-8")
    )]
    #[case(true, "text/plain; charset=utf8", "charset_unregistered", None)]
    fn a_javascript_types_unregistered_name_is_its_registrations(
        #[case] request: bool,
        #[case] ct: &str,
        #[case] id: &str,
        #[case] says: Option<&str>,
    ) {
        let found = found(request, ct, &[]);
        assert_eq!(found.len(), 1, "{ct}: {found:?}");
        let (got, party, message) = &found[0];
        assert_eq!(got, id, "{ct}: {message}");
        let expected_party = if request {
            crate::lint::Party::Client
        } else {
            crate::lint::Party::Server
        };
        assert_eq!(*party, Some(expected_party));
        assert!(message.contains(
            ct.split(';')
                .nth(1)
                .unwrap()
                .split('=')
                .nth(1)
                .unwrap()
                .trim_matches('"')
        ));
        match says {
            Some(text) => assert!(message.contains(text), "{message}"),
            None => assert!(!message.contains("Encoding Standard"), "{message}"),
        }
        if id == "javascript_charset_unregistered" {
            assert!(message.contains(ct), "the value is named: {message}");
        }
    }

    /// The other direction: a registered name, an alias, and a name the
    /// operator lists draw nothing on a JavaScript type, as on any other.
    #[rstest::rstest]
    #[case("text/javascript; charset=UTF-8", &[])]
    #[case("text/javascript; charset=ISO-8859-1", &[])]
    #[case("application/javascript; charset=latin1", &[])]
    #[case("text/javascript; charset=utf8", &["utf8"])]
    #[case("text/javascript", &[])]
    fn a_listed_name_on_a_javascript_type_draws_nothing(
        #[case] ct: &str,
        #[case] allowed: &[&str],
    ) {
        assert!(found(false, ct, allowed).is_empty(), "{ct}");
        assert!(found(true, ct, allowed).is_empty(), "{ct}");
    }
}
