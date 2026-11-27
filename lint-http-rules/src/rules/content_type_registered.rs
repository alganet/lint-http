// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::media_type::{
    HTML_SCRIPTING_4_12_1_2, JAVASCRIPT_MEDIA_TYPE_OBSOLETE, MEDIA_TYPE_UNREGISTERED,
    RFC_9110_8_3_1,
};
use crate::violations::ViolationDef;

/// One entry, and it is the pair's own: everything this rule reports is a
/// well-formed `media-type` that neither the registry nor the operator's list
/// holds. A value that does not parse is declined here and is the syntax
/// rules' finding.
///
/// The second is the name a response's JavaScript goes by, which is the same
/// question asked of one family of names: HTML has a server use
/// `text/javascript` and no other JavaScript MIME type, registered or not.
static DECLARED: &[&ViolationDef] = &[&MEDIA_TYPE_UNREGISTERED, &JAVASCRIPT_MEDIA_TYPE_OBSOLETE];

pub struct ContentTypeRegistered;

/// The specification references this rule declares beyond the catalogue's
/// § 8.3.1, each named so a finding site can cite the one it enforces.
/// `specifications()` below is built from exactly these, so the docs and the
/// citations cannot name different text.
const RFC_6838_4_2_8: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6838",
    section: Some("4.2.8"),
    url: "https://www.rfc-editor.org/rfc/rfc6838.html#section-4.2.8",
    note: "Structured syntax suffixes — a suffix is appended to a base subtype after a `+`, which is what a `+json` allowlist entry matches",
};
const IANA_MEDIA_TYPES: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "IANA Media Types",
    section: None,
    url: "https://www.iana.org/assignments/media-types/media-types.xhtml",
    note: "The registry this rule reads, as the snapshot this crate carries; the configured `allowed` array adds to it",
};

impl RuleMeta for ContentTypeRegistered {
    fn id(&self) -> &'static str {
        "content_type_registered"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
# The IANA Media Types registry is the check, and this crate carries a snapshot
# of it. `allowed` names what this deployment knowingly uses beyond it, and adds
# to the registry rather than replacing it. An entry may be exact
# (`application/x-protobuf`), a type wildcard (`image/*`), `*/*`, or a
# structured syntax suffix (`+json`); the last three are conveniences of this
# option, not media-type syntax.
allowed = []
"#
    }

    fn prepare(&self, cfg: &crate::config::Config) -> anyhow::Result<crate::rules::ResolvedRule> {
        let allowed = crate::helpers::rule_config::parse_lowercased_additions(
            cfg,
            self.id(),
            "allowed",
            "['application/x-protobuf','+json']",
        )?;
        // The two standard keys, **after** this rule's own options, so a config
        // naming a bad option still fails on that option.
        crate::rules::validate_rule_table(cfg, self.id())?;
        Ok(crate::rules::ResolvedRule {
            state: Box::new(crate::helpers::rule_config::AllowedList { allowed }),
        })
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message Content-Type IANA Registered")
    }

    fn description(&self) -> &'static str {
        "Reports a `Content-Type` naming a media type that the IANA Media Types registry does not hold, in a request or in a response.\n\n**A response's JavaScript is asked its name first.** HTML §4.12.1.2 has a server label a JavaScript resource `text/javascript` and with no other JavaScript MIME type, so a response labelled `application/javascript`, `application/x-javascript` or any other name MIME Sniffing counts as JavaScript is `javascript_media_type_obsolete`, registered or not, and is not asked of the registry. Every browser runs such a response as a script all the same, and the finding says so. A request's type is not asked this, since the sentence is addressed to servers.\n\n**A media range is not asked.** A wildcard such as `*/*` names a set of media types, not one the registry could hold, and that the label is a range is `content_type_valid`'s `media_type_wildcard_forbidden`.\n\n**The registry is the check.** RFC 9110 §8.3.1 says media types *ought to* be registered, and this crate carries a snapshot of the registry to ask, beside IANA's list of provisional standards-tree registrations: RFC 6838 §5.2.1 publishes a type a standards body is still developing there, and it is registered until abandoned. `application/reports+json`, which the Reporting API has a browser send, is one. It used to ask a short list in its configuration instead, which reported every registered type the list left out — `application/pdf`, `text/markdown`, `multipart/mixed` — as unregistered.\n\n**`allowed` adds to the registry.** A deployment that knowingly uses a type nobody registered, such as `application/x-protobuf`, names it there, and the rule stops reporting it. It never narrows: a registered type the deployment does not serve is not what this entry is about. Entries may be exact (`text/plain`), a type wildcard (`image/*`), `*/*`, or a structured syntax suffix (`+json`, matching `application/vnd.example+json` but not `application/json` or `text/notjson`). The wildcard and suffix forms are conveniences of this configuration, not media-type syntax. Comparisons are case-insensitive.\n\n**The finding is a `warn`, and why it is not more.** Registration is asked of whoever defines a type, and two parties that agree on an unregistered one exchange it without harm. What the registry buys is that a third party can learn what the bytes are.\n\n**Four types HTML templates are told so.** HTML's IANA chapter writes a registration template for `text/event-stream`, `text/ping`, `application/speculationrules+json` and `application/microdata+json`, which the registry has not entered. Each is still outside the registry and still reported, and its finding names the section that says what the content is, in place of saying that nothing does."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_8_3_1,
            RFC_6838_4_2_8,
            IANA_MEDIA_TYPES,
            HTML_SCRIPTING_4_12_1_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **One registry, asked of both halves.** The request's `Content-Type`
    /// describes what the client enclosed and the response's what the origin
    /// selected, so the unregistered media type is the writer's either way and
    /// the reader is told which writer it is reading.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Content-Type: text/plain\nContent-Type: application/json; charset=utf-8\nContent-Type: application/ld+json\nContent-Type: image/png",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(registered, whatever a deployment lists)"),
                snippet: "Content-Type: application/pdf\nContent-Type: text/markdown; charset=utf-8",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Content-Type: application/vnd.unknown\nContent-Type: text/x-custom",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a script labelled with a JavaScript type other than text/javascript"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/javascript",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the one name HTML asks for)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/javascript; charset=utf-8",
            },
        ]
    }
}

impl Rule for ContentTypeRegistered {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and the finding it yields is kept.
        // The media type a request states is not the one the response states,
        // and an unlisted value in each is two peers' defects rather than one:
        // ending the reading at the request's left `--about server` silent
        // about a response whose own Content-Type named a type the operator's
        // list does not carry. Within a section the value is still judged once
        // — `get_header_str` reads one line — so this widens nothing but the
        // number of sections that get an answer.
        let mut out = Vec::new();
        {
            let config: &crate::helpers::rule_config::AllowedList = ctx.state();
            let check_media_type = |hdr_name: &str,
                                    val: &str,
                                    allowed: &Vec<String>,
                                    party: crate::lint::Party|
             -> Option<Violation> {
                // Parse media-type; if it fails, let other rules (well-formed) report it.
                let parsed = match crate::helpers::media_type::parse_media_type(val) {
                    Ok(p) => p,
                    Err(_) => return None,
                };
                // The parse finds a slash and two non-empty halves and asks
                // nothing of their characters, so `text/html, text/plain` --
                // two types joined into one line -- arrives with the subtype
                // `html, text/plain`. That is no media type, and the registry
                // holds media types: asking it called the line unregistered,
                // a repair (register it, or list it) no comma has. The halves
                // are the syntax rules' finding, and this entry's definition
                // is a pair whose tokens parse.
                // cite(RFC 9110 § 8.3.1): "type       = token subtype    = token"
                if crate::helpers::token::find_invalid_token_char(parsed.type_).is_some()
                    || crate::helpers::token::find_invalid_token_char(parsed.subtype).is_some()
                {
                    return None;
                }
                // Folded to lowercase before every comparison below because the
                // grammar's tokens are case-insensitive, so `TEXT/PLAIN` and
                // `text/plain` must reach the same verdict. (The config values are
                // lowercased at parse time for the same reason.)
                // cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
                let t = parsed.type_.to_ascii_lowercase();
                let s = parsed.subtype.to_ascii_lowercase();
                let full = format!("{}/{}", t, s);

                // A wildcard names a set of media types, a `media-range`, and
                // the registry holds media types: `*/*` is absent from it the
                // way every range is. That the value is a range is the defect,
                // and it is `content_type_valid`'s `media_type_wildcard_forbidden`,
                // reported off the same predicate; asking the registry about it
                // reported the one value twice.
                if crate::helpers::media_type::names_a_range(&parsed) {
                    return None;
                }

                // A response's JavaScript is asked its name before the registry
                // is asked anything: HTML has a server use `text/javascript` and
                // no other JavaScript MIME type, whether or not the registry
                // holds the one it used, and every browser knows all of them.
                // The sentence is addressed to servers, so a request's type is
                // left to the registry below.
                // cite(HTML Scripting § 4.12.1.2): "Servers should not use other JavaScript MIME types for JavaScript resources, and must not use non-JavaScript MIME types."
                if party == crate::lint::Party::Server
                    && crate::helpers::media_type::is_javascript_mime_type(&full)
                {
                    if full == "text/javascript" {
                        return None;
                    }
                    return Some(ctx.by(party).report_with(
                        &JAVASCRIPT_MEDIA_TYPE_OBSOLETE,
                        format!(
                            "Content-Type '{full}' labels JavaScript with a type other than \
                             text/javascript, which HTML asks a server not to use for a \
                             JavaScript resource; a browser runs it as a script all the same, \
                             since it is a JavaScript MIME type, so nothing a browser does \
                             changes: write text/javascript"
                        ),
                    ));
                }

                // The registry first, since it is what the finding names. The
                // sentence below is why the rule exists; it is an "ought to"
                // addressed to whoever defines a type, and a registered pair is
                // the one value it can never be about.
                // cite(RFC 9110 § 8.3.1): "Media types ought to be registered with IANA according to the procedures defined in [BCP13]."
                if crate::registries::media_type_registered(&t, &s) {
                    return None;
                }

                // Then what the deployment knowingly uses beyond it: entries can
                // be exact (`application/x-protobuf`), a type wildcard
                // (`image/*`), `*/*`, or a structured-syntax suffix (`+json`).
                // The wildcard and suffix forms are configuration conveniences
                // with no basis in any specification.
                for pat in allowed {
                    if pat == "*/*" || pat == &full {
                        return None;
                    }
                    if pat.ends_with("/*") {
                        // type/* form
                        if let Some(idx) = pat.find('/') {
                            let ptype = &pat[..idx];
                            if ptype == t {
                                return None;
                            }
                        }
                    }
                    if let Some(suff) = pat.strip_prefix('+') {
                        // `+suffix` form. This means the *structured syntax suffix* —
                        // the part after a literal `+` appended to a base subtype —
                        // so it is matched with the helper that owns that concept
                        // rather than by a bare `ends_with`, which would also admit
                        // any subtype whose name happens to end in those letters
                        // (`text/notjson` against `+json`) and any base subtype of
                        // the same name (`application/json`), neither of which uses
                        // the suffix convention at all.
                        // cite(RFC 6838 § 4.2.8): "it specified a suffix (in that case, "+xml") to be appended to the base subtype name."
                        if crate::helpers::media_type::media_type_subtype_suffix(&s) == Some(suff) {
                            return None;
                        }
                    }
                }

                // A JavaScript alias is the one unregistered name a
                // registration does speak for: RFC 9239 lists the aliases in
                // `text/javascript`'s template, so the cost below would be false
                // of it, and the repair is the type the aliases stand for.
                // cite(RFC 9239 § 2): "The most widely supported media type in use is text/javascript; all others are considered historical and obsolete aliases of text/javascript."
                //
                // HTML speaks for four more. Its IANA chapter writes a
                // registration template for each, "submitted to the IESG for
                // review, approval, and registration with IANA", and the
                // registry has not entered them: a server-sent events stream, a
                // hyperlink-auditing ping, a speculation rule set and a
                // microdata document. A recipient implementing HTML has the
                // template telling it what the content is, and there is no
                // other name for the sender to write.
                // cite(HTML IANA § 17.7): "This registration is for community review and will be submitted to the IESG for review, approval, and registration with IANA."
                let cost = if crate::helpers::media_type::is_javascript(&parsed) {
                    "RFC 9239 counts it among the historical and obsolete aliases of \
                     text/javascript, whose registration says what the content is: write \
                     text/javascript"
                        .to_string()
                } else if let Some(section) = html_registration_template(&full) {
                    format!(
                        "HTML § {section} writes its registration template, which the registry \
                         has not entered, so a recipient implementing HTML knows what the content \
                         is, and there is no other name to write"
                    )
                } else {
                    "a recipient that does not already know the type has no registration telling \
                     it what the content is, so it breaks nothing only between parties that agree \
                     on it"
                        .to_string()
                };
                Some(ctx.by(party).report_with(
                    &MEDIA_TYPE_UNREGISTERED,
                    format!(
                        "Media type '{}' in {} header is not in the IANA Media Types registry, and this rule's `allowed` list does not name it; {cost}",
                        full, hdr_name
                    ),
                ))
            };

            // Check request Content-Type. As written, both sides: a parameter
            // may carry `obs-text` in a quoted-string, and the type beside it is
            // still the type.
            if let Some(val) = crate::helpers::headers::first_field_line_as_written(
                &tx.request.headers,
                "content-type",
            ) {
                out.extend(check_media_type(
                    "Content-Type",
                    &val,
                    &config.allowed,
                    crate::lint::Party::Client,
                ));
            }

            // Check response Content-Type
            if let Some(resp) = &tx.response {
                if let Some(val) = crate::helpers::headers::first_field_line_as_written(
                    &resp.headers,
                    "content-type",
                ) {
                    out.extend(check_media_type(
                        "Content-Type",
                        &val,
                        &config.allowed,
                        crate::lint::Party::Server,
                    ));
                }
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentTypeRegistered;

/// The section of HTML's IANA chapter that writes `full`'s registration
/// template, for the types it defines that the registry does not hold.
fn html_registration_template(full: &str) -> Option<&'static str> {
    match full {
        "text/ping" => Some("17.4"),
        "application/microdata+json" => Some("17.5"),
        "application/speculationrules+json" => Some("17.6"),
        "text/event-stream" => Some("17.7"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn make_cfg() -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "content_type_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![
                        toml::Value::String("text/plain".into()),
                        toml::Value::String("application/json".into()),
                        toml::Value::String("image/*".into()),
                        toml::Value::String("+json".into()),
                    ]),
                );
                t
            }),
        );
        cfg
    }

    /// The finding is the pair's registry entry, and it carries the
    /// registration sentence. It used to carry RFC 6838 § 4.2.8's — the
    /// definition of a structured syntax suffix, which is how a `+json`
    /// allowlist entry is *matched* and is not what the finding claims.
    #[test]
    fn an_unlisted_type_reports_the_registry_entry_and_cites_registration() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text/x-custom")]);
        let found = crate::test_helpers::run_rule(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .expect("a finding");
        assert_eq!(found.violation, "media_type_unregistered");
        let cite = found.cite.expect("the entry's citation");
        assert_eq!(cite.spec, "RFC 9110");
        assert_eq!(cite.section.as_deref(), Some("8.3.1"));
    }

    /// A range is not asked of the registry: that the value is one is
    /// `content_type_valid`'s finding. A Rails 404 labelled
    /// `*/*; charset=utf-8` drew both.
    #[rstest]
    #[case("*/*; charset=utf-8")]
    #[case("text/*")]
    #[case("*/plain")]
    fn a_wildcard_is_not_asked_of_the_registry(#[case] media_type: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(404, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", media_type)]);
        let found = crate::test_helpers::run_rule(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        assert!(found.is_none(), "{found:?}");
    }

    /// In a request, a JavaScript alias RFC 9239 lists is told the type it
    /// stands for, and not that no registration speaks for it; a name RFC 9239
    /// does not list is told the generic cost. (A response's is the next test's.)
    #[rstest]
    #[case("application/x-javascript", true)]
    #[case("text/jscript", true)]
    #[case("text/x-javascript", false)]
    fn a_javascript_alias_is_told_to_write_text_javascript(
        #[case] media_type: &str,
        #[case] alias: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", media_type)]);
        let found = crate::test_helpers::run_rule(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .expect("a finding");
        assert_eq!(found.violation, "media_type_unregistered");
        assert_eq!(
            found.message.ends_with("write text/javascript"),
            alias,
            "{}",
            found.message
        );
    }

    /// A type HTML writes a registration template for, which the registry
    /// has not entered, is told so and not that no registration says what it
    /// is: a server-sent events stream in a response, a ping in a request. A
    /// type no document templates keeps the generic cost.
    #[rstest]
    #[case(false, "text/event-stream", Some("17.7"))]
    #[case(false, "application/speculationrules+json", Some("17.6"))]
    #[case(false, "application/microdata+json", Some("17.5"))]
    #[case(true, "text/ping", Some("17.4"))]
    #[case(false, "Text/Event-Stream; charset=utf-8", Some("17.7"))]
    #[case(false, "text/x-component", None)]
    fn a_type_html_templates_names_its_template(
        #[case] request: bool,
        #[case] media_type: &str,
        #[case] section: Option<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers = crate::test_helpers::make_headers_from_pairs(&[("content-type", media_type)]);
        if request {
            tx.request.headers = headers;
        } else {
            tx.response.as_mut().expect("a response").headers = headers;
        }
        // The registry alone: `make_cfg`'s `+json` would silence two of these.
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "content_type_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t
            }),
        );
        let found = crate::test_helpers::run_rule(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert_eq!(found.violation, "media_type_unregistered");
        match section {
            Some(sec) => {
                assert!(
                    found
                        .message
                        .contains(&format!("HTML § {sec} writes its registration template")),
                    "{}",
                    found.message
                );
                assert!(
                    !found.message.contains("no registration"),
                    "{}",
                    found.message
                );
            }
            None => assert!(
                found.message.contains("no registration"),
                "{}",
                found.message
            ),
        }
    }

    /// A response labelling JavaScript with any JavaScript MIME type but
    /// `text/javascript` is told to write that one, registered or not, and
    /// told that a browser runs it all the same; `text/javascript` is not.
    #[rstest]
    #[case("application/javascript", true)]
    #[case("application/x-javascript", true)]
    #[case("text/x-javascript", true)]
    #[case("APPLICATION/JAVASCRIPT; charset=utf-8", true)]
    #[case("text/javascript", false)]
    #[case("Text/JavaScript", false)]
    fn a_response_s_javascript_goes_by_text_javascript(
        #[case] media_type: &str,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", media_type)]);
        let found = crate::test_helpers::run_rule_all(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        if !reported {
            assert!(found.is_empty(), "{media_type}: {found:?}");
            return;
        }
        assert_eq!(found.len(), 1, "{media_type}: {found:?}");
        assert_eq!(found[0].violation, "javascript_media_type_obsolete");
        assert!(
            found[0]
                .message
                .ends_with("so nothing a browser does changes: write text/javascript"),
            "{}",
            found[0].message
        );
    }

    /// The sentence says what an unregistered type costs, on either side.
    #[rstest]
    #[case::response(false)]
    #[case::request(true)]
    fn an_unlisted_type_says_who_can_read_it(#[case] request: bool) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "application/x-protobuf",
        )]);
        match request {
            true => tx.request.headers = headers,
            false => tx.response.as_mut().expect("a response").headers = headers,
        }
        let found = crate::test_helpers::run_rule(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .expect("a finding");
        assert!(
            found.message.ends_with(
                "a recipient that does not already know the type has no registration telling \
                 it what the content is, so it breaks nothing only between parties that agree \
                 on it"
            ),
            "{}",
            found.message
        );
    }

    #[rstest]
    #[case(Some("text/plain"), false)]
    #[case(Some("application/json; charset=utf-8"), false)]
    #[case(Some("application/ld+json"), false)]
    #[case(Some("image/png"), false)]
    #[case(Some("application/vnd.example"), true)]
    #[case(Some("text/x-custom"), true)]
    // A `+json` allowlist entry means the *structured syntax suffix*, so it must
    // not admit a subtype that merely happens to end in those letters.
    #[case(Some("text/notjson"), true)]
    #[case(Some("application/xjson"), true)]
    #[case(Some("application/vnd.example+json"), false)]
    #[case(None, false)]
    fn check_response_cases(
        #[case] ct: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ContentTypeRegistered;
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

    #[rstest]
    #[case(Some("text/plain"), false)]
    #[case(Some("application/vnd.custom+json; foo=bar"), false)]
    #[case(Some("application/x-cms"), true)]
    #[case(None, false)]
    fn check_request_cases(
        #[case] ct: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ContentTypeRegistered;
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

    /// Both sections offend, and both are reported. The request's finding used
    /// to end the reading, so a response naming a type the list does not carry
    /// went unreported whenever the client's Content-Type was unlisted too —
    /// and `--about server` showed nothing for the exchange.
    #[test]
    fn each_section_is_reported_and_neither_ends_the_other() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "application/x-git-upload-pack-request",
        )]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[(
                "content-type",
                "application/x-git-upload-pack-result",
            )]);
        let found = crate::test_helpers::run_rule_all(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        assert_eq!(
            found.len(),
            2,
            "one finding per offending section: {found:?}"
        );
        assert_eq!(found[0].party, Some(crate::lint::Party::Client));
        assert!(found[0].message.contains("x-git-upload-pack-request"));
        assert_eq!(found[1].party, Some(crate::lint::Party::Server));
        assert!(found[1].message.contains("x-git-upload-pack-result"));
    }

    /// A conforming request Content-Type leaves the response's reading exactly
    /// where it was: the section that offends is the section reported.
    #[test]
    fn a_listed_request_type_leaves_the_response_the_only_finding() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text/plain")]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text/x-custom")]);
        let found = crate::test_helpers::run_rule_all(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].party, Some(crate::lint::Party::Server));
    }

    #[test]
    fn malformed_content_type_is_ignored() {
        let rule = ContentTypeRegistered;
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

    /// A type or subtype that is no `token` is no media type, so the registry
    /// is not asked about it, in either section: two types joined into one
    /// line, a stray octet in either half. A parameter's defect leaves the
    /// pair itself well-formed, and an unregistered pair is still reported.
    #[rstest]
    #[case("text/html, text/plain", false)]
    #[case("application/json, text/plain", false)]
    #[case("te@xt/plain", false)]
    #[case("application/foo bar+json", false)]
    #[case("text/plain charset=UTF8", false)]
    #[case("application/x-protobuf; a=b@", true)]
    #[case("application/x-protobuf; a=\"b, c\"", true)]
    fn a_pair_that_is_no_media_type_is_not_asked_of_the_registry(
        #[case] ct: &str,
        #[case] reported: bool,
        #[values(false, true)] request: bool,
    ) {
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_registered"]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if request {
            tx.request.headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-type", ct)]);
        } else {
            tx.response.as_mut().expect("a response").headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-type", ct)]);
        }
        let found = crate::test_helpers::run_rule_all(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(found.len(), usize::from(reported), "{ct}: {found:?}");
    }

    #[test]
    fn wildcard_allowed_accepts_any() {
        let rule = ContentTypeRegistered;
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "content_type_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("*/*".into())]),
                );
                t
            }),
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "application/vnd.unknown",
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
    fn case_insensitive_allowed_is_parsed() -> anyhow::Result<()> {
        let mut cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_registered"]);
        cfg.rules.insert(
            "content_type_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("IMAGE/*".into())]),
                );
                t
            }),
        );
        let parsed = ContentTypeRegistered.prepare(&cfg)?;
        let parsed: &crate::helpers::rule_config::AllowedList =
            parsed.state.downcast_ref().expect("allowed list state");
        assert!(parsed.allowed.contains(&"image/*".to_string()));
        Ok(())
    }

    #[test]
    fn suffix_matches_json_variants() {
        let rule = ContentTypeRegistered;
        let cfg = make_cfg();

        let mut tx1 = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx1.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "application/json")]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx1,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_none());

        let mut tx2 = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx2.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "application/ld+json",
        )]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx2,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_none());
    }

    #[test]
    fn violation_message_is_meaningful() {
        let rule = ContentTypeRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text/x-custom")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let v = v.unwrap();
        assert_eq!(v.rule, "content_type_registered");
        assert!(v.message.contains("Content-Type"));
        assert!(v.message.contains("text/x-custom"));
    }

    #[test]
    fn config_parse_allows_custom_list() -> anyhow::Result<()> {
        let mut cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_registered"]);
        cfg.rules.insert(
            "content_type_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("x-custom/type".into())]),
                );
                t
            }),
        );

        let parsed = ContentTypeRegistered.prepare(&cfg)?;
        let parsed: &crate::helpers::rule_config::AllowedList =
            parsed.state.downcast_ref().expect("allowed list state");
        assert!(parsed.allowed.contains(&"x-custom/type".to_string()));
        Ok(())
    }

    /// An empty `allowed`, and an absent one, are the registry alone. The
    /// array used to be the whole of what the rule accepted, so an empty one
    /// was refused as a rule that would report everything; it adds to the
    /// registry now, and adding nothing is the shipped default.
    #[rstest]
    #[case::empty(Some(vec![]))]
    #[case::absent(None)]
    fn an_empty_or_absent_allowed_is_the_registry_alone(
        #[case] allowed: Option<Vec<toml::Value>>,
    ) -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "content_type_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                if let Some(a) = allowed {
                    t.insert("allowed".into(), toml::Value::Array(a));
                }
                t
            }),
        );
        let parsed = ContentTypeRegistered.prepare(&cfg)?;
        let parsed: &crate::helpers::rule_config::AllowedList =
            parsed.state.downcast_ref().expect("allowed list state");
        assert!(parsed.allowed.is_empty());

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "application/pdf")]);
        let found = crate::test_helpers::run_rule_all(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(found.is_empty(), "{found:?}");
        Ok(())
    }

    /// Under the shipped configuration, which lists nothing: a registered type
    /// is silent whatever its top-level type, and an unregistered one is
    /// reported whatever its spelling. The registered half was reported
    /// wholesale when a sixteen-entry list stood in for the registry --
    /// `application/pdf`, `text/markdown` and `multipart/mixed` among them.
    #[rstest]
    #[case("application/pdf", false)]
    #[case("text/markdown; charset=utf-8", false)]
    #[case("multipart/mixed; boundary=frontier", false)]
    #[case("text/csv", false)]
    #[case("video/mp4", false)]
    #[case("Application/PDF", false)]
    #[case("application/protobuf", false)]
    #[case("application/x-protobuf", true)]
    #[case("httpd/unix-directory", true)]
    #[case("image/x-icon", true)]
    // The Reporting API's own type, a provisional standards-tree registration.
    #[case("application/reports+json", false)]
    fn the_shipped_configuration_asks_the_registry(#[case] ct: &str, #[case] reported: bool) {
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_registered"]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", ct)]);
        let found = crate::test_helpers::run_rule_all(
            &ContentTypeRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(found.len(), usize::from(reported), "{ct}: {found:?}");
        if reported {
            assert!(
                found[0].message.contains(&ct.to_ascii_lowercase()),
                "{found:?}"
            );
        }
    }

    #[test]
    fn parse_config_rejects_non_string_allowed_item() {
        let mut cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_registered"]);
        cfg.rules.insert(
            "content_type_registered".into(),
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

        let res = ContentTypeRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn validate_parses_config() -> anyhow::Result<()> {
        let mut full_cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_registered"]);
        full_cfg.rules.insert(
            "content_type_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("text/plain".into())]),
                );
                t
            }),
        );

        let arc = ContentTypeRegistered.prepare(&full_cfg)?;
        let arc: &crate::helpers::rule_config::AllowedList =
            arc.state.downcast_ref().expect("allowed list state");
        assert!(arc.allowed.contains(&"text/plain".to_string()));
        Ok(())
    }

    #[test]
    fn non_utf8_header_values_are_ignored() {
        let rule = ContentTypeRegistered;
        let cfg = make_cfg();

        // Non-utf8 response header value should be ignored and produce no violation
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "content-type",
            hyper::header::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        tx.response.as_mut().unwrap().headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());

        // Non-utf8 request header value should be ignored
        let mut tx2 = crate::test_helpers::make_test_transaction();
        let mut hm2 = hyper::HeaderMap::new();
        hm2.insert(
            "content-type",
            hyper::header::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        tx2.request.headers = hm2;
        let v2 = crate::test_helpers::run_rule(
            &rule,
            &tx2,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v2.is_none());
    }

    #[test]
    fn needs_no_response() {
        let rule = ContentTypeRegistered;
        assert!(!rule.needs_response());
    }

    /// A `Content-Type` parameter may carry `obs-text` in a quoted-string, and the
    /// type beside it is still the type: a line `to_str` refused used to be skipped.
    /// `octet` is `e` for the ASCII control, which draws the same entry.
    #[rstest::rstest]
    #[case::latin1(0xE9)]
    #[case::ascii(b'e')]
    fn a_quoted_latin1_octet_leaves_the_type_read(#[case] octet: u8) {
        let value = |before: &str, after: &str| {
            let mut v = before.as_bytes().to_vec();
            v.push(octet);
            v.extend_from_slice(after.as_bytes());
            hyper::header::HeaderValue::from_bytes(&v).expect("obs-text is a field value")
        };
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers.insert(
            "content-type",
            value("text/htmlz; charset=utf-8; x=\"caf", "\""),
        );
        let history = crate::transaction_history::TransactionHistory::empty();
        let found = crate::test_helpers::run_rule_all(
            &ContentTypeRegistered,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["content_type_registered"]),
        );
        assert!(
            found
                .iter()
                .any(|v| v.violation == "media_type_unregistered"),
            "{found:?}"
        );
    }
}
