// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::FIELD_OBSOLETE;
use crate::violations::vary::RFC_9110_16_3_1;
use crate::violations::ViolationDef;

/// One entry: a field line whose name the registry has retired.
static DECLARED: &[&ViolationDef] = &[&FIELD_OBSOLETE];

/// The retired fields that have an entry of their own, and the entry.
///
/// Each of these is read by a rule written for it, whose entry cites the
/// document that retired the field and whose sentence says what replaced it.
/// Reporting the name here as well would draw two findings about one line, so
/// a name in this table is declined in both directions: the direction its own
/// rule does not read is a judgement that rule made, and this one does not
/// overrule it. The tests hold the table to the catalogue — every row's entry
/// is drawn for its field by the rule that declares it, and no other retired
/// name draws an `_obsolete` entry this table does not list.
const OWNED: &[(&str, &ViolationDef)] = &[
    (
        "accept-charset",
        &crate::violations::accept_charset::ACCEPT_CHARSET_OBSOLETE,
    ),
    (
        "content-md5",
        &crate::violations::digest::CONTENT_MD5_OBSOLETE,
    ),
    ("digest", &crate::violations::digest::DIGEST_FIELD_OBSOLETE),
    (
        "expect-ct",
        &crate::violations::expect_ct::EXPECT_CT_OBSOLETE,
    ),
    ("p3p", &crate::violations::p3p::P3P_OBSOLETE),
    ("pragma", &crate::violations::pragma::PRAGMA_OBSOLETE),
    (
        "want-digest",
        &crate::violations::digest::DIGEST_FIELD_OBSOLETE,
    ),
    ("warning", &crate::violations::warning::WARNING_OBSOLETE),
];

/// Reports a field line, in either message, whose name the HTTP Field Name
/// Registry records as `deprecated` or `obsoleted` and that no entry of its
/// own names.
pub struct RetiredFieldNames;

impl RuleMeta for RetiredFieldNames {
    fn id(&self) -> &'static str {
        "retired_field_names"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
# RFC 9110 §16.3.1 lists the registry's statuses and attaches no requirement to
# any of them, so the finding is advice and ships at info.
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("A field the registry has retired is present")
    }

    fn description(&self) -> &'static str {
        "Reports a field line, in a request or a response, whose name the HTTP Field Name Registry records as `deprecated` or `obsoleted`, where no entry of its own names the field.\n\n**The registry's Status column is the evidence.** RFC 9110 §16.3.1 has every registration record a status — *\"permanent\", \"provisional\", \"deprecated\", or \"obsoleted\"* — and the last two are the registry saying a field is retired. `Public` is RFC 2068's list of the server's methods, which RFC 2616 dropped in favour of `Allow`; `Cookie2` and `Set-Cookie2` are RFC 2965's, which RFC 6265 replaced. The check reads the registry snapshot rather than a list in the rule, so a field retired later is reported once the snapshot is regenerated.\n\n**Advice, not a violation.** §16.3.1 attaches no requirement to a status, and §5.1 has a recipient ignore a field it does not recognise, so nothing in the exchange stops working. What the finding tells an operator is that the line is most likely read by nothing, and the registry's entry for the field names the document that defined it.\n\n**The remainder, not the family.** A retired field with a rule of its own keeps that rule's entry, whose citation and sentence say what replaced it: `Pragma` (`pragma_obsolete`), `P3P`, `Expect-CT`, `Warning`, `Content-MD5`, `Digest` and `Want-Digest` (`digest_field_obsolete`), `Accept-Charset`. This rule declines those names in both directions, so no line is reported twice. A `Vary` that names a retired field is `vary_field_obsolete`'s.\n\n**What is not read.** The value: a retired field has no current definition to read it against. Trailer sections, whose placement questions are `trailer_fields_valid`'s. A name the registry does not list, which says nothing about whether the field is in use."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_16_3_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The sender of the section that carried the line.** A retired field in
    /// a request is the client's, and one in a response is the origin's; the
    /// rule reads each section on its own and the party rides with it.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the methods in `Allow`, the field that replaced `Public`)"),
                snippet: "HTTP/1.1 200 OK\nAllow: OPTIONS, GET, HEAD, PUT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(`Public`, obsoleted since RFC 2616)"),
                snippet: "HTTP/1.1 200 OK\nPublic: OPTIONS, GET, HEAD, PUT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(`Cookie2`, RFC 2965's, which RFC 6265 replaced)"),
                snippet: "GET / HTTP/1.1\nHost: example.com\nCookie2: $Version=\"1\"",
            },
        ]
    }
}

impl Rule for RetiredFieldNames {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is its own sender's, and a retired name in the request
        // is no evidence about the response, so both are read and every name
        // found is reported.
        let mut out: Vec<Violation> = retired(&tx.request.headers, "Request")
            .into_iter()
            .map(|message| ctx.by_client().report_with(&FIELD_OBSOLETE, message))
            .collect();
        if let Some(resp) = &tx.response {
            out.extend(
                retired(&resp.headers, "Response")
                    .into_iter()
                    .map(|message| ctx.by_server().report_with(&FIELD_OBSOLETE, message)),
            );
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RetiredFieldNames;

/// One sentence per retired name in this header section that no entry of its
/// own names.
///
/// One per name and not per line: the claim is about the field, and two lines
/// of `Public` are one retired field written twice, which is a repetition
/// question and not this one.
// cite(RFC 9110 § 16.3.1): "Status: "permanent", "provisional", "deprecated", or "obsoleted"."
// cite(RFC 9110 § 5.1): "Other recipients SHOULD ignore unrecognized header and trailer fields."
fn retired(headers: &hyper::HeaderMap, side: &str) -> Vec<String> {
    headers
        .keys()
        .filter(|name| !OWNED.iter().any(|(owned, _)| *owned == name.as_str()))
        .filter_map(|name| {
            let status = crate::registries::field_status(name.as_str())?;
            Some(format!(
                "{side} carries '{}', a field the IANA HTTP Field Name Registry records as {}: \
                 a recipient that does not recognise a field ignores it (RFC 9110 \u{a7}5.1), so \
                 the line is most likely read by nothing, and the registry's entry names the \
                 document that defined it. RFC 9110 \u{a7}16.3.1 attaches no requirement to a \
                 status, so this is advice",
                name.as_str(),
                status.name()
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn judge(request: &[(&str, &str)], response: &[(&str, &str)]) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, response);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        crate::test_helpers::run_rule_all(
            &RetiredFieldNames,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["retired_field_names"]),
        )
    }

    #[rstest]
    #[case::public("public", "OPTIONS, GET, HEAD", "obsoleted")]
    #[case::set_cookie2("set-cookie2", "sid=1; Version=\"1\"", "obsoleted")]
    #[case::content_id("content-id", "<a@example.com>", "deprecated")]
    #[case::content_base("content-base", "http://example.com/", "obsoleted")]
    fn a_retired_response_field_is_the_servers(
        #[case] name: &str,
        #[case] value: &str,
        #[case] status: &str,
    ) {
        let found = judge(&[], &[(name, value)]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "field_obsolete");
        assert_eq!(found[0].party, Some(crate::lint::Party::Server));
        assert!(found[0]
            .message
            .starts_with(&format!("Response carries '{name}'")));
        assert!(found[0].message.contains(&format!("records as {status}")));
    }

    #[rstest]
    #[case::cookie2("cookie2", "$Version=\"1\"")]
    #[case::http2_settings("http2-settings", "AAMAAABkAAQAoAAAAAIAAAAA")]
    fn a_retired_request_field_is_the_clients(#[case] name: &str, #[case] value: &str) {
        let found = judge(&[(name, value)], &[]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].party, Some(crate::lint::Party::Client));
        assert!(found[0]
            .message
            .starts_with(&format!("Request carries '{name}'")));
    }

    #[rstest]
    #[case::permanent("allow", "GET, HEAD")]
    #[case::provisional("cmcd-request", "bl=21300")]
    #[case::unlisted("x-powered-by", "PHP/8.3")]
    fn a_field_the_registry_does_not_retire_draws_nothing(#[case] name: &str, #[case] value: &str) {
        assert!(judge(&[(name, value)], &[(name, value)]).is_empty());
    }

    /// Every owned name is declined in both directions, whatever its own rule
    /// reads.
    #[test]
    fn an_owned_name_is_declined_in_both_sections() {
        for (name, _) in OWNED {
            let found = judge(&[(name, "1")], &[(name, "1")]);
            assert!(found.is_empty(), "{name}: {found:?}");
        }
    }

    /// Two retired names in one section are two findings, and a retired name
    /// in each section is one finding each, blamed on its own sender.
    #[test]
    fn every_retired_name_in_every_section_is_reported() {
        let found = judge(
            &[("cookie2", "$Version=\"1\"")],
            &[("public", "GET"), ("set-cookie2", "a=b")],
        );
        let parties: Vec<_> = found.iter().filter_map(|v| v.party).collect();
        assert_eq!(found.len(), 3, "{found:?}");
        assert_eq!(
            parties
                .iter()
                .filter(|p| **p == crate::lint::Party::Server)
                .count(),
            2
        );
        assert!(parties.contains(&crate::lint::Party::Client));
    }

    #[test]
    fn two_lines_of_one_retired_field_are_one_finding() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let resp = tx.response.as_mut().expect("a response");
        resp.headers
            .append("public", "GET".parse().expect("a value"));
        resp.headers
            .append("public", "PUT".parse().expect("a value"));
        let found = crate::test_helpers::run_rule_all(
            &RetiredFieldNames,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["retired_field_names"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
    }

    /// A value the field's own rule reads as that rule's, by name. Anything
    /// well formed enough to reach the entry the field owns.
    fn sample(name: &str) -> &'static str {
        match name {
            "accept-charset" => "utf-8",
            "content-md5" => "Q2hlY2sgSW50ZWdyaXR5IQ==",
            "digest" => "sha-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=",
            "want-digest" => "sha-256",
            "expect-ct" => "max-age=86400",
            "p3p" => "CP=\"NOI DSP\"",
            "pragma" => "no-cache",
            "warning" => "110 - \"Response is Stale\"",
            _ => "1",
        }
    }

    /// The ids every registered rule, under its own config example, draws on
    /// a transaction whose `side` carries `name`, beyond what the same
    /// transaction draws without it.
    fn drawn_for(name: &str, request_side: bool) -> std::collections::BTreeSet<String> {
        let run = |with: bool| {
            let line: &[(&str, &str)] = &[(name, sample(name))];
            let none: &[(&str, &str)] = &[];
            let (rq, rs) = match (with, request_side) {
                (false, _) => (none, none),
                (true, true) => (line, none),
                (true, false) => (none, line),
            };
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, rs);
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(rq);
            let mut ids = std::collections::BTreeSet::new();
            for rule in crate::rules::REGISTERED_RULES.iter() {
                let rule: &dyn Rule = *rule;
                let mut cfg =
                    crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
                if let Ok(mut t) = rule.config_example().parse::<toml::Table>() {
                    t.insert("enabled".into(), toml::Value::Boolean(true));
                    cfg.rules
                        .insert(rule.id().to_string(), toml::Value::Table(t));
                }
                ids.extend(
                    crate::test_helpers::run_rule_all(
                        rule,
                        &tx,
                        &crate::transaction_history::TransactionHistory::empty(),
                        &cfg,
                    )
                    .into_iter()
                    .map(|v| v.violation),
                );
            }
            ids
        };
        let without = run(false);
        run(true).difference(&without).cloned().collect()
    }

    /// **The partition the table stands for, measured over the whole
    /// catalogue.** Every name the registry retires is reported exactly once
    /// as retired: by its own entry, where `OWNED` lists one, and by
    /// `field_obsolete` otherwise. A rule gaining an `_obsolete` entry for a
    /// retired field this table does not list fails here, because that field
    /// would draw two; an owned row whose entry is no longer drawn for its
    /// field fails here, because that field would draw none.
    #[test]
    fn every_retired_name_draws_one_obsolete_entry() {
        let mut wrong = Vec::new();
        let retired = crate::registries::retired_field_names();
        for name in retired {
            let owner = OWNED
                .iter()
                .find(|(owned, _)| *owned == name)
                .map(|(_, d)| d.id);
            let mut drawn_somewhere = false;
            for request_side in [true, false] {
                let obsolete: Vec<String> = drawn_for(name, request_side)
                    .into_iter()
                    .filter(|id| id.ends_with("_obsolete"))
                    .collect();
                match owner {
                    Some(id) => {
                        drawn_somewhere |= obsolete.iter().any(|o| o == id);
                        if obsolete.iter().any(|o| o != id) {
                            wrong.push(format!("{name} (request: {request_side}): {obsolete:?}"));
                        }
                    }
                    None => {
                        if obsolete != ["field_obsolete"] {
                            wrong.push(format!("{name} (request: {request_side}): {obsolete:?}"));
                        }
                    }
                }
            }
            if owner.is_some() && !drawn_somewhere {
                wrong.push(format!(
                    "{name}: its own entry {owner:?} is drawn in neither section"
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "a retired field draws one `_obsolete` entry, its own or field_obsolete:\n  {}",
            wrong.join("\n  ")
        );
    }

    #[test]
    fn every_owned_name_is_one_the_registry_retires() {
        for (name, _) in OWNED {
            assert!(
                crate::registries::field_status(name).is_some(),
                "{name} is not retired by the registry, so nothing here declines it"
            );
        }
    }
}
