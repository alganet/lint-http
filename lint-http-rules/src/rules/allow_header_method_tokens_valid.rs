// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::{combined_field_value_as_written, trim_ows};
use crate::helpers::list::sender_list_members;
use crate::helpers::shown::{describe_octet, shown_in_finding};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::list::{LIST_MEMBER_EMPTY, RFC_9110_5_6_1_1};
use crate::violations::method::{METHOD_CASE_INVALID, RFC_9110_9_1};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct AllowHeaderMethodTokensValid;

/// Both of this rule's findings, and neither is `Allow`'s. `Allow = #method`
/// and `method = token`, so the field contributes the *meaning* — which methods
/// a resource allows — and borrows the whole of its grammar: a stray comma is
/// the list construct's defect and an octet no `tchar` admits is the token's.
///
/// A rule can be converted whole and own nothing, which is what a field defined
/// as a list of one production looks like from the catalogue's side. The
/// empty *value* is the third thing this rule reads and the one it does not
/// report: § 10.2.1 gives it a meaning, so there is no defect to name.
static DECLARED: &[&ViolationDef] = &[
    &LIST_MEMBER_EMPTY,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
    &METHOD_CASE_INVALID,
];

impl AllowHeaderMethodTokensValid {
    /// One field section's `Allow` value, measured against the production the
    /// section that defines the field prints.
    ///
    /// `section` names the half of the exchange the value was read from and goes
    /// into every finding, and the cited sentence is why that is worth the words:
    /// the field is grouped with the fields a *response* carries, so a defect found
    /// in a request is said out loud rather than reported as though a server had
    /// written it.
    ///
    /// The production this walks is `Allow = #method`, which is fifteen characters
    /// where § 10.2.1 prints it and so below what a fragment can be; the collected
    /// grammar's sender-expanded copy is quoted instead, at the branch it decides.
    ///
    /// `value` is the section's combined field value, one `char` per octet — the
    /// invariant the octet cast below depends on. Reading it here rather than
    /// taking a `&HeaderMap`, as the two sibling list rules do, is what lets the
    /// caller gate on the field's presence before it reads any configuration.
    ///
    /// cite(RFC 9110 § 10.2.1): "The "Allow" header field lists the set of methods advertised as supported by the target resource."
    /// cite(RFC 9110 § 10.2.1): "The purpose of this field is strictly to inform the recipient of valid request methods associated with the resource."
    /// cite(RFC 9110 § 10.2): "The response header fields below provide additional information about the response, beyond what is implied by the status code, including information about the server, about the target resource, or about related resources."
    fn check_field_section(
        &self,
        value: &str,
        section: &str,
        party: crate::lint::Party,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // The field's own production, in the form the collected grammar gives a
        // sender, and the two things it says about emptiness. The outer `[ ]` is why
        // an `Allow:` carrying nothing is not reported: the field is `#method` and
        // not `1#method`, so a list of no methods is a list this production
        // generates. Here that is not merely tolerated — § 10.2.1 states what such a
        // value tells the recipient and names the response it is likeliest to arrive
        // in, so reporting it contradicted the section the rule is named for. What
        // the production never generates is a *member* that is empty: every position
        // in it holds a `method`, which is `token`, which is `1*tchar`.
        //
        // The trim here is not the trim inside the loop and does not rest on the same
        // sentence. A member is surrounded by the `OWS` the list construct prints
        // around its commas; the *value* is not, and what licenses trimming it is
        // § 5.5's MUST on the parser — so `Allow:   ` is a value of no methods rather
        // than a value holding one empty member.
        //
        // cite(RFC 9110 § A, label: Allow grammar, sender-expanded): "Allow = [ method *( OWS "," OWS method ) ]"
        // cite(RFC 9110 § 10.2.1): "An empty Allow field value indicates that the resource allows no methods, which might occur in a 405 response if the resource has been temporarily disabled by configuration."
        // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace.  When a specific version of HTTP allows such whitespace to appear in a message, a field parsing implementation MUST exclude such whitespace prior to evaluating the field value."
        if trim_ows(value).is_empty() {
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut saw_an_empty_element = false;

        // Splitting on every comma finds exactly the members the list construct
        // wrote, because a `method` can hold no comma: the comma is one of the
        // delimiters a `token` excludes, and this field embeds no `quoted-string`
        // for one to hide inside. The readers in this tree that have to respect
        // quoting are answering a different field's grammar, not being more careful
        // about this one.
        //
        // cite(RFC 9110 § 5.6.2): "Delimiters are chosen from the set of US-ASCII visual characters not allowed in a token (DQUOTE and "(),/:;<=>?@[\]{}")."
        for member in sender_list_members(value) {
            if member.is_empty() {
                // Reported after the members that are present, and reported as the
                // list's defect rather than the element's: there is no such thing as
                // an empty `method`, so what the sender generated is a member that
                // contributes nothing to the list. § 5.6.1.2 has the *recipient*
                // parse and ignore these, which is the other party's requirement and
                // would erase this one — so the lenient reader is not used here.
                //
                // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
                // cite(RFC 9110 § 5.6.1.2): "Empty elements do not contribute to the count of elements present.  A recipient MUST parse and ignore a reasonable number of empty list elements: enough to handle common mistakes by senders that merge values, but not so much that they could be used as a denial-of-service mechanism."
                saw_an_empty_element = true;
                continue;
            }

            // Every position in the list holds a `method`, and a `method` is a
            // `token`; `tchar` is transcribed once, on the helper that answers this.
            // The empty member cannot reach here, and that matters: a character scan
            // answers `None` for the empty string because it finds no character to
            // object to, so the `1*` floor is the branch above rather than this one.
            //
            // An octet at or above %x80 is `obs-text`, which `field-content` admits
            // and `token` does not; the value carries one `char` per octet, so such
            // an octet arrives here as a `char` outside the `tchar` set and is
            // reported as the member's defect rather than folding the whole field
            // into "this message has no `Allow`".
            //
            // The production is quoted from the collected grammar, which brings its
            // neighbour along: where § 9.1 prints it, `method = token` stands alone
            // between two paragraphs and is fourteen characters, below what a
            // fragment can be.
            // cite(RFC 9110 § A): "method = token minute = 2DIGIT"
            if let Some(ch) = crate::helpers::token::find_invalid_token_char(member) {
                // The two halves of this message are rendered by the two helpers that
                // own them, and they answer differently on purpose. The octet that
                // failed the test is *named*: one `char` per octet means `ch` is
                // always in %x00-FF, and the octets that fail a `tchar` test are very
                // often the ones that print as nothing, so `0xC9` is what the finding
                // can be read back from. The member is *escaped for display*, which
                // leaves a printable code point alone — so %xC9 still shows in it as
                // `É`, legibly and wrongly as to encoding, which is exactly why the
                // authoritative half is the named octet beside it.
                //
                // The two sibling rules walking a `#token` list render both halves a
                // third and a fourth way — one escapes the character and prints the
                // member raw, the other prints both raw. Recorded rather than
                // harmonised: converting them changes what their findings say, which
                // is their own audits' work.
                debug_assert!(
                    (ch as u32) <= 0xFF,
                    "the value is one `char` per octet; a wider `char` would truncate into a different octet"
                );
                out.push(ctx.by(party).report_with(
                    token_character(ch),
                    format!(
                        "Allow in the {} header section: member '{}' contains {}, which is not a `tchar`, so it derives from no `token` and therefore from no `method`",
                        section,
                        shown_in_finding(member),
                        describe_octet(ch as u8)
                    ),
                ));
                continue;
            }

            // A registered method written in another case advertises a method
            // of that other name, since the token is case-sensitive; telling it
            // from a deployment's own lowercase method needs the names this
            // deployment expects, so it is asked only when it configured them.
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            let registered: &crate::helpers::rule_config::RegisteredMethods = ctx.state();
            let folded = member.to_ascii_uppercase();
            if folded != member
                && !registered.registered_methods.iter().any(|r| r == member)
                && registered.registered_methods.iter().any(|r| r == &folded)
            {
                out.push(ctx.by(party).report_with(
                    &METHOD_CASE_INVALID,
                    format!(
                        "Allow in the {section} header section: member '{}' is '{folded}' written in another case. The method token is case-sensitive, so this advertises a method named '{}' and not {folded}: write {folded}",
                        shown_in_finding(member),
                        shown_in_finding(member),
                    ),
                ));
            }
        }

        if saw_an_empty_element {
            // The value is quoted as the section's *combined* value and the message
            // says so, because across lines it is not a string the sender wrote:
            // `Allow: GET,` beside `Allow: POST` combines to `GET,,POST`, whose
            // second comma is the join's. An operator grepping a capture for the
            // quoted text would otherwise find nothing. A line holding nothing joins
            // nothing, so the empty element quoted here is always one a line wrote.
            out.push(ctx.by(party).report_with(
                &LIST_MEMBER_EMPTY,
                format!(
                    "Allow in the {} header section holds an empty list element; the section's field lines combine to '{}'. A resource that allows no methods says so with an empty field value; a comma with nothing beside it says nothing",
                    section,
                    shown_in_finding(value)
                ),
            ));
        }

        out
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_10_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("10.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.1",
    note: "The field itself: its grammar, what the set of methods means, and the sentence that gives an empty field value a meaning rather than making it a defect",
};
const RFC_9110_A: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("A"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#appendix-A",
    note: "The collected grammar, where the list construct is expanded for a sender — the form that shows both that the whole value may be empty and that a member may not, and where `method = token` is quotable",
};
const RFC_9110_5_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5",
    note: "A field value excludes the whitespace around it, so a value that is only whitespace is the empty value — and `obs-text` is an octet field content admits, which is why the value is read as octets rather than through a UTF-8 decode",
};
const RFC_9110_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2",
    note: "The sentence that makes a value outside its own grammar a violation, and the reason both halves of the exchange are measured: it addresses whoever generated the element",
};

impl RuleMeta for AllowHeaderMethodTokensValid {
    fn id(&self) -> &'static str {
        "allow_header_method_tokens_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
# Optional: the method names this deployment expects spelled as defined; a
# member that is one of them in another case is reported.
registered_methods = ["GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"]
"#
    }

    /// The `registered_methods` array is optional here: without it the
    /// members are read for their grammar alone.
    fn prepare(&self, cfg: &crate::config::Config) -> anyhow::Result<crate::rules::ResolvedRule> {
        let configured = cfg
            .get_rule_config(self.id())
            .and_then(|c| c.as_table())
            .is_some_and(|t| t.contains_key("registered_methods"));
        let state = if configured {
            crate::helpers::rule_config::registered_methods(cfg, self.id())?
        } else {
            crate::helpers::rule_config::RegisteredMethods {
                registered_methods: Vec::new(),
            }
        };
        crate::rules::validate_rule_table(cfg, self.id())?;
        Ok(crate::rules::ResolvedRule {
            state: Box::new(state),
        })
    }

    fn title(&self) -> Option<&'static str> {
        Some("Allow Header Method Tokens")
    }

    fn description(&self) -> &'static str {
        "Validates the `Allow` header field's own value — the set of methods a resource advertises as supported.\n\nThe field is `Allow = [ method *( OWS \",\" OWS method ) ]` (RFC 9110 §A), and a `method` is a `token` (§9.1). So every member must be `1*tchar`: `Allow: GET POST` names one member and no method, because SP is not a `tchar`, and `Allow: PO@T` fails on a delimiter (§5.6.2). No member may be empty — `Allow: GET,,POST` and `Allow: GET,` are lists a sender MUST NOT generate (§5.6.1.1).\n\n**An empty value is not an empty member, and this rule used to report it.** The production's outer brackets make a list of no methods a list, and §10.2.1 goes further than tolerating it: \"An empty Allow field value indicates that the resource allows no methods, which might occur in a 405 response if the resource has been temporarily disabled by configuration.\" So `Allow:` is a resource saying something, in the response the section names — and a rule reporting it contradicted the sentence it was written from. `Allow:   ` is the same value: §5.5 excludes whitespace around a field value before it is evaluated.\n\nWhere the field appears on several lines in one section, the lines are one value (§5.2), and an empty element written at either end of a line is counted in it — `Allow: GET,` followed by `Allow: POST` is reported. **An empty line is not an empty element, and this rule used to report one.** `Allow: GET` followed by `Allow:` is a line listing one method beside a line listing none; the comma §5.2 puts between them is the recipient's combination, and a line holding no element is the whole of an empty list rather than a member of the other line's. A value carrying an octet outside US-ASCII is measured rather than skipped: `obs-text` is an octet `field-content` admits and `token` does not, so the member is reported for not being a token, which is what is wrong with it. The finding names that octet — `0xC9`, not the code point some encoding would read it as — while the member beside it is shown escaped for legibility, so the two halves of the message are read differently on purpose.\n\n**A method name written in another case is read where the deployment names its methods.** `Allow: get, POST` advertises a method whose name is `get`, and the method token is case-sensitive (§9.1) — but nothing in §10.2.1 restricts which names a resource may advertise, and separating a mis-cased standard name from a deployment's own lowercase extension needs the names it expects. So the rule takes an optional `registered_methods` array, as `request_method_token_valid` and `cors_response_header_syntax` take a required one: where it is set, a member that is one of those names in another case, and not itself one of them, is `method_case_invalid`; where it is not, only the grammar is read, so the check stays on for every deployment that has not written one.\n\n**Not reported: whether the advertised methods are the right ones.** §10.2.1 says \"The actual set of allowed methods is defined by the origin server at the time of each request\", so no capture disagrees with an `Allow` list by holding a different one. A duplicated member is not reported either — the section calls the value a set in prose, and the production repeats `method` without restriction.\n\n**Not checked at all: \"A proxy MUST NOT modify the Allow header field\" (§10.2.1).** A capture records one message as this proxy saw it, not the same message before and after a hop, so the two values that requirement compares are never both present. It is left here as a decline rather than as an unremarked gap.\n\nScope: this rule reads header sections — a request's and a response's — and measures the value whatever protocol version carried it, because the production is written in the version-independent document. §10.2 places the field among response context fields; an `Allow` in a request is unusual rather than forbidden, so it is measured and not reported for being there. **A trailer section is not read.** Whether a field name may arrive as a trailer at all is §6.5.1's question, and it is asked of every name at once by `trailer_fields_valid` rather than field by field here — so an `Allow` in a trailer draws whatever that rule says about it and nothing from this one. Whether a 405 response carries the field at all is §15.5.6's question and `status_405_allow_valid`'s; whether an OPTIONS response carries it is `options_method_capabilities`'s."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_10_2_1,
            RFC_9110_A,
            RFC_9110_5_6_1_1,
            RFC_9110_5_6_2,
            RFC_9110_5_5,
            RFC_9110_2_2,
            RFC_9110_9_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **`Allow` names the methods a resource supports and is a response
    /// field, but this rule reads it wherever it appears.** A request carrying
    /// one is the client's malformed field and a response carrying one is the
    /// origin's, which is the `section` the reader already words its findings
    /// with.
    ///
    /// The grammar is the whole of this rule and § 2.2 addresses whoever
    /// generated the element, so both halves of the exchange are read and
    /// neither needs the other to be present — which is also why the rule wants
    /// no response to run.
    ///
    /// cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("The section's own example of use"),
                snippet: "HTTP/1.1 200 OK\nAllow: GET, HEAD, PUT",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "A list of no methods is a list — the resource allows none, which §10.2.1 puts in exactly this response",
                ),
                snippet: "HTTP/1.1 405 Method Not Allowed\nAllow:",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("An extension method is a token like any other"),
                snippet: "HTTP/1.1 200 OK\nAllow: GET, X-CUSTOM-METHOD",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("Two field lines in one section are one list"),
                snippet: "HTTP/1.1 200 OK\nAllow: GET\nAllow: POST",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("An empty line beside a non-empty one is a list of no methods, not an empty member: the comma between them is the combination's"),
                snippet: "HTTP/1.1 200 OK\nAllow: GET\nAllow:",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("An empty member — the list construct's sender requirement"),
                snippet: "HTTP/1.1 200 OK\nAllow: GET, , POST",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A trailing comma is an empty member too"),
                snippet: "HTTP/1.1 405 Method Not Allowed\nAllow: GET,",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("SP is not a `tchar`, so this is one member and no method"),
                snippet: "HTTP/1.1 200 OK\nAllow: GET POST",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A delimiter inside a member"),
                snippet: "HTTP/1.1 200 OK\nAllow: GET, PO@T",
            },
        ]
    }
}

impl Rule for AllowHeaderMethodTokensValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One finding per member, and one per section. `Allow` is a `#method`
        // list, and every position in it holds a `method` the sender wrote on
        // its own terms -- so a value naming two methods that are not tokens is
        // two things an operator has to change, and a walk that stopped at the
        // first told them about one. The same arithmetic runs one level up: the
        // request's `Allow` and the response's are two sections, and the first
        // section's finding used to end the body before the second was read.
        let findings = || -> Vec<Violation> {
            // One field section is one list however many lines carry it, so the lines are
            // joined before the members are counted: an `Allow:` written as a second line
            // is an empty *member* of the joined value, while the same line written alone
            // is the empty list § 10.2.1 gives a meaning to. Reading the lines one at a
            // time answered both of those backwards. The join, and the sentence licensing
            // it, live on the helper.
            //
            // Where the field belongs is § 10.2's answer, quoted where the section name
            // is put into a finding, and it is not a requirement: an `Allow` in a request
            // is unusual, nothing forbids it, and this rule does not report it for being
            // there — it measures whatever value it finds.
            //
            // The two reads are the two *header* sections. A response's trailer section is
            // not read: whether a field may arrive as a trailer at all is § 6.5.1's
            // question, which is asked of every field name by
            // `trailer_fields_valid` rather than field by field here, and
            // `description()` says so rather than leaving the silence to be read as a
            // verdict.
            //
            // Each read is one `HeaderMap` probe, and a message carrying no `Allow`
            // at all is the overwhelming majority of traffic.
            let request = combined_field_value_as_written(&tx.request.headers, "allow");
            let response = tx
                .response
                .as_ref()
                .and_then(|resp| combined_field_value_as_written(&resp.headers, "allow"));

            let mut out = Vec::new();

            if let Some(value) = &request {
                out.extend(self.check_field_section(
                    value,
                    "request",
                    crate::lint::Party::Client,
                    ctx,
                ));
            }

            if let Some(value) = &response {
                out.extend(self.check_field_section(
                    value,
                    "response",
                    crate::lint::Party::Server,
                    ctx,
                ));
            }

            out
        };
        findings()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &AllowHeaderMethodTokensValid;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use hyper::HeaderMap;
    use rstest::rstest;

    /// Build a transaction carrying the given `Allow` field *lines* in one section
    /// and run the rule over it.
    ///
    /// The lines are appended rather than inserted, because several field lines in
    /// one section are what the joining is about and a single-line helper cannot
    /// reach the case.
    fn check_allow(lines: &[&str], is_response: bool) -> Option<Violation> {
        check_allow_bytes(
            &lines.iter().map(|l| l.as_bytes()).collect::<Vec<_>>(),
            is_response,
        )
    }

    /// The same, over raw octets — the only way to write a value carrying
    /// `obs-text`, which no `&str` in a Rust source file can stand in for.
    fn check_allow_bytes(lines: &[&[u8]], is_response: bool) -> Option<Violation> {
        use crate::http_transaction::ResponseInfo;
        use crate::test_helpers::make_test_transaction;

        let rule = AllowHeaderMethodTokensValid;
        let mut tx = make_test_transaction();

        if is_response && tx.response.is_none() {
            tx.response = Some(ResponseInfo {
                status: 200,
                version: "HTTP/1.1".into(),
                headers: HeaderMap::new(),

                body_length: None,
                body_interrupted: false,
                trailers: None,
            });
        }

        let headers = if is_response {
            &mut tx.response.as_mut().unwrap().headers
        } else {
            &mut tx.request.headers
        };

        for line in lines {
            headers.append(hyper::header::ALLOW, HeaderValue::from_bytes(line).unwrap());
        }

        crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&rule),
        )
    }

    /// Every finding, not the first. The helpers above answer `Option`, which is
    /// the question the rule used to answer and cannot state the claim that one
    /// list is several findings.
    fn check_allow_all(lines: &[&str], is_response: bool) -> Vec<Violation> {
        use crate::http_transaction::ResponseInfo;
        let rule = AllowHeaderMethodTokensValid;
        let mut tx = crate::test_helpers::make_test_transaction();

        if is_response && tx.response.is_none() {
            tx.response = Some(ResponseInfo {
                status: 200,
                version: "HTTP/1.1".into(),
                headers: HeaderMap::new(),
                body_length: None,
                body_interrupted: false,
                trailers: None,
            });
        }
        let headers = if is_response {
            &mut tx.response.as_mut().unwrap().headers
        } else {
            &mut tx.request.headers
        };
        for line in lines {
            headers.append(
                hyper::header::ALLOW,
                HeaderValue::from_bytes(line.as_bytes()).unwrap(),
            );
        }

        crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&rule),
        )
    }

    #[rstest]
    #[case("GET", false, false)]
    #[case("GET, POST", false, false)]
    #[case("GET, POST, PUT, DELETE", false, false)]
    #[case("GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS", true, false)]
    #[case("GET,POST", false, false)]
    #[case("GET , POST", false, false)]
    #[case("CUSTOM-METHOD", true, false)]
    #[case("GET, , POST", false, true)]
    #[case("GET POST", false, true)]
    #[case("GET, PO@T", false, true)]
    // A name in another case is a `token`; under the shipped config's
    // `registered_methods` a registered one is reported for its case, and a
    // lowercase name the list does not hold is the deployment's own.
    #[case("get, POST", false, true)]
    #[case("purge, POST", false, false)]
    // Response header variants exercising the response branch.
    #[case("GET, , POST", true, true)]
    #[case("GET, PO@T", true, true)]
    fn allow_members_are_method_tokens(
        #[case] allow_value: &str,
        #[case] is_response: bool,
        #[case] expect_violation: bool,
    ) {
        let violation = check_allow(&[allow_value], is_response);

        assert_eq!(
            violation.is_some(),
            expect_violation,
            "Allow: {} — {:?}",
            allow_value,
            violation
        );
    }

    /// The whole value, empty: `Allow = #method` has no minimum, and § 10.2.1 says
    /// what such a value means rather than treating it as a defect. This rule used
    /// to report it, in the response the section names.
    #[rstest]
    #[case("")]
    #[case(" ")]
    #[case("\t  ")]
    fn an_empty_value_is_a_list_of_no_methods(#[case] value: &str) {
        assert!(
            check_allow(&[value], true).is_none(),
            "an empty Allow field value is how a resource advertises no methods"
        );
        assert!(check_allow(&[value], false).is_none());
    }

    /// The other side of the same sentence: an empty member is not an empty list.
    #[rstest]
    #[case("GET,")]
    #[case(",GET")]
    #[case("GET,,POST")]
    #[case(",")]
    fn an_empty_member_is_not_an_empty_list(#[case] value: &str) {
        let violation = check_allow(&[value], true).expect("empty list element is reported");
        assert!(
            violation.message.contains("empty list element"),
            "{}",
            violation.message
        );
    }

    /// **A list of three bad methods is three things to fix.** Every position in
    /// `#method` holds a `method` the sender generated on its own terms, so a
    /// value naming three that are not tokens is three separate repairs — and a
    /// walk that stopped at the first told the operator about one, who fixed it,
    /// re-ran, and met the second.
    #[test]
    fn every_member_that_is_not_a_token_is_reported() {
        let found = check_allow_all(&["G@T, P(ST, D=LETE"], true);
        assert_eq!(
            found.len(),
            3,
            "three members that are not tokens are three findings: {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        for (member, octet) in [("G@T", "@"), ("P(ST", "("), ("D=LETE", "=")] {
            assert!(
                found.iter().any(|v| v.message.contains(member)),
                "no finding names the member '{member}' (octet {octet}): {:?}",
                found.iter().map(|v| &v.message).collect::<Vec<_>>()
            );
        }
    }

    /// The empty member stays one finding, and this pins the split. § 5.6.1.1
    /// forbids *generating* an empty element, and what the sender generated is
    /// one list with a gap in it however many gaps it has — so the emptiness is
    /// the list's defect and the token scan is the member's. A value carrying
    /// both says both, once each way.
    #[test]
    fn an_empty_member_is_the_lists_defect_and_the_token_scan_is_the_members() {
        let found = check_allow_all(&["G@T,,P(ST,,"], true);
        let empties = found
            .iter()
            .filter(|v| v.violation == "list_member_empty")
            .count();
        assert_eq!(empties, 1, "three empty members are one list defect");
        assert_eq!(
            found.len() - empties,
            2,
            "two members that are not tokens are two findings: {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    /// A defect in the request's `Allow` no longer stands in for the response's.
    /// The two sections are two lists, written by two peers, and each finding is
    /// blamed on the one whose section carried it.
    #[test]
    fn both_sections_are_read_and_each_finding_names_its_peer() {
        use crate::http_transaction::ResponseInfo;
        let rule = AllowHeaderMethodTokensValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request
            .headers
            .append(hyper::header::ALLOW, HeaderValue::from_static("G@T"));
        tx.response = Some(ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: {
                let mut h = HeaderMap::new();
                h.append(hyper::header::ALLOW, HeaderValue::from_static("P(ST"));
                h
            },
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&rule),
        );
        assert_eq!(found.len(), 2, "each section carries its own finding");
        let parties: Vec<_> = found.iter().filter_map(|v| v.party).collect();
        assert!(parties.contains(&crate::lint::Party::Client));
        assert!(parties.contains(&crate::lint::Party::Server));
    }

    /// One field section is one list however many lines carry it, and a line
    /// holding nothing is a list of no methods rather than a member of another
    /// line's: the comma between them is § 5.2's combination's. An empty element a
    /// line wrote is still found across the join.
    #[test]
    fn field_lines_in_one_section_are_one_list() {
        assert!(check_allow(&["GET", "POST"], true).is_none());
        assert!(check_allow(&["GET", ""], true).is_none());
        assert!(check_allow(&["", "GET"], true).is_none());

        let violation = check_allow(&["GET,", "POST"], true)
            .expect("a trailing comma on a line is an empty member");
        assert!(
            violation.message.contains("empty list element"),
            "{}",
            violation.message
        );
        // `GET,,POST` is not a string either line carries; the second comma is the
        // join's, and the finding says the lines were combined rather than quoting
        // it as written.
        assert!(
            violation
                .message
                .contains("field lines combine to 'GET,,POST'"),
            "{}",
            violation.message
        );

        assert!(
            check_allow(&[""], true).is_none(),
            "the same line on its own is the empty list"
        );
    }

    /// `obs-text` is an octet `field-content` admits and `token` does not. Reading
    /// the value through `to_str` turned the whole field into "no such field here"
    /// and dropped the finding; a method spelled with the raw %xC9 drew nothing from
    /// this rule at all.
    ///
    /// The two halves of the message are rendered by the two helpers that own them,
    /// and they answer differently on purpose: the *octet* that stopped the parse is
    /// named (`0xC9`), while the *member* is escaped for display and an escape leaves
    /// a printable code point alone. Asserting the member does not contain U+00C9
    /// would be asserting against `shown_in_finding`'s documented behaviour.
    #[test]
    fn obs_text_is_measured_rather_than_skipped() {
        let violation = check_allow_bytes(&[b"G\xC9T"], true).expect("obs-text is not a tchar");
        assert!(
            violation.message.contains("0xC9"),
            "the octet that failed the tchar test is named: {}",
            violation.message
        );
    }

    /// The finding names which half of the exchange carried the value, because the
    /// rule reads both and the field's definition places it in only one of them.
    #[test]
    fn findings_name_the_section_they_were_found_in() {
        let request = check_allow(&["GET, PO@T"], false).unwrap();
        assert!(
            request.message.contains("request header section"),
            "{}",
            request.message
        );

        let response = check_allow(&["GET, PO@T"], true).unwrap();
        assert!(
            response.message.contains("response header section"),
            "{}",
            response.message
        );
    }

    /// The member is reported with the octet named and the member escaped. Both
    /// renderers have a printable path and a non-printable one, and a test that only
    /// ever feeds them `@` and SP exercises neither: HTAB is the case that reaches
    /// both, and a `HeaderValue` admits it.
    #[test]
    fn a_member_that_is_no_token_names_the_octet() {
        let violation = check_allow(&["GET, PO@T"], true).unwrap();
        assert!(
            violation.message.contains("'PO@T'"),
            "{}",
            violation.message
        );
        assert!(violation.message.contains("'@'"), "{}", violation.message);

        let space = check_allow(&["GET POST"], true).unwrap();
        assert!(space.message.contains("'GET POST'"), "{}", space.message);

        // A member holding a control octet: the octet is named as `0x09` and the
        // member is escaped, so no raw HTAB reaches the finding to break the line it
        // is printed on.
        let htab = check_allow(&["GE\tT"], true).unwrap();
        assert!(htab.message.contains("0x09"), "{}", htab.message);
        assert!(htab.message.contains("'GE\\tT'"), "{}", htab.message);
        assert!(!htab.message.contains('\t'), "{}", htab.message);
    }

    #[test]
    fn no_allow_header_is_not_a_finding() {
        use crate::test_helpers::make_test_transaction;

        let rule = AllowHeaderMethodTokensValid;
        let tx = make_test_transaction();

        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&rule),
        )
        .is_none());
    }

    #[test]
    fn needs_no_response_because_either_party_can_write_the_field() {
        let rule = AllowHeaderMethodTokensValid;
        assert!(!rule.needs_response());
    }

    /// Every published example is a case this rule actually decides the way the
    /// label claims. A presence-shaped rule cannot catch its own stale example, and
    /// this one shipped an `Allow:` marked NonCompliant that §10.2.1 makes
    /// compliant.
    #[test]
    fn published_examples_agree_with_the_rule() {
        use crate::rules::Compliance;

        let rule = AllowHeaderMethodTokensValid;
        let mut asserted_a_finding = false;

        for example in rule.examples() {
            let lines: Vec<&str> = example
                .snippet
                .lines()
                .filter_map(|l| l.strip_prefix("Allow:"))
                .map(|v| v.strip_prefix(' ').unwrap_or(v))
                .collect();
            assert!(
                !lines.is_empty(),
                "example carries no Allow line: {}",
                example.snippet
            );

            let violation = check_allow(&lines, true);
            match example.compliance {
                Compliance::Compliant => assert!(
                    violation.is_none(),
                    "compliant example reported: {} -> {:?}",
                    example.snippet,
                    violation
                ),
                Compliance::NonCompliant => {
                    assert!(
                        violation.is_some(),
                        "non-compliant example not reported: {}",
                        example.snippet
                    );
                    asserted_a_finding = true;
                }
            }
        }

        assert!(
            asserted_a_finding,
            "the guard is vacuous unless at least one example produces a finding"
        );
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = AllowHeaderMethodTokensValid;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules.insert(
            "allow_header_method_tokens_valid".into(),
            toml::Value::Table(table),
        );

        rule.prepare(&cfg)?;
        Ok(())
    }

    /// A registered method in another case is asked only where the deployment
    /// names its methods; its own lowercase method, and a member spelled as
    /// registered, are not reported.
    #[rstest]
    #[case(Some(&["GET", "POST"][..]), "get, POST", true)]
    #[case(Some(&["GET", "POST"][..]), "GET, Post", true)]
    #[case(Some(&["GET", "POST", "purge"][..]), "GET, purge", false)]
    #[case(Some(&["GET", "POST"][..]), "GET, purge", false)]
    #[case(None, "get, POST", false)]
    fn a_registered_method_in_another_case_is_read_where_names_are_configured(
        #[case] registered: Option<&[&str]>,
        #[case] value: &str,
        #[case] reported: bool,
    ) {
        let mut table = toml::map::Map::new();
        table.insert("enabled".into(), toml::Value::Boolean(true));
        if let Some(names) = registered {
            table.insert(
                "registered_methods".into(),
                toml::Value::Array(
                    names
                        .iter()
                        .map(|n| toml::Value::String(n.to_string()))
                        .collect(),
                ),
            );
        }
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "allow_header_method_tokens_valid".into(),
            toml::Value::Table(table),
        );
        let tx = crate::test_helpers::make_test_transaction_with_response(405, &[("allow", value)]);
        let found = crate::test_helpers::run_rule_all(
            &AllowHeaderMethodTokensValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            found.iter().any(|v| v.violation == "method_case_invalid"),
            reported,
            "{registered:?} {value}: {found:?}"
        );
    }
}
