// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::nel::{
    JFV_4, NEL_4_1, NEL_4_1_1, NEL_4_1_2, NEL_4_1_4, NEL_4_1_5, NEL_4_1_6, NEL_4_2,
    NEL_CONFLICTING, NEL_MALFORMED, NEL_MAX_AGE_MISSING, NEL_MEMBER_INVALID, NEL_REPORT_TO_MISSING,
};
use crate::violations::ViolationDef;

/// The `NEL` response field carries the network error logging policy an origin
/// registers for itself, and this rule reads it.
pub struct NelPolicyValid;

/// The four ways § 4.2 abandons the policy, and the transport it never reads
/// the field over. Each of the four leaves the origin with no network error
/// logging registered at all, which is what the entries say and what makes
/// them one severity; the transport costs the same, and is `warn` for the
/// reason its entry gives.
static DECLARED: &[&ViolationDef] = &[
    &NEL_CONFLICTING,
    &NEL_MALFORMED,
    &NEL_MAX_AGE_MISSING,
    &NEL_REPORT_TO_MISSING,
    &NEL_MEMBER_INVALID,
    &crate::violations::json::JSON_NUMBER_INVALID,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const NEL_4_1_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "Network Error Logging",
    section: Some("4.1.3"),
    url: "https://www.w3.org/TR/network-error-logging/#the-include_subdomains-member",
    note: "The include_subdomains member — the one member with no parse error attached, which is why a non-boolean there is not a finding",
};
const RFC_9110_5_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3",
    note: "Why several field lines are one value here: HTTP-JFV § 4 combines them before parsing, which is this section's list rule",
};

/// What one member of the policy object turned out to be, where that is not
/// what its section requires.
///
/// A struct rather than a tuple because both halves reach the message and the
/// order of two `&str`s is exactly the kind of thing a later edit swaps.
struct MemberDefect {
    /// The member's name, as the sender wrote it and the specification prints
    /// it.
    member: &'static str,
    /// What the member's own section requires, in that section's words — the
    /// half of the sentence only this reading knows.
    requires: &'static str,
}

/// What a wrong member costs, which is not always the policy. § 4.2 is a
/// sequence of aborts, so this is the usual answer.
const DISCARDED: &str =
    "the policy is discarded and this origin registers no network error logging";

/// A `max_age` below zero is still a number, and § 4.2 aborts only on one that
/// is not: the policy is registered with a lifetime that ended before it began.
/// § 5.1 never chooses an expired policy, and the registration replaces the
/// origin's cached one, so the effect is a withdrawal nobody wrote as one.
const REGISTERED_EXPIRED: &str =
    "§ 4.2 aborts only on a value that is not a number, so the policy is \
     registered already expired, replacing whatever policy this origin had";

/// A `max_age` with a fraction is a number too, and § 4.2 registers it for
/// exactly that many seconds.
const REGISTERED_AS_WRITTEN: &str =
    "§ 4.2 aborts only on a value that is not a number, so the policy is \
     registered for a lifetime § 4.1.2 lets no sender state";

/// Beside a `max_age` of 0, § 4.2 removes the origin's policy and skips the
/// remaining steps, so no step reads the member and its value decides nothing.
/// The sender still wrote what the member's section refuses.
const WITHDRAWN_FIRST: &str =
    "the max_age of 0 beside it withdraws this origin's policy before § 4.2 \
     reads the member, so the value changes nothing a user agent does";

impl RuleMeta for NelPolicyValid {
    fn id(&self) -> &'static str {
        "nel_policy_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("NEL Policy Value")
    }

    fn description(&self) -> &'static str {
        "This rule reads the `NEL` response header — the network error logging policy an origin registers for itself — and reports the ways Network Error Logging §4.2 throws the whole policy away.\n\n**A finding here usually costs the entire policy.** §4.2 is a sequence of *abort these steps*: one member of the wrong type and the user agent registers nothing, so the origin's error reporting is silently off and no report ever says so. Two findings cost something else, and say so: a `max_age` that is a number and not a non-negative integer is registered as written, since §4.2 aborts only on a value that is not a number, and a member written wrong beside a `max_age` of 0 changes nothing, since the withdrawal skips every step that would read it. That is the same harm `structured_field_malformed` states for a Structured Field a parse refuses, and the commonest real defect is the same one — JSON writes a string with DQUOTE, so a policy written `{'report_to':'default'}` is refused entire.\n\n**The syntax is not NEL's own.** §4.2 hands parsing to Section 4 of HTTP-JFV, which combines the field lines, wraps them in `[` and `]` and runs a JSON parser: the value is a *list* of objects, and a bare object — which is what every origin sends — is that list with one element.\n\n**Which element the user agent reads is a question the document answers twice**, and a finding here has to be true under both. §4.2's fourth step is \"let item be the first element of list\"; §4.1 says the user agent \"MUST process the first *valid* policy in the array and ignore any additional policies\". They disagree exactly where an early element is defective and a later one is not — §4.2 aborts, §4.1 registers the good one. So this rule is silent the moment any element reads clean, and reports the first element's defects otherwise. With the single element every real value carries, the two readings are the same reading.\n\n**`max_age: 0` is a withdrawal, not a defective policy.** §4.2 removes any cached policy for the origin at that point and skips every remaining step, so `report_to` — REQUIRED to register — is expressly optional beside it, as §4.1.1 says in its own words. A rule asking for it unconditionally would report the documented way to withdraw a policy. The sixth step reads the member's *value*, so `0.0` withdraws as `0` does.\n\n**`max_age` is read more strictly than a recipient reads it, on purpose.** §4.2 aborts only where the value \"is not a number\", which `1.5` is; §4.1.2 binds the *sender* to a non-negative integer, and the sender is who this catalogue reports. **It is read by value, not by spelling:** a JSON number has one grammar, so `6.048e5` and an integer wider than 64 bits are non-negative integers, the reading `problem_details_structure_valid` gives a `status` of `404.0`.\n\n**The transport.** §4.2 aborts before reading the field when the request's origin is not potentially trustworthy, so a policy that would register, answering a request whose target is a plain `http` URL to a host other than the user agent's own machine, is reported at `warn`: the origin registers nothing. An origin-form target states no scheme and is not read for this, and a `max_age` of 0 there withdraws nothing that could have registered.\n\n**Not reported:** `include_subdomains` with a value that is not a boolean. §4.1.3 says such a value simply does not enable the policy for subdomains — no step aborts and nothing is discarded, so it is not a finding however wrong it looks beside the others. Nor is a well-formed list of two policy objects, for the reason above."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            NEL_4_1,
            NEL_4_2,
            JFV_4,
            NEL_4_1_1,
            NEL_4_1_2,
            NEL_4_1_3,
            NEL_4_1_4,
            NEL_4_1_5,
            NEL_4_1_6,
            RFC_9110_5_3,
            crate::violations::json::RFC_8259_6,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The field is defined on a response and nothing defines it on a request,
    /// so the peer answerable for every finding is the server. The reader below
    /// is handed the response's headers and nothing else.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a policy that registers)"),
                snippet: "HTTP/1.1 200 OK\nNEL: {\"report_to\":\"default\",\"max_age\":2592000,\"include_subdomains\":true}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(max_age 0 withdraws the policy, and needs no report_to)"),
                snippet: "HTTP/1.1 200 OK\nNEL: {\"max_age\":0}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the sampling rates at both ends of their inclusive range)"),
                snippet: "HTTP/1.1 200 OK\nNEL: {\"report_to\":\"g\",\"max_age\":604800,\"success_fraction\":0.0,\"failure_fraction\":1.0}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(JSON writes a string with DQUOTE, so this policy is discarded whole)"),
                snippet: "HTTP/1.1 200 OK\nNEL: {'report_to':'default','max_age':604800}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(JSON, but a number past a double's range: one parser refuses it and a browser's reads Infinity)"),
                snippet: "HTTP/1.1 200 OK\nNEL: {\"report_to\":\"default\",\"max_age\":1e400}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(no max_age, which §4.1.2 makes REQUIRED)"),
                snippet: "HTTP/1.1 200 OK\nNEL: {\"report_to\":\"default\"}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a lifetime that registers a policy, and no endpoint group to report to)"),
                snippet: "HTTP/1.1 200 OK\nNEL: {\"max_age\":3600}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a sampling rate outside 0.0 to 1.0)"),
                snippet: "HTTP/1.1 200 OK\nNEL: {\"report_to\":\"g\",\"max_age\":3600,\"success_fraction\":1.5}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a policy on a response to a plain http request, which a user agent never registers)"),
                snippet: "> GET http://example.com/ HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< NEL: {\"report_to\":\"default\",\"max_age\":2592000}",
            },
        ]
    }
}

impl Rule for NelPolicyValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref() else {
            return Vec::new();
        };

        // The header section, which is where § 4.2 reads the field from: the
        // policy is registered as the response is processed, and a trailer
        // arrives after that.
        //
        // The lines are joined with comma SP before anything parses them,
        // because that is HTTP-JFV § 4's own first step and § 5.3's list rule
        // is what makes it lawful. A rule reading only the first line would
        // measure half a JSON array.
        //
        // cite(draft-reschke-http-jfv-07 § 4): "combine all header field instances into a single field as per"
        // cite(RFC 9110 § 5.3): "A recipient MAY combine multiple field lines within a field section that have the same field name into one field line, without changing the semantics of the message, by appending each subsequent field line value to the initial field line value in order, separated by a comma (",") and optional whitespace (OWS, defined in Section 5.6.3).  For consistency, use comma SP."
        let mut lines: Vec<String> = Vec::new();
        for hv in resp.headers.get_all("nel").iter() {
            lines.push(crate::helpers::headers::field_line_as_written(hv).to_string());
        }
        if lines.is_empty() {
            return Vec::new();
        }
        let value = lines.join(", ");

        // § 4's other two steps, in its order: bracket the value, then run a
        // JSON parser over it. The brackets are not decoration — the field is a
        // list of objects, so a bare object is a one-element list and the comma
        // form is two. Parsing the value as an object directly would refuse
        // every well-formed multi-policy field.
        //
        // cite(draft-reschke-http-jfv-07 § 4): "run the resulting octet sequence through a JSON parser."
        let bracketed = format!("[{}]", value);
        let malformed = |why: &str| {
            vec![ctx.report_with(
                &NEL_MALFORMED,
                format!(
                    "NEL '{}' {}, so the user agent registers no network error logging for this \
                     origin at all and nothing downstream reports that it did not",
                    crate::helpers::shown::shown_in_finding(&value),
                    why
                ),
            )]
        };

        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&bracketed) else {
            // A refusal is not always a syntax error: a number past a double's
            // range is JSON this parser will not hold, and a browser's parser
            // reads it as an infinity and registers the policy.
            if let Some(number) = crate::helpers::json::out_of_range_number(&bracketed) {
                return vec![ctx.report_with(
                    &crate::violations::json::JSON_NUMBER_INVALID,
                    format!(
                        "NEL '{}' is JSON, but its number '{}' is past a double's range: a \
                         parser may refuse it, and a browser's reads it as {} and \
                         registers the policy with that value, so what this origin asked \
                         for depends on who parses it",
                        crate::helpers::shown::shown_in_finding(&value),
                        number,
                        crate::helpers::json::browser_reading(number)
                    ),
                )];
            }
            return malformed("is not JSON once bracketed as a list of policy objects");
        };
        let Some(list) = parsed.as_array() else {
            // Unreachable through the caller above -- a value wrapped in `[` and
            // `]` that parses at all parses as an array -- and kept because the
            // shape of the algorithm is what this reading transcribes, and a
            // caller that ever bracketed differently would land here rather
            // than on an `unwrap`.
            return malformed("does not parse as a list of policy objects");
        };

        // cite(Network Error Logging § 4.2): "Let list be the result of executing the algorithm defined in Section 4 of [HTTP-JFV] on header. If that algorithm results in an error, or if list is empty, abort these steps."
        let Some(first) = list.first() else {
            return malformed("states no policy object");
        };

        // **The document names two different elements, and a finding has to be
        // true of both.** § 4.2's fourth step is "let item be the first element
        // of list"; § 4.1 says the user agent "MUST process the first *valid*
        // policy in the array and ignore any additional policies". Those
        // disagree exactly where an early element is defective and a later one
        // is not — § 4.2 aborts, § 4.1 registers the good one — so a rule
        // reading element 0 alone would report an origin whose policy a
        // conforming user agent has installed.
        //
        // So the array is silent the moment ANY element reads clean, and what
        // is reported otherwise is the first element's defects: that is the one
        // § 4.2 names, and with the single element every value in this corpus
        // carries the two readings are the same reading.
        //
        // cite(Network Error Logging § 4.2): "Let item be the first element of list."
        // cite(Network Error Logging § 4.1): "policy for the origin. The user agent MUST process the first valid"
        // Each element's members as written, so a finding quotes `-1e3` and not
        // the `-1000.0` the parsed number prints as.
        let written: Vec<std::collections::HashMap<String, String>> =
            crate::helpers::json::array_elements_as_written(&bracketed)
                .unwrap_or_default()
                .iter()
                .map(|e| crate::helpers::json::object_members_as_written(e).unwrap_or_default())
                .collect();
        let as_written = |i: usize| written.get(i).cloned().unwrap_or_default();
        for (i, element) in list.iter().enumerate() {
            if self
                .policy_findings(element, &as_written(i), &value, ctx)
                .is_empty()
            {
                return self.unregistered(tx, element, ctx).into_iter().collect();
            }
        }
        self.policy_findings(first, &as_written(0), &value, ctx)
    }
}

impl NelPolicyValid {
    /// A policy that reads clean, answering a request § 4.2 never processes a
    /// policy for: a plain `http` target to a host other than the user
    /// agent's own machine. A withdrawal there removes nothing, since no
    /// policy can have been registered for that origin, and is not reported.
    ///
    // cite(Network Error Logging § 4.2): "Abort these steps if any of the following conditions are true: The result of executing the "Is origin potentially trustworthy?" algorithm on request's origin is not Potentially Trustworthy."
    fn unregistered(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        policy: &serde_json::Value,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let withdrawal = policy.get("max_age").and_then(serde_json::Value::as_f64) == Some(0.0);
        (!withdrawal
            && crate::helpers::request_target::target_is_known_insecure(
                &tx.request.uri,
                &tx.request.headers,
            ))
        .then(|| {
            ctx.report_with(
                &NEL_CONFLICTING,
                format!(
                    "NEL answers the http request '{}', and Network Error Logging \u{a7}4.2 \
                     aborts before reading a policy whose request's origin is not potentially \
                     trustworthy, so this origin registers no network error logging and no \
                     network error is reported for it: serve the response over https",
                    crate::helpers::shown::shown_in_finding(&tx.request.uri)
                ),
            )
        })
    }

    /// Read one element of the array as a NEL policy object, answering with
    /// every defect it holds.
    ///
    /// Follows § 4.2's steps in its order, and the order is load-bearing twice:
    /// `max_age` is asked before `report_to`, and the 0 that removes the policy
    /// sits between them.
    fn policy_findings(
        &self,
        element: &serde_json::Value,
        written: &std::collections::HashMap<String, String>,
        value: &str,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let malformed = |why: &str| {
            vec![ctx.report_with(
                &NEL_MALFORMED,
                format!(
                    "NEL '{}' {}, so the user agent registers no network error logging for this \
                     origin at all and nothing downstream reports that it did not",
                    crate::helpers::shown::shown_in_finding(value),
                    why
                ),
            )]
        };
        let Some(item) = element.as_object() else {
            return malformed("names something that is not a policy object");
        };

        let mut out: Vec<Violation> = Vec::new();
        // Answers with the finding rather than pushing it, so the pushes stay
        // where the steps are and `out` is borrowed once.
        let wrong = |d: MemberDefect, got: &serde_json::Value, costs: &str| {
            ctx.report_with(
                &NEL_MEMBER_INVALID,
                format!(
                    "NEL member '{}' is {}, and {}; {}",
                    d.member,
                    crate::helpers::shown::shown_in_finding(
                        &written
                            .get(d.member)
                            .cloned()
                            .unwrap_or_else(|| got.to_string())
                    ),
                    d.requires,
                    costs
                ),
            )
        };

        // § 4.1.2's MUST, which is stricter than § 4.2's abort: the algorithm
        // asks only whether the value is a number, and the sentence binding the
        // sender asks for a non-negative integer. The two ways to be a number
        // and not one are the sign and the fraction, and each is reported with
        // what § 4.2 does with it, which is to register it.
        //
        // Read by its value, as § 4.2's sixth step reads it and as
        // `problem_details_structure_valid` reads a `status` of `404.0`: a JSON
        // number has one grammar, so `6.048e5` is 604800 and `0.0` is 0.
        // `serde_json`'s `as_u64` answered by the spelling instead -- it refused
        // both, and an integer wider than 64 bits -- so a sender who withdrew a
        // policy with `0.0` was also told to name the endpoint group a
        // withdrawal needs none of.
        //
        // cite(Network Error Logging § 4.2): "If item has no member named max_age, or that member's value is not a number, abort these steps."
        let max_age = match item.get("max_age") {
            // One edit of several, and not a reason to stop: the members after
            // it in § 4.2's order are each a value its own section refuses or
            // not, and a sender correcting the absence alone would meet the
            // next finding only on the next run. The `return` that stood here
            // left a `success_fraction` of 2 beside it unread.
            None => {
                out.push(ctx.report_with(
                    &NEL_MAX_AGE_MISSING,
                    format!(
                        "NEL '{}' states no max_age, which § 4.1.2 makes REQUIRED, so the policy \
                         is discarded rather than given a default lifetime",
                        crate::helpers::shown::shown_in_finding(value)
                    ),
                ));
                None
            }
            Some(v) => match v.as_f64() {
                Some(n) if n >= 0.0 && n.fract() == 0.0 => Some(n),
                number => {
                    let costs = match number {
                        None => DISCARDED,
                        Some(n) if n < 0.0 => REGISTERED_EXPIRED,
                        Some(_) => REGISTERED_AS_WRITTEN,
                    };
                    out.push(wrong(
                        MemberDefect {
                            member: "max_age",
                            requires: "§ 4.1.2 requires a non-negative integer number of seconds",
                        },
                        v,
                        costs,
                    ));
                    None
                }
            },
        };

        // The step between the two required members, and the reason
        // `nel_report_to_missing` is conditional: a policy being withdrawn
        // names no endpoint group because there is nothing left to report to.
        // § 4.1.1 writes the exception into the member's own definition.
        //
        // cite(Network Error Logging § 4.2): "If the value of item's max_age member is 0, then remove any NEL policy from the policy cache whose origin is"
        // cite(Network Error Logging § 4.1.1): "and OPTIONAL if the intent is to remove a previous registration – see"
        let removing = max_age == Some(0.0);
        // What a wrong member below costs: the policy, unless the withdrawal
        // above already skipped every step that reads it.
        let costs = if removing { WITHDRAWN_FIRST } else { DISCARDED };

        match item.get("report_to") {
            None if !removing => out.push(ctx.report_with(
                &NEL_REPORT_TO_MISSING,
                format!(
                    "NEL '{}' registers a policy and names no report_to endpoint group, which \
                     § 4.1.1 makes REQUIRED to register one; a max_age of 0 would be the way to \
                     withdraw a policy without naming one",
                    crate::helpers::shown::shown_in_finding(value)
                ),
            )),
            None => {}
            Some(v) if !v.is_string() => out.push(wrong(
                MemberDefect {
                    member: "report_to",
                    requires: "§ 4.1.1 requires a string naming an endpoint group",
                },
                v,
                costs,
            )),
            Some(_) => {}
        }

        // The two sampling rates, whose interval is closed at both ends: an
        // exclusive comparison here would report the `success_fraction` of 0.0
        // that real origins send, and treating 0.0 as absent would do the same.
        //
        // cite(Network Error Logging § 4.1.4): "its value MUST be a number between 0.0 and"
        // cite(Network Error Logging § 4.1.5): "value MUST be a number between 0.0 and 1.0,"
        for member in ["success_fraction", "failure_fraction"] {
            let Some(v) = item.get(member) else { continue };
            let ok = v.as_f64().is_some_and(|f| (0.0..=1.0).contains(&f));
            if !ok {
                let requires = match member {
                    "success_fraction" => {
                        "§ 4.1.4 requires a number between 0.0 and 1.0, inclusive"
                    }
                    _ => "§ 4.1.5 requires a number between 0.0 and 1.0, inclusive",
                };
                out.push(wrong(MemberDefect { member, requires }, v, costs));
            }
        }

        // The two header-name lists. Both halves of the sentence are checked --
        // that the value is a list, and that every element of it is a string --
        // because § 4.2 aborts on either, and a rule asking only the first
        // would accept a list of numbers as a list of header names.
        //
        // cite(Network Error Logging § 4.2): "If item has a member named request_headers, whose value is not a list, or if any element of that list is not a string, abort these steps."
        // cite(Network Error Logging § 4.1.7): "about this origin. If present, its value MUST be a list of"
        for member in ["request_headers", "response_headers"] {
            let Some(v) = item.get(member) else { continue };
            let ok = v
                .as_array()
                .is_some_and(|a| a.iter().all(serde_json::Value::is_string));
            if !ok {
                let requires = match member {
                    "request_headers" => {
                        "§ 4.1.6 requires a list of strings naming request header fields"
                    }
                    _ => "§ 4.1.7 requires a list of strings naming response header fields",
                };
                out.push(wrong(MemberDefect { member, requires }, v, costs));
            }
        }

        // `include_subdomains` is deliberately unread, and the sentence is the
        // reason rather than an oversight: a value that is not `true` does not
        // enable the policy for subdomains, and no step of § 4.2 aborts on it.
        // Nothing is discarded, so there is nothing to report.
        //
        // cite(Network Error Logging § 4.1.3): "include_subdomains is present in the object, or its value"
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &NelPolicyValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Over `https`, where § 4.2 reads the field; the transport has its own
    /// test below.
    fn findings_for(lines: &[&str]) -> Vec<Violation> {
        findings_over("https://example/", lines)
    }

    fn findings_over(target: &str, lines: &[&str]) -> Vec<Violation> {
        let headers: Vec<(&str, &str)> = lines.iter().map(|v| ("nel", *v)).collect();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &headers);
        tx.request.uri = target.into();
        let rule = NelPolicyValid;
        crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    fn ids(lines: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = findings_for(lines)
            .iter()
            .map(|f| f.violation.clone())
            .collect();
        v.sort();
        v
    }

    /// The shape the counted web writes wrong: JSON has one string delimiter
    /// and it is not the apostrophe.
    #[test]
    fn an_apostrophe_is_not_a_json_string_delimiter() {
        assert_eq!(
            ids(&["{'report_to':'default','max_age': 604800,'include_subdomains':true}"]),
            vec!["nel_malformed"]
        );
    }

    /// The conforming shapes, and each is a way a reader written the obvious
    /// way goes wrong. The list of two is legal because § 4 brackets the value;
    /// the fractions sit on the ends of a *closed* interval; `include_subdomains`
    /// has no parse error attached at all.
    #[rstest]
    #[case(r#"{"report_to":"default","max_age":2592000,"include_subdomains":true}"#)]
    #[case(r#"{"max_age":0}"#)]
    #[case(r#"{"report_to":"g","max_age":604800,"success_fraction":0.0,"failure_fraction":1.0}"#)]
    #[case(r#"{"report_to":"a","max_age":3600}, {"report_to":"b","max_age":7200}"#)]
    #[case(r#"{"report_to":"d","max_age":3600,"include_subdomains":"yes"}"#)]
    #[case(r#"{"report_to":"heroku-nel","response_headers":["Via"],"max_age":3600}"#)]
    // A JSON number is read by its value, so each of these is a non-negative
    // integer, and the two zeros withdraw the policy as `0` does.
    #[case::zero_with_a_fraction(r#"{"max_age":0.0}"#)]
    #[case::negative_zero(r#"{"max_age":-0}"#)]
    #[case::exponent(r#"{"report_to":"d","max_age":6.048e5}"#)]
    #[case::wider_than_64_bits(r#"{"report_to":"d","max_age":18446744073709551616}"#)]
    fn a_conforming_policy_draws_nothing(#[case] value: &str) {
        assert!(
            ids(&[value]).is_empty(),
            "`{}` is a policy § 4.2 registers, and drew {:?}",
            value,
            ids(&[value])
        );
    }

    /// `max_age: 0` removes the policy and skips the remaining steps, so the
    /// member § 4.1.1 calls REQUIRED is not required beside it. Without this
    /// the rule reports the documented way to withdraw a policy.
    #[test]
    fn a_withdrawal_needs_no_endpoint_group() {
        assert!(ids(&[r#"{"max_age":0}"#]).is_empty());
        assert!(
            ids(&[r#"{"max_age":0.0}"#]).is_empty(),
            "§ 4.2 reads the value of max_age, and 0.0 is 0"
        );
        assert_eq!(
            ids(&[r#"{"max_age":3600}"#]),
            vec!["nel_report_to_missing"],
            "a lifetime that is not 0 registers a policy, and that does need one"
        );
    }

    /// The two REQUIRED members, absent. `_missing` is absence and nothing
    /// else.
    #[test]
    fn a_required_member_that_is_absent_is_a_missing_finding() {
        assert_eq!(
            ids(&[r#"{"report_to":"default"}"#]),
            vec!["nel_max_age_missing"]
        );
        assert_eq!(ids(&[r#"{"max_age":3600}"#]), vec!["nel_report_to_missing"]);
    }

    /// An absent `max_age` is one edit, and the members after it in § 4.2's
    /// order are read anyway: the absence used to return before them, so a
    /// wrong fraction beside it surfaced only once the first edit was made.
    /// With nothing in the object, the endpoint group is the second absence,
    /// as it is beside a `max_age` that is not a number.
    #[rstest]
    #[case(
        r#"{"report_to":"d","success_fraction":2}"#,
        &["nel_max_age_missing", "nel_member_invalid"]
    )]
    #[case(r#"{"report_to":7}"#, &["nel_max_age_missing", "nel_member_invalid"])]
    #[case("{}", &["nel_max_age_missing", "nel_report_to_missing"])]
    fn an_absent_max_age_does_not_stop_the_reading(#[case] value: &str, #[case] expected: &[&str]) {
        assert_eq!(ids(&[value]), expected);
    }

    /// Present and wrong is the other entry, never the `_missing` one: a
    /// `_missing` id firing on any of these would name a member the sender did
    /// write.
    #[rstest]
    #[case(r#"{"report_to":"d","max_age":-1}"#)]
    #[case(r#"{"report_to":"d","max_age":1.5}"#)]
    #[case(r#"{"report_to":"d","max_age":"3600"}"#)]
    #[case(r#"{"report_to":7,"max_age":3600}"#)]
    #[case(r#"{"report_to":"d","max_age":3600,"success_fraction":1.5}"#)]
    #[case(r#"{"report_to":"d","max_age":3600,"success_fraction":-0.1}"#)]
    #[case(r#"{"report_to":"d","max_age":3600,"failure_fraction":"0.5"}"#)]
    #[case(r#"{"report_to":"d","max_age":3600,"request_headers":["Via",7]}"#)]
    #[case(r#"{"report_to":"d","max_age":3600,"response_headers":"Via"}"#)]
    fn a_member_present_and_wrong_is_the_member_entry(#[case] value: &str) {
        assert_eq!(
            ids(&[value]),
            vec!["nel_member_invalid"],
            "`{}` writes a member and gets its value wrong",
            value
        );
    }

    /// § 4.1.2 binds the sender to a non-negative integer where § 4.2 asks only
    /// for a number, and the two disagree on exactly these values. Reading the
    /// recipient's condition instead would accept both.
    #[rstest]
    #[case(r#"{"report_to":"d","max_age":-1}"#)]
    #[case(r#"{"report_to":"d","max_age":1.5}"#)]
    fn a_max_age_that_is_a_number_and_not_an_integer_is_still_wrong(#[case] value: &str) {
        assert_eq!(ids(&[value]), vec!["nel_member_invalid"]);
    }

    /// A member is quoted as the sender spelled it: `-1e3`, not the
    /// `-1000.0` the parsed number prints as.
    #[test]
    fn a_member_is_quoted_as_written() {
        let found = findings_for(&[r#"{"report_to":"a","max_age":-1e3}"#]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].message.contains("is -1e3,"),
            "{}",
            found[0].message
        );
        assert!(!found[0].message.contains("-1000"), "{}", found[0].message);
    }

    /// A value that is not JSON at all, one that is JSON and not an object, and
    /// one that states no object — all of them are the whole policy gone.
    #[rstest]
    #[case("")]
    #[case("not json")]
    #[case(r#""a string""#)]
    #[case("{")]
    fn a_value_that_yields_no_policy_object_is_malformed(#[case] value: &str) {
        assert_eq!(
            ids(&[value]),
            vec!["nel_malformed"],
            "`{}` yields no policy object",
            value
        );
    }

    /// § 4 combines the field lines before parsing, so two lines are one JSON
    /// array. Reading the first line alone would refuse this well-formed value.
    #[test]
    fn two_field_lines_are_combined_before_parsing() {
        assert!(ids(&[
            r#"{"report_to":"a","max_age":3600}"#,
            r#"{"report_to":"b","max_age":7200}"#
        ])
        .is_empty());
    }

    /// The two readings of "which element", and the value that tells them
    /// apart. § 4.2 takes element 0 and aborts; § 4.1 has the user agent
    /// process the first *valid* policy. A rule reading element 0 alone would
    /// report an origin whose policy a conforming user agent has installed.
    #[test]
    fn a_valid_policy_later_in_the_array_silences_the_defective_one_before_it() {
        assert!(
            ids(&[r#"{"max_age":"soon"}, {"report_to":"g","max_age":3600}"#]).is_empty(),
            "§ 4.1 installs the second policy, so nothing here is answerable"
        );
    }

    /// The other half of the same claim: where NO element reads clean, the
    /// array configures nothing under either reading, and what is reported is
    /// the first element's defects — the one § 4.2 names.
    ///
    /// Two of them, and both are true of it: a `max_age` that is not a
    /// non-negative integer is one edit, and the endpoint group it then needs
    /// (because a lifetime that is not 0 registers rather than withdraws) is
    /// another. The second element's absent `max_age` is not reported at all,
    /// which is the half this test is really pinning.
    #[test]
    fn an_array_whose_every_element_fails_is_reported_as_its_first() {
        assert_eq!(
            ids(&[r#"{"max_age":"soon"}, {"report_to":"g"}"#]),
            vec!["nel_member_invalid", "nel_report_to_missing"],
            "the first element's own defects, not the second's"
        );
    }

    /// Over a plain `http` target a policy that would register is never read;
    /// over `https`, to the user agent's own machine, or on a target stating
    /// no scheme, it is not this entry. A withdrawal over `http` removes
    /// nothing that could have registered, and a defective policy has its own
    /// finding.
    #[rstest]
    #[case("http://example.com/", r#"{"report_to":"d","max_age":3600}"#, true)]
    #[case("http://example.com/", r#"{"max_age":0}"#, false)]
    #[case("http://example.com/", r#"{"max_age":3600}"#, false)]
    #[case("https://example.com/", r#"{"report_to":"d","max_age":3600}"#, false)]
    #[case("http://localhost:8080/", r#"{"report_to":"d","max_age":3600}"#, false)]
    #[case("/", r#"{"report_to":"d","max_age":3600}"#, false)]
    fn a_policy_over_http_is_never_registered(
        #[case] target: &str,
        #[case] value: &str,
        #[case] reported: bool,
    ) {
        let found = findings_over(target, &[value]);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids.contains(&"nel_conflicting"),
            reported,
            "{target} {value}: {ids:?}"
        );
        if reported {
            assert_eq!(ids, ["nel_conflicting"]);
            assert!(
                found[0]
                    .message
                    .contains("answers the http request 'http://example.com/'"),
                "{}",
                found[0].message
            );
        }
    }

    /// A response with no `NEL` reaches none of this. The header is optional.
    #[test]
    fn an_absent_field_is_not_a_finding() {
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let rule = NelPolicyValid;
        assert!(crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .is_empty());
    }

    /// Every finding names the member or the value it is about, which is what
    /// makes it answerable.
    #[test]
    fn a_member_finding_names_the_member_and_what_it_should_be() {
        let v = findings_for(&[r#"{"report_to":"d","max_age":3600,"success_fraction":1.5}"#]);
        assert_eq!(v.len(), 1);
        assert!(
            v[0].message.contains("success_fraction"),
            "{}",
            v[0].message
        );
        assert!(v[0].message.contains("0.0 and 1.0"), "{}", v[0].message);
    }

    /// What a wrong member costs is said per value, because it is not always
    /// the policy. § 4.2 registers a `max_age` that is a number, and a negative
    /// one already expired; beside a `max_age` of 0, the withdrawal skips every
    /// step that would read the member. Each message used to say the policy was
    /// discarded.
    #[rstest]
    #[case::not_a_number(r#"{"report_to":"d","max_age":"3600"}"#, "the policy is discarded")]
    #[case::negative(r#"{"report_to":"d","max_age":-1}"#, "registered already expired")]
    #[case::fraction(r#"{"report_to":"d","max_age":1.5}"#, "registered for a lifetime")]
    #[case::report_to_a_number(r#"{"report_to":7,"max_age":3600}"#, "the policy is discarded")]
    #[case::report_to_beside_a_withdrawal(r#"{"report_to":7,"max_age":0}"#, "changes nothing")]
    #[case::fraction_beside_a_withdrawal(
        r#"{"max_age":0,"success_fraction":2}"#,
        "changes nothing"
    )]
    fn a_member_finding_states_what_the_value_costs(#[case] value: &str, #[case] costs: &str) {
        let v = findings_for(&[value]);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].message.contains(costs), "{}", v[0].message);
        if costs != "the policy is discarded" {
            assert!(!v[0].message.contains("discarded"), "{}", v[0].message);
        }
    }

    /// Two wrong members are two findings: they are two edits, and stopping at
    /// the first would state one and withhold the other.
    #[test]
    fn every_wrong_member_is_reported() {
        assert_eq!(
            ids(&[r#"{"report_to":7,"max_age":3600,"success_fraction":2}"#]),
            vec!["nel_member_invalid", "nel_member_invalid"]
        );
    }

    /// A number past a double's range is JSON this parser will not hold, not a
    /// syntax error, and the sentence says what a browser does with it; a text
    /// that is not JSON is still `nel_malformed`.
    #[rstest]
    #[case(r#"{"report_to":"a","max_age":1e400}"#, "json_number_invalid")]
    #[case(r#"{"report_to":"a","max_age":1e400"#, "nel_malformed")]
    fn a_number_past_a_double_is_not_a_syntax_error(#[case] value: &str, #[case] id: &str) {
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[("nel", value)]);
        let v = crate::test_helpers::run_rule_all(
            &NelPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["nel_policy_valid"]),
        );
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].violation, id, "{value}");
        if id == "json_number_invalid" {
            assert!(
                v[0].message.contains("'1e400'") && v[0].message.contains("Infinity"),
                "{}",
                v[0].message
            );
        }
    }
}
