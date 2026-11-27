// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::structured_fields::*;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::permissions_policy::{
    PERMISSIONS_POLICY_5_2, PERMISSIONS_POLICY_ALLOWLIST_INVALID,
    PERMISSIONS_POLICY_REPORT_TO_MALFORMED,
};
use crate::violations::structured_fields::{
    structured_field_defect, RFC_9651_3_2, RFC_9651_4_2, RFC_9651_4_2_1_2, RFC_9651_4_2_2,
    RFC_9651_4_2_3_1, RFC_9651_4_2_3_3, STRUCTURED_FIELD_CHARACTER_FORBIDDEN,
    STRUCTURED_FIELD_EMPTY, STRUCTURED_FIELD_INNER_LIST_MALFORMED, STRUCTURED_FIELD_KEY_DUPLICATED,
    STRUCTURED_FIELD_KEY_MALFORMED, STRUCTURED_FIELD_MEMBER_EMPTY, STRUCTURED_FIELD_VALUE_EMPTY,
    STRUCTURED_FIELD_VALUE_MALFORMED,
};
use crate::violations::ViolationDef;

pub struct PermissionsPolicyDirectivesValid;

/// Two belong to the field and eight to the Dictionary it is written as, which
/// is the division § 5.2 makes itself: it says what a member's *value* may be
/// and what its one defined parameter must carry, and leaves everything about
/// writing a Dictionary to RFC 9651.
///
/// The eight are reported by a hand-rolled reader rather than through
/// `helpers::structured_fields`' parser, because this field's own definition
/// asks questions of the members that parser does not keep — but they are the
/// same defects, and an operator who has silenced an uppercase key in one field
/// has silenced it here.
static DECLARED: &[&ViolationDef] = &[
    &PERMISSIONS_POLICY_ALLOWLIST_INVALID,
    &crate::violations::permissions_policy::PERMISSIONS_POLICY_ALLOWLIST_ITEM_IGNORED,
    &PERMISSIONS_POLICY_REPORT_TO_MALFORMED,
    &STRUCTURED_FIELD_CHARACTER_FORBIDDEN,
    &STRUCTURED_FIELD_EMPTY,
    &STRUCTURED_FIELD_MEMBER_EMPTY,
    &STRUCTURED_FIELD_KEY_MALFORMED,
    &STRUCTURED_FIELD_KEY_DUPLICATED,
    &STRUCTURED_FIELD_VALUE_EMPTY,
    &STRUCTURED_FIELD_VALUE_MALFORMED,
    &STRUCTURED_FIELD_INNER_LIST_MALFORMED,
];

// Every reference this rule names now lives on one of the two subjects it
// reports through -- the field's and the Dictionary's -- and is imported back
// for `specifications()`. That is what keeps a def's citation and the rule's
// documented reading from drifting apart: they are the same value.

impl RuleMeta for PermissionsPolicyDirectivesValid {
    fn id(&self) -> &'static str {
        "permissions_policy_directives_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports a `Permissions-Policy` response header carrying something a browser will not enforce. Neither specification calls any of this \"invalid\" — both define **ignore** semantics — so the finding is that the server wrote a policy that will not take effect, at one of two scopes — or, for a `report-to` parameter that is not a Token, a policy that takes effect and reports nowhere: §9.2 reads the parameter only if it is a Token, and the directive beside it is enforced as written.\n\n**The whole field, or one directive.** A Structured Fields parse failure discards everything: RFC 9651 §4.2, \"If parsing fails, either the entire field value MUST be ignored … or alternatively the complete HTTP message MUST be treated as malformed\", and field specifications are explicitly not allowed to loosen that. So one uppercase letter in a member name costs every directive in the header. A value that parses but is not an allowlist costs only its own directive — §5.2, \"Member Values of any other form will cause the entire Dictionary Member to be ignored\". The messages say which, and so does their number: a parse failure is reported alone because nothing else in the field survived it, while every directive that parsed and will be ignored is reported beside the others like it. A member with no `=` at all belongs to the second group — §4.2.2 reads a bare key as the Boolean true, which parses, so the cost is that one directive; and the `=` that decides this is the one in the member's *head*, so `geolocation;report-to=\"x\"` is a bare member with a parameter and not a member whose allowlist is a String. Where a member has both — an allowlist §5.2 would drop and something §4.2 cannot parse — the parse failure is what is reported, because it is what is true of the header: `geolocation=SELF;Q=1` does not leave one directive unenforced, it leaves the whole policy unenforced.\n\n**Member names are SF keys, not §5.1 feature-identifiers.** The Permissions Policy spec serializes a policy directive twice: §5.1 for the HTML `allow` attribute, where `feature-identifier = 1*( ALPHA / DIGIT / \"-\" )`, and §5.2 for this header, where the value is an `sf-dictionary`. This rule reads the header, so a member name is an SF key: lowercase only, beginning with a letter or `*`, and permitting `_`, `.` and `*`. It used to apply §5.1's production here, which accepted `Geolocation=(self)` and rejected `a_b=(self)`.\n\n**Allowlist values are a closed list.** §5.2 permits a String, the Token `*`, the Token `self`, or an Inner List of those — nothing else. Tokens keep their case, so `SELF` is not `self`. Inside an inner list two questions are kept apart: an item that **derives** and is not one of those forms is reported at `info` — §5.2 says unknown ones are ignored and the member is processed without them, which costs one origin rather than the directive, and an origin written as a Token is one the policy does not grant — while an item that derives from no structured type at all is RFC 9651 §4.2's failure and takes the whole field. `(self 42)` is enforced as `(self)`; `(1abc)` discards every directive in the header. Space against a parenthesis is neither: §4.2.1.2 discards leading SP before asking whether the list has ended, so `( self )` is the same list as `(self)`.\n\n**Field lines are joined before parsing**, as RFC 9651 §4.2 requires — a Dictionary may have its members spread across lines, so judging a line on its own describes a message nobody sent. A member repeated across the joined value loses all but its last allowlist (§4.2.2), which is not an error and not visible in the header, so it is reported.\n\n**A Document's policy.** On the answer to a subresource request (a `Sec-Fetch-Dest` naming a script, an image, `empty` or another of Fetch's subresource destinations) the response becomes no Document and no browser applies the header, so each finding keeps what the value does wrong and says no browser reads the header there, in place of what would be enforced.\n\n**Unknown feature names are not reported.** §5.2 says a member naming no supported feature is ignored, and RFC 9651 §3.2 says recipients MUST ignore members with unknown keys — so a name this rule does not recognise is not a defect, and there is no allowlist of features here."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            PERMISSIONS_POLICY_5_2,
            RFC_9651_3_2,
            RFC_9651_4_2,
            RFC_9651_4_2_1_2,
            RFC_9651_4_2_2,
            RFC_9651_4_2_3_1,
            RFC_9651_4_2_3_3,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: geolocation=(self \"https://example.com\"), fullscreen=(), payment=(\"https://pay.example\");report-to=endpoint\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(underscores and dots are ordinary SF key characters)"),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: ch-ua_full.version=*\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(uppercase in a member name discards the whole field)"),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: Geolocation=(self), camera=()\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a bare token is not an allowlist)"),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: geolocation=SELF\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a bare member name has no allowlist at all)"),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: geolocation\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "(a parameter's \"=\" is not the member's: this is still a bare member name, carrying a parameter)",
                ),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: geolocation;report-to=\"endpoint\"\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "(an uppercase parameter key fails \u{a7}4.2.3.3, so the whole policy is discarded and not just this directive)",
                ),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: geolocation=SELF;Q=1\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(report-to must be a Token)"),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: geolocation=(self);report-to=\"endpoint\"\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "(\u{a7}4.2.1.2 discards leading SP before asking whether the list has ended, so space against a parenthesis changes nothing)",
                ),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: geolocation=( self )\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "(an item that derives and is not an origin, 'self' or '*' is dropped while the allowlist stands)",
                ),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: camera=(self 42)\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "(an Integer followed by characters that are neither SP nor \")\" fails parsing, which discards every directive in the field)",
                ),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: geolocation=(1abc), camera=()\n",
            },
        ]
    }
}

impl Rule for PermissionsPolicyDirectivesValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Only inspect responses (server header)
        let Some(resp) = tx.response.as_ref() else {
            return Vec::new();
        };

        // Every field line, joined first. The rule used to validate each line on
        // its own, and a Dictionary is not a per-line structure: § 4.2 makes
        // combining a MUST and says why, and § 3.2 notes that members may be
        // spread across lines deliberately. Judging a line alone described a
        // message nobody sends.
        // cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
        let mut lines: Vec<&str> = Vec::new();
        for hv in resp.headers.get_all("permissions-policy").iter() {
            // Not "valid UTF-8", which is what this used to say and is a
            // different claim: a well-formed multi-byte character fails here
            // too. Structured Fields are ASCII, and a byte outside it is a
            // parse failure at step 1, before any of this field's own grammar
            // is consulted -- so the whole field goes.
            // cite(RFC 9651 § 4.2): "Convert input_bytes into an ASCII string input_string; if conversion fails, fail parsing."
            let Ok(v) = hv.to_str() else {
                return vec![ctx.report_with(
                    &STRUCTURED_FIELD_CHARACTER_FORBIDDEN,
                    format!(
                        "Permissions-Policy holds {}, a byte outside ASCII, so the field fails \
                         Structured Fields parsing and every directive in it is discarded",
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
        let s = joined.trim();

        {
            // An empty value is *not* a parse failure -- § 4.2.2 ends by
            // returning an empty Dictionary -- so nothing is discarded and the
            // message no longer implies otherwise. It is still worth saying:
            // § 3.2 is explicit that an empty Dictionary is spelled by leaving
            // the field out, so a server sending this one wrote a header that
            // does nothing.
            // cite(RFC 9651 § 4.2.2): "No structured data has been found; return dictionary (which is empty)."
            // cite(RFC 9651 § 3.2): "As with Lists, an empty Dictionary is represented by omitting the entire field."
            if s.is_empty() {
                return vec![ctx.report_with(
                    &STRUCTURED_FIELD_EMPTY,
                    "Permissions-Policy is empty, which grants and denies nothing; an \
                                  empty policy is written by omitting the field"
                        .into(),
                )];
            }

            // Neither specification says "invalid" about any of this, and the
            // wrapper used to. Both define *ignore* semantics, at two different
            // scopes, and which one applies is the thing a reader needs:
            //
            //  - A Structured Fields parse failure -- a member name with an
            //    uppercase letter, an unterminated inner list, a control
            //    character -- takes the whole field with it. RFC 9651 is
            //    deliberately absolute about this, and forbids field
            //    specifications from softening it, so the cost of one stray
            //    capital is every directive in the header.
            //    cite(RFC 9651 § 4.2): "If parsing fails, either the entire field value MUST be ignored (i.e., treated as if the field were not present in the section), or alternatively the complete HTTP message MUST be treated as malformed."
            //
            //  - A value that parses but is not an allowlist costs one
            //    directive; the rest of the policy is still enforced.
            //    cite(Permissions Policy § 5.2): "Member Values of any other form will cause the entire Dictionary Member to be ignored by the processing steps."
            //
            // Either way the finding is that something the server wrote will
            // not be enforced, which is what the message says now.
            // cite(Permissions Policy § 6.1): "The `Permissions-Policy` HTTP header field can be used in the response (server to client) to communicate the permissions policy that should be enforced by the client."
            //
            // Except a `report-to` that is not a Token, which costs neither:
            // the parameter is read only if it is one, so the directive is
            // enforced as written and only its reports go nowhere. That
            // finding says so in place of the preamble the other two share.
            // cite(Permissions Policy § 9.2): "If params["report-to"] exists, and is a token, then set reporting-config[feature] to params["report-to"]."
            //
            // One finding per message the validator has: a parse failure comes
            // back alone because it took the whole field with it, and a
            // directive that parsed and will be ignored comes back beside the
            // others like it.
            //
            // What is enforced is said only where a browser reads the policy.
            // It is a Document's, so on the answer to a subresource request,
            // which becomes none, nothing is enforced or applied, whatever the
            // value: the finding keeps what the value does wrong and says no
            // browser reads the header there.
            // cite(Fetch § 2.2.5): "A subresource request is a request whose destination is "audio", "audioworklet", "font", "image", "json", "manifest", "paintworklet", "script", "style", "text", "track", "video", "xslt", or the empty string."
            let subresource = crate::helpers::fetch_destination::subresource(&tx.request.headers);
            validate_permissions_policy(s)
                .into_iter()
                .map(|(def, msg)| {
                    let report_to = std::ptr::eq(def, &PERMISSIONS_POLICY_REPORT_TO_MALFORMED);
                    let said = match &subresource {
                        Some(dest) => format!(
                            "Permissions-Policy: {msg}; it answers a subresource request \
                             (Sec-Fetch-Dest: {dest}), which becomes no Document, so no browser \
                             reads the header here"
                        ),
                        None if report_to => format!(
                            "Permissions-Policy will be enforced as written, and will not report: \
                             {msg} -- the allowlist itself is still applied"
                        ),
                        None => {
                            format!("Permissions-Policy will not be enforced as written: {msg}")
                        }
                    };
                    ctx.report_with(def, said)
                })
                .collect()
        }
    }
}

// Minimal validator focused on semantics required by the Permissions Policy spec:
// - top-level value must be a dictionary (comma-separated members)
// - each member must be FeatureIdentifier = MemberValue
// - member name: an SF key (§ 5.2), not § 5.1's HTML-attribute feature-identifier
// - MemberValue: token '*', token 'self', string, or inner-list '(...)'
// - MemberValue may have parameters after it; only parameter name 'report-to' is validated to be a Token
// Conservative: relies on liberal parsing of inner-list contents; primary goal is to catch common mistakes
///
/// The two scopes § 5.2 and RFC 9651 § 4.2 define decide the shape of the
/// answer. A Structured Fields parse failure discards the whole field, so it is
/// one message and the only one -- there are no surviving directives to describe
/// and the scan stops. A member that parses and is then ignored costs one
/// directive, so those accumulate: a policy with two unenforceable directives is
/// two findings, and used to be one finding and a silence.
fn validate_permissions_policy(s: &str) -> Vec<(&'static ViolationDef, String)> {
    // Reject control characters. Dead behind `findings` and kept for the shape
    // of the algorithm: a value only reaches here through
    // `HeaderValue::to_str`, which refuses %x00-%x1F and %x7F along with
    // everything at or above %x80, so the octet failure is named one level up.
    if s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return vec![(
            &STRUCTURED_FIELD_CHARACTER_FORBIDDEN,
            "contains control characters, so the field fails Structured Fields parsing and \
             every directive in it is discarded"
                .into(),
        )];
    }

    let mut ignored: Vec<(&'static ViolationDef, String)> = Vec::new();
    let mut seen_keys = std::collections::HashSet::new();
    for member in split_commas_outside_quotes(s) {
        match judge_member(member.trim(), &mut seen_keys) {
            // The whole field is gone, so there are no surviving directives to
            // describe and no reason to keep reading.
            Verdict::FieldDiscarded(def, message) => return vec![(def, message)],
            Verdict::DirectiveIgnored(def, message) | Verdict::ItemsIgnored(def, message) => {
                ignored.push((def, message))
            }
            Verdict::Enforced => {}
        }
    }
    ignored
}

/// What becomes of one Dictionary member.
///
/// The distinction is the whole subject of this rule, and it is the
/// specification's own: a Structured Fields *parse* failure discards the entire
/// field, so it is one message and the only one; a member that parses and is
/// then dropped for its form costs one directive, so those accumulate.
enum Verdict {
    /// The field fails to parse: every directive in it is discarded.
    FieldDiscarded(&'static ViolationDef, String),
    /// This directive parses and is then ignored by the processing steps.
    DirectiveIgnored(&'static ViolationDef, String),
    /// The directive is enforced without some items of its allowlist.
    ItemsIgnored(&'static ViolationDef, String),
    /// The directive is enforced as written.
    Enforced,
}

/// Judge one Dictionary member: its name, its allowlist, and its parameters.
///
/// **The head is isolated before the "=" is looked for, and § 4.2.2 is why.**
/// A member is `key`, optionally `=value`, then its parameters — so the "=" that
/// separates key from value is the one in the *head*, not the first one in the
/// member. Reading the member's first "=" finds the one in
/// `geolocation;report-to="x"` and reads a parameter's value as the member's
/// allowlist: that member has no value at all, § 4.2.2 makes it the Boolean
/// true, and § 5.2 drops the directive for it — while the String borrowed from
/// the parameter made it look enforced. The same read spelled a feature name
/// `geolocation;p` in a finding about `geolocation`, and called `1` in
/// `geolocation;q=1` a "numeric value" the member does not have.
// cite(RFC 9651 § 4.2.2): "Let this_key be the result of running Parsing a Key (Section 4.2.3.3) with input_string."
///
/// **The order below is the two scopes, not a convenience.** § 4.2 parses the
/// key, then the value, then the parameters, and a failure at any of the three
/// discards the entire field; only once all three have parsed do § 4.2.2's
/// duplicate resolution and § 5.2's question about the allowlist arise. Asking
/// § 5.2 first reported one ignored directive for `geolocation=SELF;Q=1` — where
/// an uppercase parameter key is a § 4.2.3.3 parse failure and *nothing* in the
/// header is enforced.
// cite(RFC 9651 § 4.2): "If parsing fails, either the entire field value MUST be ignored (i.e., treated as if the field were not present in the section), or alternatively the complete HTTP message MUST be treated as malformed."
fn judge_member(member: &str, seen_keys: &mut std::collections::HashSet<String>) -> Verdict {
    if member.is_empty() {
        return Verdict::FieldDiscarded(
            &STRUCTURED_FIELD_MEMBER_EMPTY,
            "empty directive/member".into(),
        );
    }

    let parts = split_semicolons_outside_quotes(member);
    let head = parts.first().map(|p| p.trim()).unwrap_or("");
    // A member with no "=" in its head is not malformed. § 4.2.2 reads a bare
    // key as the Boolean true, which parses — so the field survives and this one
    // directive does not, which is the verdict reached at the end rather than
    // here: the parameters still have to parse first.
    // cite(RFC 9651 § 4.2.2): "Let value be Boolean true."
    let (feature, value) = match find_char_outside_quotes(head, '=') {
        Some(eq) => {
            let (key, value) = head.split_at(eq);
            (key.trim(), Some(value[1..].trim()))
        }
        None => (head, None),
    };

    if !is_valid_feature_identifier(feature) {
        return Verdict::FieldDiscarded(
            &STRUCTURED_FIELD_KEY_MALFORMED,
            format!(
                "invalid feature identifier '{}': a Dictionary member name is an SF key \
                 (lowercase, starting with a letter or '*'), and a key that is not one fails \
                 parsing -- which discards every directive in the field, not just this one",
                feature
            ),
        );
    }

    // The value's own parse, where a value was written. `judge_allowlist`
    // answers two questions at once and only the § 4.2 half is consulted here;
    // its § 5.2 half is held until the whole member has parsed.
    let value_verdict = match value {
        // Nothing after the "=" fails § 4.2.2's parse of a Dictionary member
        // value, so this is the whole field rather than the one directive.
        Some("") => {
            return Verdict::FieldDiscarded(
                &STRUCTURED_FIELD_VALUE_EMPTY,
                format!("member '{}' has empty value", feature),
            )
        }
        Some(value) => Some(judge_allowlist(value, feature)),
        None => None,
    };
    if let Some(Verdict::FieldDiscarded(def, message)) = value_verdict {
        return Verdict::FieldDiscarded(def, message);
    }

    // The parameters' parse, and the one question this field asks of them.
    let parameters = judge_parameters(&parts, feature);
    if let Verdict::FieldDiscarded(def, message) = parameters {
        return Verdict::FieldDiscarded(def, message);
    }

    // Everything below here has parsed. A repeated key is not a parse failure
    // and not an error: the parser keeps the last one and the earlier directive
    // simply stops existing. That is precisely this rule's subject -- something
    // the server wrote that will not be enforced -- and it is invisible without
    // being told, since the header still looks like it says both things. Keys
    // are compared character for character, which § 4.2.2 says outright and
    // which the key grammar makes moot anyway.
    // cite(RFC 9651 § 4.2.2): "Note that when duplicate Dictionary keys are encountered, all but the last instance are ignored."
    if !seen_keys.insert(feature.to_string()) {
        return Verdict::DirectiveIgnored(
            &STRUCTURED_FIELD_KEY_DUPLICATED,
            format!(
                "feature '{}' is given more than once; all but the last are ignored, so the \
                 earlier allowlist has no effect",
                feature
            ),
        );
    }

    match value_verdict {
        // A Boolean is a Member Value of "any other form", and § 5.2 drops the
        // member for it -- the same finding as an explicit `?1`, reached by
        // leaving the value out.
        None => Verdict::DirectiveIgnored(
            &PERMISSIONS_POLICY_ALLOWLIST_INVALID,
            format!(
                "member '{}' has no value, which is the Boolean true and not an allowlist: \
             § 5.2 permits a string, the token '*', the token 'self', or an inner list \
             of those",
                feature
            ),
        ),
        // The allowlist is one § 5.2 permits, so what is left to say is
        // whatever the parameters had to say.
        Some(Verdict::Enforced) => parameters,
        Some(verdict) => verdict,
    }
}

/// The items of a parsed Inner List allowlist that § 5.2 has the processing
/// steps ignore: anything but a String, the Token `self` and the Token `*`.
// cite(Permissions Policy § 5.2): "Any other items inside of an Inner List will be ignored by the processing steps, and the Member Value will be processed as if they were not present."
fn ignored_items(list: &str, feature: &str) -> Verdict {
    let inner = list
        .strip_prefix('(')
        .and_then(|rest| rest.rfind(')').map(|at| &rest[..at]))
        .unwrap_or("");
    let items: Vec<&str> = split_spaces_outside_quotes(inner)
        .into_iter()
        .map(|item| split_item(item).0)
        .collect();
    let dropped: Vec<&str> = items
        .iter()
        .copied()
        .filter(|bare| {
            !bare.is_empty() && !bare.starts_with('"') && *bare != "self" && *bare != "*"
        })
        .collect();
    // A String is permitted only for what it holds: § 5.2's form is "a String
    // containing the ASCII permissions-source-expression", and § 9.2 appends
    // an element to the allowlist only if it is one. So `""`, `"*://a.example"`
    // and `"https://foo.*.example"` are dropped as a Token is -- each a grant
    // the sender wrote and the policy does not make.
    // cite(Permissions Policy § 9.2): "If element is a valid permissions-source-expression, append element to allowlist’s expressions."
    let strings: Vec<&str> = items
        .iter()
        .copied()
        .filter(|bare| {
            bare.len() >= 2
                && bare.starts_with('"')
                && bare.ends_with('"')
                && !holds_source_expression(bare)
        })
        .collect();
    let listed = |found: &[&str]| {
        found
            .iter()
            .map(|d| format!("'{d}'"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let tokens = (!dropped.is_empty()).then(|| {
        format!(
            "member '{}' has {} in its allowlist, which a recipient drops, processing the rest: \
             § 5.2 permits a string, the token '*' or the token 'self' inside the list, so an \
             origin is written as a string, as \"https://a.example\"",
            feature,
            listed(&dropped)
        )
    });
    let sources = (!strings.is_empty()).then(|| {
        format!(
            "member '{}' has {} in its allowlist, which no permissions-source-expression \
             derives, so a recipient drops it, processing the rest: the string holds a \
             scheme-source or a host-source, whose host takes `*` only as its whole first \
             label, as \"https://*.a.example\"",
            feature,
            listed(&strings)
        )
    });
    match (tokens, sources) {
        (None, None) => Verdict::Enforced,
        (tokens, sources) => Verdict::ItemsIgnored(
            &crate::violations::permissions_policy::PERMISSIONS_POLICY_ALLOWLIST_ITEM_IGNORED,
            tokens
                .into_iter()
                .chain(sources)
                .collect::<Vec<_>>()
                .join("; "),
        ),
    }
}

/// Whether a quoted String holds a `permissions-source-expression`, which is
/// what § 5.2 permits a String in an allowlist to hold: its escapes undone,
/// then asked what a CSP source list asks of an unquoted source.
fn holds_source_expression(quoted: &str) -> bool {
    let held = quoted
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(quoted);
    crate::helpers::source_expression::is_host_or_scheme_source(
        &held.replace("\\\"", "\"").replace("\\\\", "\\"),
    )
}

/// Judge the Member Value: is it one of the forms § 5.2 permits?
// cite(Permissions Policy § 5.2): "The Member Values represent allowlists, and must be one of:"
// cite(Permissions Policy § 5.2): "Member Values of any other form will cause the entire Dictionary Member to be ignored by the processing steps."
fn judge_allowlist(item: &str, feature: &str) -> Verdict {
    // A Boolean, a Number and a Byte Sequence each parse and are then dropped
    // for their form, so each costs its own directive and the scan carries on.
    let dropped_for_its_form = if item.starts_with('?') {
        Some("boolean")
    } else if is_number(item) {
        Some("numeric")
    } else if is_byte_sequence(item) {
        Some("byte-sequence")
    } else {
        None
    };
    if let Some(form) = dropped_for_its_form {
        return Verdict::DirectiveIgnored(
            &PERMISSIONS_POLICY_ALLOWLIST_INVALID,
            format!("member '{}' has {} value not allowed", feature, form),
        );
    }

    if item.starts_with('(') {
        // § 4.2.1.2's own walk, and not a second copy of it. The two questions
        // an Inner List raises here -- did it close, and does every member
        // derive -- are Structured Fields questions before they are this
        // field's, so the reader that already answers them for every other
        // rule answers them here.
        //
        // The copy this replaces asked a third question that § 4.2.1.2 does not
        // raise: it split the contents on SP and called an empty part an empty
        // member. Step 3.1 discards leading SP at the top of every iteration,
        // before step 3.2 asks whether the list has ended, so `(self )` and
        // `( self)` are the same list as `(self)` -- and both were reported as
        // a parse failure taking every directive in the field with them. There
        // is no way to write an empty Inner List member at all: whatever
        // follows the discarded spaces is either ")" or the start of an Item.
        // cite(RFC 9651 § 4.2.1.2): "Discard any leading SP characters from input_string."
        //
        // What the copy could not see is the other direction. An Item followed
        // by characters that are neither SP nor ")" fails parsing outright, so
        // `(1abc)` discards the whole field -- and permissive acceptance of the
        // contents said nothing about it.
        // cite(RFC 9651 § 4.2.1.2): "If the first character of input_string is not SP or ")", fail parsing."
        //
        // An item that *derives* and is not a String, `self` or `*` -- a
        // Number, a Date, some other Token -- is ignored by the processing
        // steps while the Member Value stands. That used to be left unread on
        // the argument that it costs one origin rather than the directive; it
        // is reported at its own level instead, since the origin a sender
        // wrote as a Token is one the policy does not grant.
        // cite(Permissions Policy § 5.2): "Any other items inside of an Inner List will be ignored by the processing steps, and the Member Value will be processed as if they were not present."
        return match parse_inner_list(item) {
            Some(defect) => Verdict::FieldDiscarded(
                structured_field_defect(defect.kind),
                format!(
                    "member '{}' has an inner list that does not parse: {}",
                    feature, defect.message
                ),
            ),
            None => ignored_items(item, feature),
        };
    }

    if item.starts_with('"') {
        if !is_quoted_string(item) {
            return Verdict::FieldDiscarded(
                &STRUCTURED_FIELD_VALUE_MALFORMED,
                format!("member '{}' has invalid quoted-string", feature),
            );
        }
        // The String form is permitted for what it holds, at the top level as
        // inside a list: "a String containing the ASCII
        // permissions-source-expression". One holding none is a Member Value
        // of "any other form", which costs the member -- the outcome a Token
        // other than `self` and `*` has here, and not the one item an Inner
        // List loses.
        // cite(Permissions Policy § 5.2): "Member Values of any other form will cause the entire Dictionary Member to be ignored by the processing steps."
        return if holds_source_expression(item) {
            Verdict::Enforced
        } else {
            Verdict::DirectiveIgnored(
                &PERMISSIONS_POLICY_ALLOWLIST_INVALID,
                format!(
                    "member '{}' has the string {} as its allowlist, which no \
                     permissions-source-expression derives, so a recipient ignores the member: \
                     the string holds a scheme-source or a host-source, whose host takes `*` \
                     only as its whole first label, as \"https://*.a.example\"",
                    feature, item
                ),
            )
        };
    }

    // § 5.2 names two permitted Tokens, and a Token keeps its case:
    // RFC 9651 § 4.2.6 consumes each character and appends it to the
    // output unchanged, and nothing anywhere folds a Token. Compare
    // § 3.2, which says outright that member *keys* cannot contain
    // uppercase -- the specification distinguishes the two cases, so
    // this code should not have folded them together.
    //
    // `SELF` is therefore a different Token from `self`, which makes it
    // a Member Value of "any other form", and § 5.2 says what becomes
    // of those: the directive is dropped. `eq_ignore_ascii_case` here
    // called that conforming.
    // cite(RFC 9651 § 3.2): "Member keys cannot contain uppercase characters."
    if item == "*" || item == "self" {
        return Verdict::Enforced;
    }

    // Everything else. § 5.2's list of permitted Member Values is
    // closed -- a String, the Token `*`, the Token `self`, or an Inner
    // List of those -- so a bare Token that is neither `*` nor `self`
    // is not a narrower kind of allowlist, it is not an allowlist at
    // all. This branch used to accept any syntactically well-formed
    // token, which let `geolocation=camera` and `geolocation=SELF`
    // through as conforming when a browser drops both.
    //
    // Note the asymmetry with Inner List contents above, which stay
    // permissive on purpose: § 5.2 says unknown items *inside* a list are
    // ignored and the Member Value is processed without them, so an odd entry
    // there costs one origin. An odd value out here costs the whole directive.
    // cite(Permissions Policy § 5.2): "Any other items inside of an Inner List will be ignored by the processing steps, and the Member Value will be processed as if they were not present."
    let shape = if is_valid_token_like(item) {
        "token"
    } else {
        "value"
    };
    Verdict::DirectiveIgnored(
        &PERMISSIONS_POLICY_ALLOWLIST_INVALID,
        format!(
            "member '{}' has {} '{}', which is not an allowlist: § 5.2 permits a string, \
             the token '*', the token 'self', or an inner list of those",
            feature, shape, item
        ),
    )
}

/// Judge the parameters after the Member Value. Only `report-to` has a shape
/// this field's own definition constrains; the rest are judged as Structured
/// Fields and nothing more.
///
/// The scan runs to the end even once a `report-to` has been found wanting,
/// because a parse failure in a *later* parameter discards the whole field and
/// outranks it. A second bad `report-to` on the same directive adds nothing:
/// one directive that will not be enforced is one finding.
fn judge_parameters(parts: &[&str], feature: &str) -> Verdict {
    let mut ignored: Option<String> = None;
    for parameter in parts.iter().skip(1) {
        let parameter = parameter.trim();
        if parameter.is_empty() {
            return Verdict::FieldDiscarded(
                &STRUCTURED_FIELD_MEMBER_EMPTY,
                format!("empty parameter for feature '{}'", feature),
            );
        }

        let Some(eq) = find_char_outside_quotes(parameter, '=') else {
            // A bare parameter name, which is the Boolean true. For every name
            // but one that is a value this field says nothing about, so only
            // the key grammar is asked. The one is `report-to`: § 9.2 reads it
            // only if it is a Token, and true is not one, so the directive is
            // enforced and reports nowhere -- what `report-to=7` costs.
            // cite(RFC 9651 § 4.2.3.2): "Let param_value be Boolean true."
            if !is_valid_sf_key(parameter) {
                return Verdict::FieldDiscarded(
                    &STRUCTURED_FIELD_KEY_MALFORMED,
                    format!("invalid bare parameter '{}' for '{}'", parameter, feature),
                );
            }
            if parameter == "report-to" {
                ignored.get_or_insert_with(|| {
                    format!(
                        "parameter 'report-to' for '{}' has no value, which is the Boolean true \
                         and not a Token, so no reports are sent for it; write the endpoint's \
                         name after it, as report-to=endpoint",
                        feature
                    )
                });
            }
            continue;
        };
        let (name, value) = parameter.split_at(eq);
        let name = name.trim();
        let value = value[1..].trim();

        // Checked before the name is compared to anything, and for
        // every parameter rather than for all but one. A key cannot
        // hold an uppercase letter, so `Report-To` is not a differently
        // spelled `report-to`; it is a member the whole field dies on.
        // cite(RFC 9651 § 4.2.3.3): "If the first character of input_string is not lcalpha or "*", fail parsing."
        if !is_valid_sf_key(name) {
            return Verdict::FieldDiscarded(
                &STRUCTURED_FIELD_KEY_MALFORMED,
                format!("invalid parameter '{}' for feature '{}'", name, feature),
            );
        }

        // A `report-to` is a parameter before it is this field's, so the
        // Structured Fields question is asked first. Without it a value that
        // does not parse at all was reported as a `report-to` of the wrong
        // *type* -- a finding claiming the field survived and the reporting
        // did not, where in truth § 4.2 discards the whole thing. The entry
        // below rests on that order.
        if !is_bare_item(value) {
            return Verdict::FieldDiscarded(
                &STRUCTURED_FIELD_VALUE_MALFORMED,
                format!("invalid parameter '{}' for feature '{}'", name, feature),
            );
        }

        if name == "report-to" {
            // The one per-directive failure among the parameters: the value
            // parses as a Structured Field and is refused by this field's own
            // definition, not by § 4.2.
            if !is_valid_token_like(value) {
                // What this costs is the reporting and not the directive, which
                // is narrower than either scope above: the policy construction
                // algorithm reads the parameter only if it "exists, and is a
                // token", so a String here is skipped and the allowlist beside
                // it is applied exactly as written. The message says so, and the
                // entry ranks on it.
                // cite(Permissions Policy § 9.2): "If params["report-to"] exists, and is a token, then set reporting-config[feature] to params["report-to"]."
                ignored.get_or_insert_with(|| {
                    format!(
                        "parameter 'report-to' for '{}' must be a Token, so no reports are \
                         sent for it",
                        feature
                    )
                });
            }
        }
        // Any bare Item, not the three that used to be listed here. A byte
        // sequence, a Boolean, a Date and a Display String are all parameter
        // values, and § 5.2 says nothing about parameters other than
        // `report-to` -- so for every other name the Structured Fields question
        // above is the only one there is.
        // cite(RFC 9651 § 4.2.3.2): "Let param_value be the result of running Parsing a Bare Item (Section 4.2.3.1) with input_string."
    }
    ignored.map_or(Verdict::Enforced, |message| {
        Verdict::DirectiveIgnored(&PERMISSIONS_POLICY_REPORT_TO_MALFORMED, message)
    })
}

// Shared parsing helpers (splitting, quoted-string, byte-seq, key/token-like)
// have been moved to `crate::helpers::structured_fields` and are imported at
// the top of this file. The feature-specific helpers remain here.

/// Whether a Dictionary member name is one this field can carry.
///
/// This used to be `1*( ALPHA / DIGIT / "-" )`, transcribed from the Permissions
/// Policy spec's **§ 5.1**, which is the *HTML attribute* serialization. The
/// header is § 5.2, where a directive is a Structured Fields Dictionary and a
/// member name is an SF key -- a different production with different characters
/// on both sides of the difference.
///
/// `ALPHA` includes uppercase, so the old check accepted `Geolocation=(self)`.
/// An SF key cannot contain uppercase, and the consequence is not a shrug: the
/// Dictionary fails to parse, and a failed parse discards **the entire field**,
/// so every other directive beside it stops being enforced. It also rejected
/// `_`, `.` and `*`, which are ordinary SF key characters, and accepted a
/// leading digit, which an SF key may not start with.
///
/// The rule already knew all of this -- it validates *parameter* names with
/// `is_valid_sf_key`, and has tests pinning that uppercase is rejected there and
/// that `.`/`_`/`*` are accepted. Member names simply never got the same
/// treatment.
// cite(Permissions Policy § 5.2): "The Member Names must be Tokens."
// cite(RFC 9651 § 3.2): "Member keys cannot contain uppercase characters."
fn is_valid_feature_identifier(s: &str) -> bool {
    is_valid_sf_key(s)
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &PermissionsPolicyDirectivesValid;

#[cfg(test)]
mod tests {
    use super::*;

    /// The messages a value produces, without the entries beside them — the
    /// shape these assertions were written in, and the one they still want:
    /// which entry answered is asserted where the answer is the point.
    fn findings_for(value: &str) -> Vec<String> {
        validate_permissions_policy(value)
            .into_iter()
            .map(|(_, message)| message)
            .collect()
    }

    /// The entries a value produces, in order.
    fn ids_for(value: &str) -> Vec<&'static str> {
        validate_permissions_policy(value)
            .into_iter()
            .map(|(def, _)| def.id)
            .collect()
    }
    use rstest::rstest;

    /// Every published snippet is run through the rule. The old set carried
    /// `#` comments inside the header value -- no HTTP message has one, and
    /// they were part of the value being validated, so two of them were
    /// non-compliant partly because of the annotation explaining why.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        for ex in rule.examples() {
            let pairs: Vec<(&str, &str)> = ex
                .snippet
                .lines()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    let (k, v) = l
                        .split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"));
                    (k, v)
                })
                .collect();
            assert!(
                !ex.snippet.contains('#'),
                "example carries a comment no HTTP message has: {:?}",
                ex.snippet
            );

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
                    let preamble = if found.violation == PERMISSIONS_POLICY_REPORT_TO_MALFORMED.id {
                        "will be enforced as written, and will not report"
                    } else {
                        "will not be enforced as written"
                    };
                    assert!(found.message.contains(preamble), "{found:?}");
                }
            }
        }
    }

    #[rstest]
    #[case(Some("geolocation=(self \"https://example.com\")"), false)]
    #[case(Some("fullscreen=()"), false)]
    #[case(Some("payment=(\"https://pay.example\") ; report-to=endpoint"), false)]
    #[case(Some("feature=*"), false)]
    #[case(Some("feature=self"), false)]
    // A Token keeps its case, so these are not the Tokens § 5.2 names; each is
    // a Member Value "of any other form", and the directive is dropped.
    #[case(Some("feature=SELF"), true)]
    #[case(Some("feature=Self"), true)]
    // Inside a list the same Token is an item § 5.2 has the processing
    // steps drop while the allowlist stands, which is reported at its own
    // level.
    #[case(Some("feature=(SELF)"), true)]
    // `_` is an ordinary SF key character. This asserted a violation, which
    // was § 5.1's HTML-attribute grammar speaking.
    #[case(Some("bad_feature_name=(self)"), false)]
    #[case(Some("a.b=(self)"), false)]
    #[case(Some("*=(self)"), false)]
    // Uppercase cannot appear in an SF key, and the Dictionary fails to parse.
    #[case(Some("Geolocation=(self)"), true)]
    #[case(Some("geoLocation=(self)"), true)]
    // A bare key parses -- it is the Boolean true -- so the field survives and
    // this one directive does not.
    #[case(Some("geolocation"), true)]
    #[case(Some("geolocation=(self);report-to=\"endpoint\""), true)]
    #[case(Some("geolocation=?1"), true)]
    #[case(Some(":byte:="), true)]
    #[case(None, false)]
    fn check_permissions_policy_cases(
        #[case] hdr: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(v) = hdr {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("permissions-policy", v)]);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for {:?}: got none", hdr);
        } else {
            assert!(
                v.is_none(),
                "did not expect violation for {:?}: got {:?}",
                hdr,
                v
            );
        }
        Ok(())
    }

    /// A String in an allowlist's Inner List is kept only if it holds a
    /// scheme-source or a host-source; one that does not is dropped as a
    /// Token is, and an origin written with its path's `/` is kept.
    #[rstest]
    #[case("fullscreen=(\"\")", true)]
    #[case("fullscreen=(\"*://example.com\")", true)]
    #[case("fullscreen=(\"https://foo.*.example.com\")", true)]
    #[case("fullscreen=(\"https://*.*.example.com\")", true)]
    #[case("fullscreen=(self \"data:///bad-origin\")", true)]
    #[case(
        "fullscreen=(\"https://example.net/\" \"https://example.org/\")",
        false
    )]
    #[case("fullscreen=(\"https://*.example.com\")", false)]
    #[case("fullscreen=(\"https:\")", false)]
    #[case("payment=(self \"badorigin\")", false)]
    fn a_string_no_source_expression_derives_is_dropped(#[case] hdr: &str, #[case] dropped: bool) {
        let ids = ids_for(hdr);
        assert_eq!(
            ids.contains(&"permissions_policy_allowlist_item_ignored"),
            dropped,
            "{hdr}: {ids:?}"
        );
    }

    /// A String standing as the whole allowlist is held to what it holds as
    /// one inside a list is, and one holding no permissions-source-expression
    /// costs the member, as a Token other than `self` and `*` does there.
    #[rstest]
    #[case("geolocation=\"\"", true)]
    #[case("geolocation=\"data:///bad-origin\"", true)]
    #[case("fullscreen=\"https://foo.*.example.com\"", true)]
    #[case("geolocation=\"https://example.com\"", false)]
    #[case("fullscreen=\"https://*.example.com\"", false)]
    #[case("payment=\"https://example.net/\"", false)]
    fn a_top_level_string_no_source_expression_derives_costs_the_member(
        #[case] hdr: &str,
        #[case] ignored: bool,
    ) {
        let ids = ids_for(hdr);
        assert_eq!(
            ids.contains(&"permissions_policy_allowlist_invalid"),
            ignored,
            "{hdr}: {ids:?}"
        );
        assert!(
            !ids.contains(&"permissions_policy_allowlist_item_ignored"),
            "{hdr}: {ids:?}"
        );
    }

    /// A `report-to` that is not a Token costs the reports and not the policy,
    /// and the sentence says that rather than the other two scopes' preamble:
    /// a sender reading "will not be enforced" would go looking for a broken
    /// allowlist that is applied exactly as written.
    #[rstest]
    #[case("geolocation=(self);report-to=\"endpoint\"", true)]
    #[case("geolocation=(self);report-to", true)]
    #[case("geolocation=SELF", false)]
    fn the_sentence_names_what_the_value_costs(
        #[case] hdr: &str,
        #[case] enforced: bool,
    ) -> anyhow::Result<()> {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("permissions-policy", hdr)]);
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert_eq!(
            found
                .message
                .contains("will be enforced as written, and will not report"),
            enforced,
            "{found:?}"
        );
        assert_eq!(
            found.message.contains("will not be enforced as written"),
            !enforced,
            "{found:?}"
        );
        Ok(())
    }

    /// The policy is a Document's, so on a subresource's answer nothing is
    /// enforced or applied: each finding keeps what the value does and says
    /// no browser reads the header there.
    #[rstest]
    #[case("geolocation=(self);report-to=\"endpoint\"", Some("image"), true)]
    #[case("geolocation=SELF", Some("script"), true)]
    #[case("geolocation=(self);report-to=\"endpoint\"", Some("document"), false)]
    #[case("geolocation=(self);report-to=\"endpoint\"", Some("iframe"), false)]
    #[case("geolocation=SELF", None, false)]
    fn a_subresource_answer_enforces_nothing(
        #[case] hdr: &str,
        #[case] dest: Option<&str>,
        #[case] unread: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("permissions-policy", hdr)],
        );
        if let Some(dest) = dest {
            tx.request
                .headers
                .insert("sec-fetch-dest", dest.parse().unwrap());
        }
        let found = crate::test_helpers::run_rule(
            &PermissionsPolicyDirectivesValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "permissions_policy_directives_valid",
            ]),
        )
        .expect("a finding");
        assert_eq!(
            found.message.contains("no browser reads the header here"),
            unread,
            "{}",
            found.message
        );
        assert_eq!(
            found.message.contains("enforced") || found.message.contains("applied"),
            !unread,
            "{}",
            found.message
        );
    }

    /// The octet is named, and where it sits: every value holding one draws
    /// this entry, and "a byte outside ASCII" alone told an operator neither.
    #[rstest]
    #[case(b"\xff", "0xFF, its first octet")]
    #[case(
        b"camera=(self \"https://b\xc3\xbccher.example\")",
        "0xC3 after 'camera=(self \"https://b'"
    )]
    fn a_non_ascii_byte_is_named_where_it_sits(
        #[case] raw: &[u8],
        #[case] named: &str,
    ) -> anyhow::Result<()> {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "permissions-policy",
            hyper::header::HeaderValue::from_bytes(raw)?,
        );
        tx.response.as_mut().unwrap().headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a non-ASCII byte fails the field");
        assert_eq!(v.violation, "structured_field_character_forbidden");
        assert!(v.message.contains(named), "{}", v.message);
        Ok(())
    }

    #[test]
    fn message_and_id() {
        let rule = PermissionsPolicyDirectivesValid;
        assert_eq!(rule.id(), "permissions_policy_directives_valid");
        assert!(rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "permissions_policy_directives_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    fn control_characters_are_rejected() {
        // hyper rejects control characters in header values; test validator directly instead
        let res = findings_for("geo=\u{0001}");
        assert_eq!(res.len(), 1, "{res:?}");
        assert!(res[0].contains("control characters"), "{}", res[0]);
    }

    #[test]
    fn empty_directive_is_reported() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            ",geolocation=(self)",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("empty directive"));
    }

    #[test]
    fn empty_value_is_reported() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("permissions-policy", "geolocation=")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("has empty value"));
    }

    #[test]
    fn numeric_values_are_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=1",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("numeric value"));
    }

    #[test]
    fn unterminated_inner_list_is_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("unterminated inner list"));
    }

    /// Space against a parenthesis, in both directions, and a run of it.
    ///
    /// § 4.2.1.2 discards leading SP at the top of every iteration, *before* it
    /// asks whether the list has ended, so none of these is distinguishable
    /// from `(self)` to a parser. Each was reported as an empty Inner List
    /// member -- a finding whose own message said every directive in the field
    /// was discarded -- because this rule split the contents on SP itself and
    /// read the empty part the splitter leaves at an edge as a member. The
    /// splitter is right about what it was asked; the reading of its answer was
    /// the defect.
    // cite(RFC 9651 § 4.2.1.2): "Discard any leading SP characters from input_string."
    #[rstest]
    #[case("geolocation=(self )")]
    #[case("geolocation=( self)")]
    #[case("geolocation=( self )")]
    #[case("geolocation=(self  )")]
    #[case("geolocation=(self \"https://a.example\" )")]
    fn space_against_a_parenthesis_is_the_same_inner_list(#[case] value: &str) {
        assert_eq!(ids_for(value), Vec::<&str>::new(), "{value}");
    }

    /// The "=" that separates a member's key from its value is the one in the
    /// head. Every row below has its first "=" inside a *parameter*, and reading
    /// that one made the parameter's value stand in for a member value the
    /// member does not have: § 4.2.2 reads a bare key as the Boolean true, which
    /// § 5.2 drops. `geolocation;report-to="x"` was silent outright, the two
    /// numeric rows named a value the member never carried, and the last row put
    /// `geolocation;p` in a finding as though that were a feature name.
    // cite(RFC 9651 § 4.2.2): "Let this_key be the result of running Parsing a Key (Section 4.2.3.3) with input_string."
    #[rstest]
    #[case("geolocation")]
    #[case("geolocation;report-to=\"x\"")]
    #[case("geolocation;q=1")]
    #[case("geolocation;p")]
    fn a_parameters_equals_is_not_the_members(#[case] value: &str) {
        assert_eq!(
            ids_for(value),
            vec!["permissions_policy_allowlist_invalid"],
            "{value}"
        );
        let message = findings_for(value).remove(0);
        assert!(
            message.contains("member 'geolocation' has no value"),
            "the finding is about the member, and names it: {message}"
        );
    }

    /// § 4.2 parses the key, then the value, then the parameters, and a failure
    /// at any of the three discards the entire field; § 4.2.2's duplicate
    /// resolution and § 5.2's question about the allowlist arise only once all
    /// three have parsed. Each row here has a parse failure *and* something
    /// § 5.2 or § 4.2.2 would say, and the parse failure is the finding: telling
    /// an operator that one directive is ignored, where in truth nothing in the
    /// header is enforced, is the wrong scope and the wrong advice.
    // cite(RFC 9651 § 4.2): "If parsing fails, either the entire field value MUST be ignored (i.e., treated as if the field were not present in the section), or alternatively the complete HTTP message MUST be treated as malformed."
    #[rstest]
    // an unenforceable allowlist beside an uppercase parameter key
    #[case("geolocation=SELF;Q=1", "structured_field_key_malformed")]
    // a repeated key beside an inner-list member that does not derive
    #[case(
        "geolocation=(), geolocation=(1abc)",
        "structured_field_value_malformed"
    )]
    // a bare member beside an uppercase parameter key
    #[case("geolocation;Q=1", "structured_field_key_malformed")]
    fn a_parse_failure_outranks_an_ignored_directive(#[case] value: &str, #[case] expected: &str) {
        assert_eq!(
            ids_for(value),
            vec![expected],
            "{value}: {:?}",
            findings_for(value)
        );
    }

    /// The other direction of the same reading, and the half a permissive walk
    /// could not see. `1abc` is an Integer followed by characters that are
    /// neither SP nor ")", which fails parsing outright -- so the whole field
    /// goes, and the entry is the one naming a value that does not derive.
    ///
    /// The item that *does* derive and is not an allowlist entry is the other
    /// finding: § 5.2 has the processing steps ignore it while the Member
    /// Value stands, so `(self 42)` is enforced as `(self)`, and the `42` is
    /// reported at `info`.
    // cite(RFC 9651 § 4.2.1.2): "If the first character of input_string is not SP or ")", fail parsing."
    #[rstest]
    #[case("geolocation=(1abc)", Some("structured_field_value_malformed"))]
    #[case("geolocation=(a\"b)", Some("structured_field_value_malformed"))]
    #[case(
        "geolocation=(self 42)",
        Some("permissions_policy_allowlist_item_ignored")
    )]
    #[case(
        "geolocation=(self @1659578233)",
        Some("permissions_policy_allowlist_item_ignored")
    )]
    #[case(
        "geolocation=(self :YWJj:)",
        Some("permissions_policy_allowlist_item_ignored")
    )]
    #[case("geolocation=(self \"https://a.example\" *)", None)]
    fn an_inner_list_member_is_asked_whether_it_derives(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(
            ids_for(value),
            expected.into_iter().collect::<Vec<_>>(),
            "{value}: {:?}",
            findings_for(value)
        );
    }

    #[test]
    fn invalid_quoted_string_is_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=\"abc",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("invalid quoted-string"));
    }

    #[test]
    fn invalid_token_like_is_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=1abc",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("is not an allowlist"));
    }

    #[test]
    fn empty_parameter_is_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self);",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("empty parameter"));
    }

    #[test]
    fn invalid_bare_parameter_is_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self);123",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("invalid bare parameter"));
    }

    #[test]
    fn invalid_parameter_value_is_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self);foo=!",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("invalid parameter 'foo'"));
    }

    #[rstest]
    #[case("geolocation=(self);h=:YWJj:")]
    #[case("geolocation=(self);on=?1")]
    #[case("geolocation=(self);since=@1659578233")]
    #[case("geolocation=(self);label=%\"caf%c3%a9\"")]
    fn any_bare_item_is_a_parameter_value(#[case] value: &str) {
        let v = findings_for(value);
        assert!(v.is_empty(), "unexpected finding for {:?}: {:?}", value, v);
    }

    /// Which entry answers for each shape, spelled out — the ten this rule
    /// declares split eight/two between the Dictionary it is written as and
    /// the two things § 5.2 says about a Dictionary that parsed.
    #[rstest]
    #[case("Geolocation=(self)", "structured_field_key_malformed")]
    #[case("geolocation=(self),,camera=()", "structured_field_member_empty")]
    #[case("geolocation=(self);;camera=()", "structured_field_member_empty")]
    #[case("geolocation=", "structured_field_value_empty")]
    #[case("geolocation=(self", "structured_field_inner_list_malformed")]
    #[case("geolocation=\"unterminated", "structured_field_value_malformed")]
    #[case("geolocation=(self);label=)))", "structured_field_value_malformed")]
    #[case("geolocation=(self);report-to=)))", "structured_field_value_malformed")]
    #[case(
        "geolocation=(self), geolocation=()",
        "structured_field_key_duplicated"
    )]
    #[case("geolocation=SELF", "permissions_policy_allowlist_invalid")]
    #[case("geolocation", "permissions_policy_allowlist_invalid")]
    #[case("geolocation=?1", "permissions_policy_allowlist_invalid")]
    #[case(
        "geolocation=(self);report-to=\"endpoint\"",
        "permissions_policy_report_to_malformed"
    )]
    fn each_shape_names_the_entry_that_answers_it(#[case] value: &str, #[case] id: &str) {
        assert_eq!(ids_for(value), vec![id], "for {value:?}");
    }

    #[rstest]
    fn an_uppercase_parameter_key_is_not_report_to() {
        // A key cannot hold an uppercase letter, so this is a parse failure
        // rather than a misspelled `report-to` whose value needs checking.
        let v = findings_for("geolocation=(self);Report-To=endpoint");
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].contains("invalid parameter 'Report-To'"), "{}", v[0]);
    }

    #[test]
    fn report_to_token_is_ok() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self);report-to=endpoint",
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
    fn feature_part_params_ignored() {
        // a semicolon before the '=' with its own '=' makes the member malformed and should be rejected
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation;meta=1=(self)",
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
    fn decimal_number_value_is_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=1.2",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("numeric value"));
    }

    #[test]
    fn byte_sequence_is_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=:YWJj:",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("byte-sequence"));
    }

    #[test]
    fn param_with_number_value_is_ok() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self);foo=1",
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
    fn bare_param_is_ok() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self);foo",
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
    fn param_with_quoted_value_is_ok() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self);foo=\"bar\"",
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
    fn a_bare_token_that_is_not_star_or_self_is_not_an_allowlist() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=feat:sub/1.2-_",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        // A well-formed Token, and § 5.2's list of Member Values does not
        // include one. A browser drops the directive; this asserted it was fine.
        assert!(v.is_some_and(|v| v.message.contains("is not an allowlist")));
    }

    #[test]
    fn star_param_name_is_ok() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self);*=1",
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
    fn invalid_param_name_uppercase_is_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self);Foo=1",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("invalid parameter 'Foo'"));
    }

    /// An SF key must begin with lowercase alpha or `*`, so a leading digit is
    /// not a valid member name. This asserted the opposite -- `ALPHA / DIGIT`
    /// is § 5.1's HTML-attribute production, not the header's.
    #[test]
    fn feature_starting_with_digit_is_rejected() {
        let rule = PermissionsPolicyDirectivesValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "1feature=(self)",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn empty_header_value_is_violation() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("permissions-policy", "")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("Permissions-Policy is empty"));
    }

    /// A repeated key is not an error and not a parse failure -- the parser
    /// keeps the last and the earlier directive stops existing. Invisible
    /// without being told, since the header still reads as saying both.
    #[rstest]
    #[case("geolocation=*, geolocation=()")]
    #[case("camera=(), geolocation=*, camera=(self)")]
    fn a_repeated_feature_loses_its_earlier_allowlist(#[case] value: &str) {
        let rule = PermissionsPolicyDirectivesValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("permissions-policy", value)]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            v.is_some_and(|v| v.message.contains("is given more than once")),
            "{value:?}"
        );
    }

    fn judge_all(value: &str) -> Vec<Violation> {
        let rule = PermissionsPolicyDirectivesValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("permissions-policy", value)]);
        crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// A member that parses and is then ignored costs one directive, and § 5.2
    /// leaves the rest of the policy enforced -- so every such member is its own
    /// finding. Three here: a Boolean value, a Token that is not one § 5.2 names,
    /// and a feature given twice. Only the first used to be reported.
    #[test]
    fn each_unenforceable_directive_is_its_own_finding() {
        let all = judge_all("geolocation=?1, camera=SELF, fullscreen=*, fullscreen=(self)");
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(all[0].message.contains("geolocation"), "{}", all[0].message);
        assert!(all[1].message.contains("camera"), "{}", all[1].message);
        assert!(
            all[2].message.contains("fullscreen") && all[2].message.contains("more than once"),
            "{}",
            all[2].message
        );
    }

    /// A parse failure is one finding and the only one: § 4.2 discards the whole
    /// field, so there are no surviving directives left to describe -- the
    /// `camera=?1` beside it is not separately unenforceable, it is gone with
    /// everything else.
    #[test]
    fn a_parse_failure_is_the_only_finding() {
        let all = judge_all("Geolocation=(self), camera=?1");
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(
            all[0].message.contains("invalid feature identifier"),
            "{}",
            all[0].message
        );
    }

    /// A bare key is not malformed and this rule used to say it was: § 4.2.2
    /// reads it as the Boolean true, which parses. So the field survives, the
    /// directive does not, and the scan carries on to the next member.
    #[test]
    fn a_bare_key_costs_its_own_directive_only() {
        let all = judge_all("geolocation, camera=?1");
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(
            all[0].message.contains("the Boolean true"),
            "{}",
            all[0].message
        );
        assert!(all[1].message.contains("camera"), "{}", all[1].message);
    }

    /// Field lines are joined before parsing, as § 4.2 requires, so a Dictionary
    /// spread across lines is one Dictionary -- including for the duplicate
    /// check, which per-line validation could never have seen.
    #[test]
    fn field_lines_are_joined_before_parsing() {
        use hyper::header::HeaderValue;
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        let mut ok = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.append(
            "permissions-policy",
            HeaderValue::from_static("geolocation=*"),
        );
        hm.append("permissions-policy", HeaderValue::from_static("camera=()"));
        ok.response.as_mut().unwrap().headers = hm;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &ok,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg
        )
        .is_none());

        let mut dup = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.append(
            "permissions-policy",
            HeaderValue::from_static("geolocation=*"),
        );
        hm.append(
            "permissions-policy",
            HeaderValue::from_static("geolocation=()"),
        );
        dup.response.as_mut().unwrap().headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &dup,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v.is_some_and(|v| v.message.contains("is given more than once")),
            "a member repeated across lines is still a repeat"
        );
    }

    #[test]
    fn param_name_with_dot_underscore_star_is_ok() {
        let rule = PermissionsPolicyDirectivesValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "permissions_policy_directives_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "permissions-policy",
            "geolocation=(self);a.b_c*=1",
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
    fn quoted_string_with_control_char_is_rejected() {
        // hyper rejects control characters in header values; test validator directly instead
        let res = findings_for("geolocation=\"a\u{0001}\"");
        assert_eq!(res.len(), 1, "{res:?}");
        // top-level control character check runs first
        assert!(res[0].contains("control characters"), "{}", res[0]);
    }
}
