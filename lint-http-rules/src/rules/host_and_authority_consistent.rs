// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::trim_ows;
use crate::helpers::shown::shown_in_finding;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};

pub struct HostAndAuthorityConsistent;

/// How a `Host` field value and an `:authority` compare — in three answers,
/// because the two documents that state this requirement define the comparison
/// differently and the middle answer is the one they disagree about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Comparison {
    /// The same octets.
    Same,
    /// Different as written, and one authority once each side is put in the
    /// normal form scheme-based normalization gives it.
    NormalizationApart,
    /// Different authorities under any normalization this rule performs.
    Different,
}

impl HostAndAuthorityConsistent {
    /// Compare the two values as written, and say separately when they are one
    /// authority under the normalization above.
    ///
    /// The exact comparison first is not an optimisation: it is the answer
    /// RFC 9114 asks for, and the caller decides per version whether the middle
    /// answer is a finding.
    fn compare(authority: &str, host: &str, scheme: Option<&str>) -> Comparison {
        if authority == host {
            return Comparison::Same;
        }

        if crate::helpers::authority::normal_form(authority, scheme)
            == crate::helpers::authority::normal_form(host, scheme)
        {
            return Comparison::NormalizationApart;
        }

        Comparison::Different
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
use crate::violations::authority::{
    AUTHORITY_CONFLICTING, AUTHORITY_VALUE_CONFLICTING, RFC_9113_8_3_1, RFC_9114_4_3_1,
};
use crate::violations::host::{HOST_CONFLICTING, HOST_VALUE_CONFLICTING, RFC_9112_3_2};
use crate::violations::ViolationDef;

/// Four. The second exists because the two documents do not define the
/// comparison the same way: one pair of values is conforming over HTTP/2 and
/// refused over HTTP/3, and an operator on one version silences a thing the
/// other cannot. The third and fourth are HTTP/1.1's own statement of the
/// disagreement and of the spelling difference, under its own document, as
/// each version's `Host` entries are.
static DECLARED: &[&ViolationDef] = &[
    &AUTHORITY_CONFLICTING,
    &AUTHORITY_VALUE_CONFLICTING,
    &HOST_CONFLICTING,
    &HOST_VALUE_CONFLICTING,
];
const RFC_9110_4_2_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("4.2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.3",
    note: "What scheme-based normalization involves for an \"http\" or \"https\" URI — the default port, the case of the host, the percent-encoded unreserved character, and the sentence that keeps every other component case-sensitive",
};
const RFC_3986_6_2_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("6.2.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.2.1",
    note: "Case normalization — including the hexadecimal digits of a percent-encoding triplet, which is why a triplet that stays encoded is still put in one form",
};
const RFC_3986_6_2_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("6.2.2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.2.2",
    note:
        "Percent-encoding normalization — decode any triplet standing for an unreserved character",
};
const RFC_3986_6_2_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("6.2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.3",
    note: "Scheme-based normalization, and the sentence that keeps an empty delimiter where no scheme licenses removing it — which is why nothing is elided from an authority-form target",
};
const RFC_9110_4_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("4.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1",
    note: "The default port for an \"http\" URI is 80 — one of the two numbers scheme-based normalization needs, and the reason the scheme is read from the recorded target rather than assumed",
};
const RFC_9110_4_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("4.2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2",
    note: "The default port for an \"https\" URI is 443",
};
const RFC_9110_7_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("7.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-7.2",
    note: "In HTTP/2 and HTTP/3 the `Host` field is supplanted by `:authority`, which is the authority those versions carry beside it",
};
const RFC_9112_3_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("3.2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2",
    note: "An absolute-form target's authority is the one every recipient uses, ignoring `Host` -- which is what makes a `Host` that names another one a request routed by whichever of the two a component reads",
};

impl RuleMeta for HostAndAuthorityConsistent {
    fn id(&self) -> &'static str {
        "host_and_authority_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Host and :authority Consistency")
    }

    fn description(&self) -> &'static str {
        "Reports a request whose `Host` header field names another authority than the one its target carries: the `:authority` pseudo-header field of an HTTP/2 or HTTP/3 request, and the absolute-form request-target of an HTTP/1.1 one.\n\n**Over HTTP/1.1 the requirement is RFC 9112 §3.2's**: \"If the target URI includes an authority component, then a client MUST send a field value for Host that is identical to that authority component, excluding any userinfo subcomponent and its \\\"@\\\" delimiter\". An absolute-form target is the target URI (§3.3), and every recipient takes the authority from it and ignores `Host` (§3.2.2) — so a component that reads only `Host` serves the request from a site the client did not name, the same disagreement the later versions forbid. The finding is `host_conflicting`. An absolute-form target is compared, and so is a CONNECT's authority-form one; an origin-form target has no authority of its own. A CONNECT's request-target always carries a port, which RFC 9112 §3.2.3 has the client add when the target URI elides the scheme's default, so a `Host` that is the target without `:80` or `:443` is the target URI's authority itself — RFC 9110 §9.3.6's own example is `CONNECT server.example.com:80` with `Host: server.example.com` — and any other difference is reported as for an absolute-form target: a `Host` naming the proxy rather than the tunnel's destination, or another port. A `Host` that scheme-based normalization makes the target's is not that error: nothing is misrouted by a spelling. It is reported as `host_value_conflicting`, a `warn`, because \"identical\" names no normalization, as the HTTP/3 entry below does for \"the same value\".\n\n**Over HTTP/2 and HTTP/3 two documents state this requirement, and neither is a copy of the other.** RFC 9113 §8.3.1: \"Clients MUST NOT generate a request with a Host header field that differs from the \\\":authority\\\" pseudo-header field.\" — followed by what such a message costs: \"A server SHOULD treat a request as malformed if it contains a Host header field that identifies an entity that differs from the entity in the \\\":authority\\\" pseudo-header field.\" RFC 9114 §4.3.1 puts it as a property of the request: \"If both fields are present, they MUST contain the same value.\" A mismatch is a routing disagreement inside one message — whichever field a recipient trusts decides which resource it serves, which is why this shape turns up in request-smuggling and cache-poisoning reports. Each finding is worded from the document that governs the version it was found on.\n\n**The two versions do not define the comparison the same way, and this rule does not harmonise them.** RFC 9113 continues: \"The values of fields need to be normalized to compare them (see Section 6.2 of [RFC3986]). An origin server can apply any normalization method, whereas other servers MUST perform scheme-based normalization (see Section 6.2.3 of [RFC3986]) of the two fields.\" RFC 9114 asks for the same value and names no normalization — the word appears nowhere in that document. So over **HTTP/2** two values that normalization makes one authority are the same value and are not reported, while over **HTTP/3** they are reported, with the finding printing the normal form both share and saying which sentence decided it. A difference no normalization removes is reported on both.\n\n**What scheme-based normalization is here.** RFC 9110 §4.2.3 is where the steps for an \"http\" or \"https\" URI are written down, and this rule performs the three that can apply to an authority: a port equal to the scheme's default is omitted, the host is compared without regard to case, and a percent-encoded octet standing for an unreserved character is decoded (\"Characters other than those in the 'reserved' set are equivalent to their percent-encoded octets\"). The fourth step is about a path component, which an authority does not have. So over HTTP/2 `example.com:443` and `example.com` on an `https` request are one authority, and so are `Example.COM` and `example.com`, and `exam%70le.com` and `example.com`.\n\n**A userinfo is no part of what either field names.** RFC 9110 §7.2 has `Host` repeat the target's authority \"excluding any userinfo subcomponent\", and that holds in every version, so both are compared without one. A `Host` carrying a userinfo is `host_userinfo_forbidden`'s finding, for that value, and is not reported a second time as a disagreement. An `:authority` may carry one where both later versions allow it, under a scheme other than \"http\" and \"https\", and the `Host` that matches it is the authority without it. Where a userinfo does appear under `http` or `https`, `http2_pseudo_headers_valid` reports it; the HTTP/3 pseudo-header rule does not check it today.\n\n**An empty `Host` beside an `:authority`** is a difference like any other and is reported on both versions. RFC 9114 §4.3.1 also states it outright — \"If these fields are present, they MUST NOT be empty\" — though that sentence's antecedent is a request whose `:scheme` identifies a scheme with a mandatory authority component, which a CONNECT does not send.\n\n**Not reported, because the two fields are not both there.** A request whose target carries no authority is nothing to compare against, and whether it should have carried one is a question about the pseudo-header itself — `http2_pseudo_headers_valid` and `http3_pseudo_headers_valid` own it. A request with no `Host` field is the other half of §4.3.1's either-or and is `host_header`'s question. A request with **two** `Host` field lines names no single authority: `Host` is not a list field, so RFC 9110 §5.3 forbids the repetition and `host_header` reports the message.\n\n**Not reported: an asterisk-form OPTIONS.** The capture records the target as the string form of a URI rebuilt from the pseudo-headers, and a `:path` of `*` leaves no delimiter before it — `https://example.com*` is what both an `OPTIONS *` for `example.com` and an origin whose name ends in `*` come back as, since `*` is a `sub-delims` character a `reg-name` admits. An `OPTIONS` whose recorded authority ends in `*` is therefore left alone rather than reported for a difference the capture invented.\n\n**Not reported: whether either value is a well-formed authority.** `Host = uri-host [ \":\" port ]` is `host_header`'s check, and the `:authority`'s shape — its userinfo, and the port a CONNECT must name — belongs to the pseudo-header rule for each version. This rule asks only whether the two agree, so two values that are equally malformed agree and are silent here.\n\n**Scope and version.** HTTP/1.1 and later minor versions, where the target is in absolute-form or is a CONNECT's authority-form, and HTTP/2 and HTTP/3, which have an `:authority` (RFC 9110 §7.2). HTTP/1.0 predates both requirements.\n\n**Where the values come from, and what that costs on HTTP/3.** A capture records the request target as the URI these versions reassemble. Over HTTP/2 the authority in it is the `:authority` and nothing else — the library this proxy uses builds it from that pseudo-header alone and never reads `Host`. **Over HTTP/3 it is not**: that library takes the authority from the `Host` field when both are present, and rejects the request at the transport when the two differ as strings. So no HTTP/3 mismatch this proxy captured itself can reach this rule, and its HTTP/3 findings are for captures written by other tools and read back through `lint-captures` — while the same transport's byte comparison is itself a reading of RFC 9114's \"same value\" that agrees with this rule's. The `Host` field is read as octets rather than through a UTF-8 decode, so a value carrying `obs-text` is compared rather than skipped."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9113_8_3_1,
            RFC_9114_4_3_1,
            RFC_9110_4_2_3,
            RFC_3986_6_2_2_1,
            RFC_3986_6_2_2_2,
            RFC_3986_6_2_3,
            RFC_9110_4_2_1,
            RFC_9110_4_2_2,
            RFC_9110_7_2,
            RFC_9112_3_2,
            RFC_9112_3_2_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// A request-only check: both sentences are about what a request carries,
    /// and the HTTP/2 one names the party. The rule measures a request whether
    /// or not a response was ever captured.
    ///
    /// cite(RFC 9113 § 8.3.1): "Clients MUST NOT generate a request with a Host header field that differs from the ":authority" pseudo-header field."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("The two fields carry one authority"),
                snippet: ":method: GET\n:scheme: https\n:authority: example.com\n:path: /resource\nhost: example.com",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "HTTP/2 only — the values are compared normalized, and scheme-based normalization elides an \"https\" default port",
                ),
                snippet: ":method: GET\n:scheme: https\n:authority: example.com:443\n:path: /resource\nhost: example.com",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "HTTP/2 only — the host is compared without regard to case, and a triplet standing for an unreserved character is decoded",
                ),
                snippet: ":method: GET\n:scheme: https\n:authority: Example.COM\n:path: /resource\nhost: exam%70le.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "HTTP/3 only — the same default port, where the document asks for the same value and names no normalization",
                ),
                snippet: ":method: GET\n:scheme: https\n:authority: example.com:443\n:path: /resource\nhost: example.com",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("HTTP/1.1: RFC 9110 § 9.3.6's CONNECT, whose Host is the target URI's authority with the default port elided"),
                snippet: "CONNECT server.example.com:80 HTTP/1.1\nHost: server.example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("HTTP/1.1: a CONNECT whose Host names another authority than the tunnel's destination"),
                snippet: "CONNECT localhost:8443 HTTP/1.1\nHost: 127.0.0.1:3128",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("A CONNECT's authority-form target, matched exactly"),
                snippet: ":method: CONNECT\n:authority: example.com:443\nhost: example.com:443",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Two authorities in one request — the routing disagreement"),
                snippet: ":method: GET\n:scheme: https\n:authority: example.com\n:path: /resource\nhost: other.example",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A port neither scheme defaults to is part of the authority"),
                snippet: ":method: GET\n:scheme: https\n:authority: example.com:8080\n:path: /resource\nhost: example.com:9090",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Both fields present, one of them naming no authority"),
                snippet: ":method: GET\n:scheme: https\n:authority: example.com\n:path: /resource\nhost:",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("HTTP/1.1: an absolute-form target, repeated in Host without its userinfo"),
                snippet: "GET http://user@example.com/resource HTTP/1.1\nHost: example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("HTTP/1.1: an absolute-form target and a Host naming another authority"),
                snippet: "GET http://example.com/resource HTTP/1.1\nHost: other.example",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("HTTP/1.1: one authority in two spellings, where § 3.2 asks for an identical Host"),
                snippet: "GET http://example.com:80/resource HTTP/1.1\nHost: example.com",
            },
        ]
    }
}

impl Rule for HostAndAuthorityConsistent {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // Two fields can only disagree where both exist. HTTP/2 and HTTP/3
            // carry an `:authority`; an HTTP/1.1 request carries an authority
            // beside its `Host` only when its target is in absolute-form, which
            // is then the target URI itself, and § 3.2 holds the field to it.
            // The sentence about what a recipient does with that pair --
            // ignore the field -- was read here as excusing the sender, and it
            // is the reason the pair matters: whichever of the two a component
            // reads decides where the request goes.
            //
            // The scheme is what marks an absolute-form target, and it decides
            // which port normalization elides. A CONNECT's authority-form target
            // carries none, which is why this is an `Option` rather than a
            // default. Its target is still the target URI's authority, and
            // § 3.2 holds `Host` to it, less the default port § 3.2.3 has the
            // request-target add (below).
            //
            // A version deriving from no production names no syntax --
            // `http_version_syntax`'s finding rather than a third answer here.
            //
            // cite(RFC 9110 § 7.2): "In HTTP/2 [HTTP/2] and HTTP/3 [HTTP/3], the Host header field is, in some cases, supplanted by the ":authority" pseudo-header field of a request's control data."
            // cite(RFC 9112 § 3.3): "The target URI is the request-target when the request-target is in absolute-form."
            // cite(RFC 9112 § 3.2): "If the target URI includes an authority component, then a client MUST send a field value for Host that is identical to that authority component, excluding any userinfo subcomponent and its "@" delimiter (Section 4.2 of [HTTP])."
            // cite(RFC 9112 § 3.2.2): "When an origin server receives a request with an absolute-form of request-target, the origin server MUST ignore the received Host header field (if any) and instead use the host information of the request-target."
            let parsed = crate::http_version::parse(&tx.request.version).ok()?;
            let scheme = crate::helpers::scheme::scheme_authority_marker(&tx.request.uri)
                .map(|marker| &tx.request.uri[..marker]);
            // The method token is case-sensitive, so only `CONNECT` sends an
            // authority-form target.
            let connect = tx.request.method == "CONNECT";
            let version = match parsed.major {
                2 | 3 => parsed.major,
                1 if parsed.minor >= 1 && (scheme.is_some() || connect) => 1,
                _ => return None,
            };

            // The capture keeps the authority of the request's target URI, which is
            // where the cited sentence says `:authority` came from. **What the two
            // transports put there is not the same thing, and `description()` says
            // so**: over HTTP/2 the recorded authority is the pseudo-header's value
            // and nothing else, while the HTTP/3 library builds the target from the
            // `Host` field when both are present and refuses the request outright
            // when the two differ — so on that version a mismatch this proxy
            // recorded itself cannot exist, and the finding is for captures written
            // elsewhere and read back.
            //
            // A target with no authority is nothing to compare against; whether a
            // request should have carried one is the two pseudo-header rules'
            // question rather than this one's.
            //
            // cite(RFC 9113 § 8.3.1): "The ":authority" pseudo-header field conveys the authority portion (Section 3.2 of [RFC3986]) of the target URI (Section 7.1 of [HTTP])."
            let authority = crate::helpers::request_target::extract_authority_from_request_target(
                &tx.request.uri,
            )?;
            // § 7.2 excludes the target's userinfo from what `Host` must repeat,
            // in every version. The later versions forbid a userinfo in
            // `:authority` for the two schemes they are used with and allow one
            // under another scheme, where the `Host` that matches it is the
            // authority without it. Carried through as written, a correct
            // `Host` beside `foo://user@example.com` drew this entry.
            let authority = crate::helpers::authority::split_userinfo(&authority)
                .1
                .to_string();

            // An asterisk-form OPTIONS is unreadable here, and the tell is that `*`
            // is a legal `sub-delim` — so `example.com*` is a `reg-name` and the
            // shared extractor is right not to stop at it. The target is recorded as
            // the string form of a URI rebuilt from the pseudo-headers, and a
            // `:path` of `*` leaves no delimiter between the authority and the path:
            // `https://example.com*` is what both an `OPTIONS *` for that authority
            // and an origin whose name ends in `*` come back as. Measuring it
            // reported the conforming request.
            //
            // The method is matched exactly, because the method token is
            // case-sensitive: a lowercase `options` is a method nothing defines and
            // its request-target is not the asterisk form.
            //
            // cite(RFC 9113 § 8.3.1): "A request in asterisk form (for OPTIONS) includes the value '*' for the ":path" pseudo-header field."
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            // cite(RFC 3986 § 3.2.2, label: reg-name): "reg-name    = *( unreserved / pct-encoded / sub-delims )"
            // cite(RFC 3986 § 2.2, label: sub-delims): "sub-delims  = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "=""
            if tx.request.method == "OPTIONS" && authority.ends_with('*') {
                return None;
            }

            // `Host` is not a list field, so two field lines of it are not one value
            // and there is no way to pick the one the sender meant: the message is
            // `host_header`'s finding, and an authority that is unknown is a
            // different thing from one that disagrees. No line at all is the other
            // half of § 4.3.1's either-or, and equally nothing to compare.
            //
            // cite(RFC 9114 § 4.3.1): "If the :scheme pseudo-header field identifies a scheme that has a mandatory authority component (including "http" and "https"), the request MUST contain either an :authority pseudo-header field or a Host header field."
            // cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list"
            let mut host_lines = tx.request.headers.get_all("host").iter();
            let (Some(_), None) = (host_lines.next(), host_lines.next()) else {
                return None;
            };

            // Every octet of that one field line as the `char` of the same value.
            // `to_str` refuses every octet outside visible US-ASCII, and the branch
            // under it announced a value "not valid UTF-8" — a claim about an
            // encoding, where an octet at or above %x80 is `obs-text`, which no
            // `uri-host` alternative admits and which is therefore a `Host` that
            // cannot be the `:authority` this request also carried. Folding it into
            // "no Host here" dropped the comparison entirely.
            //
            // The shared reader is the one that owns the octet-per-`char` walk, and
            // calling it here is exact rather than approximate *because* of the gate
            // above: with one field line in the section there is nothing for its
            // join to join, and `Host` is not a field whose lines may be combined.
            let value = crate::helpers::headers::combined_field_value_as_written(
                &tx.request.headers,
                "host",
            )?;

            // `OWS` is SP and HTAB and nothing else, and `str::trim` is Unicode
            // whitespace: on a value read one `char` per octet, U+00A0 is the octet
            // %xA0, which is `obs-text` rather than whitespace of any kind. Trimming
            // it would turn a `Host` no production generates into one that matches.
            //
            // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace.  When a specific version of HTTP allows such whitespace to appear in a message, a field parsing implementation MUST exclude such whitespace prior to evaluating the field value."
            let host = trim_ows(&value);
            // The same sentence excludes a userinfo from `Host` itself, and a
            // `Host` carrying one is `host_header`'s `host_userinfo_forbidden`,
            // quoting it for exactly that value. The comparison is of the
            // authorities in every version, so the field's own userinfo is left
            // to that finding rather than reported a second time as a
            // disagreement, as it was over HTTP/2 and HTTP/3.
            let host = crate::helpers::authority::split_userinfo(host).1;

            // Every gate above ends the rule, and a request carrying both fields is
            // the only one this can report.
            let violation =
                |def: &'static ViolationDef, message: String| Some(ctx.report_with(def, message));

            // Both fields are present, and one of them names no authority — which
            // is a difference like any other, and is why this branch is about the
            // message rather than about the verdict.
            //
            // Over HTTP/3 there is also a sentence for exactly this, and it is
            // quoted with the sentence that supplies its antecedent, because the
            // antecedent does not always hold: the requirement is stated of a
            // request whose `:scheme` identifies a scheme with a mandatory authority
            // component, and a CONNECT sends no `:scheme` at all. On such a request
            // the finding is the difference, not the emptiness.
            //
            // cite(RFC 9114 § 4.3.1): "If the :scheme pseudo-header field identifies a scheme that has a mandatory authority component (including "http" and "https"), the request MUST contain either an :authority pseudo-header field or a Host header field."
            // cite(RFC 9114 § 4.3.1): "If these fields are present, they MUST NOT be empty."
            // What the HTTP/1.1 findings call the target.
            let authority_form = connect && scheme.is_none();
            let target_form = if authority_form {
                "CONNECT's authority-form target"
            } else {
                "absolute-form target"
            };
            if host.is_empty() {
                return match version {
                    1 => violation(&HOST_CONFLICTING, format!(
                        "The request's Host field value is empty while its {target_form} names '{}': a target that carries an authority is repeated in Host, and an empty one is what a target without one is sent with",
                        shown_in_finding(&authority)
                    )),
                    _ => violation(&AUTHORITY_CONFLICTING, format!(
                        "The request's Host field value is empty while its ':authority' is '{}': both fields are present and one of them names no authority",
                        shown_in_finding(&authority)
                    )),
                };
            }

            // A CONNECT's request-target is the target URI's host and port with
            // the scheme's default port added where the URI elided it, so a
            // `Host` that is the target less `:80` or `:443` repeats the target
            // URI's authority exactly. Which scheme the client meant is not in
            // the message, and either default is one a target URI elides.
            //
            // cite(RFC 9112 § 3.2.3): "The client obtains the host and port from the target URI's authority component, except that it sends the scheme's default port if the target URI elides the port."
            // cite(RFC 9112 § 3.3): "If the request-target is in authority-form, the target URI's authority component is the request-target."
            let connect_elided_default = version == 1
                && authority_form
                && [":80", ":443"]
                    .iter()
                    .any(|port| authority.strip_suffix(port) == Some(host));
            if connect_elided_default {
                return None;
            }

            match Self::compare(&authority, host, scheme) {
                Comparison::Same => None,

                // **The two documents do not define this comparison the same way,
                // and this is the case where they disagree.** RFC 9113 states the
                // requirement and then says the values are compared *normalized*,
                // naming scheme-based normalization as the floor for everyone except
                // an origin server. RFC 9114 asks for the same value and names no
                // normalization at all — the word appears nowhere in that document —
                // and the h3 library on this proxy's own capture path reads it that
                // way too, comparing the two as strings and refusing the request
                // when they differ. So one pair of values is conforming over one
                // version and malformed over the other, and harmonising them would
                // mean choosing which document to stop reading.
                //
                // The normal form is printed because it is the thing the two values
                // have in common, and because it names which of normalization's
                // steps the difference was: a case, a port, a percent-encoding.
                //
                // cite(RFC 9113 § 8.3.1): "The values of fields need to be normalized to compare them (see Section 6.2 of [RFC3986])."
                // cite(RFC 9113 § 8.3.1): "An origin server can apply any normalization method, whereas other servers MUST perform scheme-based normalization (see Section 6.2.3 of [RFC3986]) of the two fields."
                // cite(RFC 9114 § 4.3.1): "If both fields are present, they MUST contain the same value."
                //
                // HTTP/1.1's word is "identical", and it names no normalization
                // either, so the pair is reported there as over HTTP/3.
                // cite(RFC 9112 § 3.2): "If the target URI includes an authority component, then a client MUST send a field value for Host that is identical to that authority component, excluding any userinfo subcomponent and its "@" delimiter (Section 4.2 of [HTTP])."
                Comparison::NormalizationApart => match version {
                    1 => violation(&HOST_VALUE_CONFLICTING, format!(
                        "The {target_form} names the authority '{}' and Host is '{}': one authority only after scheme-based normalization, which puts both in the normal form '{}'. HTTP/1.1 asks for a Host identical to the target's authority and names no normalization; nothing is routed elsewhere, but a recipient comparing the two as written sees two values",
                        shown_in_finding(&authority),
                        shown_in_finding(host),
                        shown_in_finding(&crate::helpers::authority::normal_form(&authority, scheme))
                    )),
                    3 => violation(&AUTHORITY_VALUE_CONFLICTING, format!(
                        "':authority' '{}' and Host '{}' are one authority only after scheme-based normalization, which puts both in the normal form '{}'. HTTP/3 asks the two fields to contain the same value and names no normalization; the same pair over HTTP/2 is not reported, because that version's requirement is defined over normalized values",
                        shown_in_finding(&authority),
                        shown_in_finding(host),
                        shown_in_finding(&crate::helpers::authority::normal_form(&authority, scheme))
                    )),
                    _ => None,
                },

                // The requirement itself. The two documents give it different
                // voices, and the finding uses the one whose document this message
                // was written under: over HTTP/2 a client MUST NOT generate it and a
                // server SHOULD treat it as malformed; over HTTP/3 the two fields
                // MUST contain the same value and a request that omits or invalidly
                // fills a mandatory pseudo-header field is malformed. Saying either
                // in the other's message would put one document's sentences into the
                // other's mouth.
                //
                // cite(RFC 9113 § 8.3.1): "Clients MUST NOT generate a request with a Host header field that differs from the ":authority" pseudo-header field."
                // cite(RFC 9113 § 8.3.1): "A server SHOULD treat a request as malformed if it contains a Host header field that identifies an entity that differs from the entity in the ":authority" pseudo-header field."
                // cite(RFC 9114 § 4.3.1): "If both fields are present, they MUST contain the same value."
                // A CONNECT asks for a tunnel to the request-target, so the
                // recipient that disagrees with `Host` is one reading it.
                // cite(RFC 9110 § 9.3.6): "The CONNECT method requests that the recipient establish a tunnel to the destination origin server identified by the request target and, if successful, thereafter restrict its behavior to blind forwarding of data, in both directions, until the tunnel is closed."
                Comparison::Different if version == 1 && authority_form => violation(&HOST_CONFLICTING, format!(
                    "The CONNECT asks for a tunnel to '{}' and Host names '{}': a client must send a Host identical to the target URI's authority, which differs from the request-target at most by the default port the request-target adds, and the recipient tunnels to the request-target, so anything reading Host takes this tunnel for one to another authority",
                    shown_in_finding(&authority),
                    shown_in_finding(host)
                )),
                Comparison::Different if version == 1 => violation(&HOST_CONFLICTING, format!(
                    "The absolute-form target names the authority '{}' and Host names '{}': a client must send a Host identical to its target's authority, and a recipient takes the target's and ignores Host, so anything reading Host sends this request elsewhere",
                    shown_in_finding(&authority),
                    shown_in_finding(host)
                )),
                Comparison::Different => violation(&AUTHORITY_CONFLICTING, format!(
                    "':authority' '{}' and Host '{}' name different authorities: {}",
                    shown_in_finding(&authority),
                    shown_in_finding(host),
                    match version {
                        3 => "HTTP/3 asks the two fields to contain the same value, and a recipient that trusts the other one routes this request elsewhere",
                        _ => "a client must not generate a request whose Host field differs from its ':authority', and a server may treat this request as malformed",
                    }
                )),
            }
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &HostAndAuthorityConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Run the rule over a request carrying `uri` as its recorded target and the
    /// given `Host` field lines, at the given HTTP version.
    ///
    /// The lines are appended and given as raw octets: two field lines of a
    /// non-list field is a case the rule stands down on, and a value carrying
    /// `obs-text` is not a string any Rust source file can stand in for.
    fn check(version: &str, uri: &str, host_lines: &[&[u8]]) -> Option<Violation> {
        check_method("GET", version, uri, host_lines)
    }

    /// [`check`] for a request whose method is `method`.
    fn check_method(
        method: &str,
        version: &str,
        uri: &str,
        host_lines: &[&[u8]],
    ) -> Option<Violation> {
        let rule = HostAndAuthorityConsistent;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = method.into();
        tx.request.version = version.into();
        tx.request.uri = uri.into();
        tx.request.headers = hyper::HeaderMap::new();
        for line in host_lines {
            tx.request.headers.append(
                hyper::header::HOST,
                hyper::header::HeaderValue::from_bytes(line).unwrap(),
            );
        }

        crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// **A CONNECT over HTTP/1.1 holds `Host` to its authority-form target.**
    /// RFC 9112 § 3.2.3 has the request-target add the scheme's default port
    /// where the target URI elided it, so `Host` may be the target less `:80`
    /// or `:443`, and nothing else: ffmpeg's `Host` naming the proxy, another
    /// port, or a port no scheme defaults to left off are the target URI's
    /// authority repeated wrongly. A case difference is one authority in two
    /// spellings, as for an absolute-form target.
    #[rstest]
    #[case("localhost:46353", "127.0.0.1:39263", Some("host_conflicting"))]
    #[case("example.com:443", "example.com:8443", Some("host_conflicting"))]
    #[case("example.com:8443", "example.com", Some("host_conflicting"))]
    #[case("Example.COM:443", "example.com:443", Some("host_value_conflicting"))]
    #[case("example.com:443", "example.com:443", None)]
    #[case("example.com:80", "example.com", None)]
    #[case("example.com:443", "example.com", None)]
    #[case("[::1]:443", "[::1]", None)]
    fn a_connect_holds_host_to_its_authority_form_target(
        #[case] target: &str,
        #[case] host: &str,
        #[case] expected: Option<&str>,
    ) {
        let rule = HostAndAuthorityConsistent;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "CONNECT".into();
        tx.request.version = "HTTP/1.1".into();
        tx.request.uri = target.into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("host", host)]);
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            found.as_ref().map(|v| v.violation.as_str()),
            expected,
            "{found:?}"
        );
        if let Some(v) = found.filter(|v| v.violation == "host_conflicting") {
            assert!(v.message.contains("tunnel"), "{}", v.message);
        }
        // An HTTP/1.0 CONNECT predates both requirements.
        tx.request.version = "HTTP/1.0".into();
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .is_none());
    }

    /// The same octets are the same authority under either document's reading.
    /// A userinfo is no part of what either field names, in any version: a
    /// `Host` carrying one is `host_userinfo_forbidden`'s alone, and an
    /// `:authority` carrying one under another scheme is matched by the `Host`
    /// without it. A `Host` naming another host still disagrees.
    #[rstest]
    #[case("HTTP/2.0", "https://example.com/x", b"user@example.com" as &[u8], None)]
    #[case("HTTP/3.0", "https://example.com/x", b"user@example.com" as &[u8], None)]
    #[case("HTTP/2.0", "foo://user@example.com/x", b"example.com" as &[u8], None)]
    #[case("HTTP/3.0", "foo://user@example.com/x", b"example.com" as &[u8], None)]
    #[case(
        "HTTP/2.0",
        "https://example.com/x",
        b"user@example.org" as &[u8],
        Some("authority_conflicting")
    )]
    fn a_userinfo_is_no_part_of_the_authority_compared(
        #[case] version: &str,
        #[case] uri: &str,
        #[case] host: &[u8],
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(
            check(version, uri, &[host]).map(|v| v.violation),
            expected.map(str::to_string),
            "{version} {uri}"
        );
    }

    #[rstest]
    #[case("https://example.com/path", "example.com")]
    #[case("https://example.com:8080/path", "example.com:8080")]
    #[case("https://[::1]:8080/path", "[::1]:8080")]
    #[case("example.com:443", "example.com:443")]
    fn the_same_authority_is_not_reported(#[case] uri: &str, #[case] host: &str) {
        for version in ["HTTP/2.0", "HTTP/3.0"] {
            assert!(
                check(version, uri, &[host.as_bytes()]).is_none(),
                "{} {} / {}",
                version,
                uri,
                host
            );
        }
    }

    /// Different authorities are reported on both versions, in the same words.
    #[rstest]
    #[case("https://example.com/path", "other.com")]
    #[case("https://example.com:8080/path", "example.com:9090")]
    #[case("https://example.com./path", "example.com")]
    #[case("example.com:443", "other.com:443")]
    fn different_authorities_are_reported(#[case] uri: &str, #[case] host: &str) {
        for version in ["HTTP/2.0", "HTTP/3.0"] {
            let violation = check(version, uri, &[host.as_bytes()])
                .unwrap_or_else(|| panic!("{} {} / {}", version, uri, host));
            assert!(
                violation.message.contains("name different authorities"),
                "{}",
                violation.message
            );
        }
    }

    /// **The two documents' comparisons differ, and this is every step where.**
    /// RFC 9113 § 8.3.1 has the values compared after scheme-based
    /// normalization, which RFC 9110 § 4.2.3 spells out for an "http" or "https"
    /// URI; RFC 9114 § 4.3.1 asks for the same value and names no normalization
    /// anywhere.
    #[rstest]
    // The default port for the scheme, in both directions and both schemes.
    #[case("https://example.com:443/path", "example.com")]
    #[case("https://example.com/path", "example.com:443")]
    #[case("http://example.com:80/path", "example.com")]
    // An empty port, where the scheme has a default for it to be empty against.
    #[case("http://example.com/path", "example.com:")]
    // A port number in decimal, so the leading zero names the same port.
    #[case("https://example.com:0443/path", "example.com")]
    // The case of the host, and of a hexadecimal address.
    #[case("https://Example.COM/path", "example.com")]
    #[case("https://[FE80::1]/path", "[fe80::1]")]
    // A triplet standing for an unreserved character, and the case of the
    // digits in one that does not.
    #[case("https://exam%70le.com/path", "example.com")]
    #[case("https://exam%2Fle.com/path", "exam%2fle.com")]
    #[case("https://exam%2fle.com/path", "exam%2FLE.com")]
    fn a_difference_normalization_removes_is_reported_over_http3_only(
        #[case] uri: &str,
        #[case] host: &str,
    ) {
        assert!(
            check("HTTP/2.0", uri, &[host.as_bytes()]).is_none(),
            "HTTP/2 compares the values normalized: {} / {}",
            uri,
            host
        );

        let violation = check("HTTP/3.0", uri, &[host.as_bytes()])
            .expect("HTTP/3 asks the two fields to contain the same value");
        assert_eq!(violation.violation, "authority_value_conflicting");
        // One document names the normalization and the other does not, so this
        // finding is cited where its sibling cannot be.
        assert!(violation.cite.is_some());
        assert!(
            violation
                .message
                .contains("one authority only after scheme-based normalization"),
            "{}",
            violation.message
        );
    }

    /// The elision is of the *scheme's* default and not of a number: an "http"
    /// target naming 443, or a target whose scheme defines no default, keeps its
    /// port — and so does a port that is not a number at all.
    #[rstest]
    #[case("http://example.com:443/path", "example.com")]
    #[case("https://example.com:80/path", "example.com")]
    // `+443` parses as a number and derives from no `port`, so it is not the
    // scheme's default written another way.
    #[case("https://example.com/path", "example.com:+443")]
    // A CONNECT's target is an authority and carries no scheme, so nothing says
    // which port could be elided — and § 9.3.6 gives the method no default. An
    // empty port goes the same way: no scheme licenses removing the delimiter.
    #[case("example.com:443", "example.com")]
    #[case("example.com:443", "example.com:")]
    fn a_port_no_scheme_defaults_to_is_part_of_the_authority(
        #[case] uri: &str,
        #[case] host: &str,
    ) {
        for version in ["HTTP/2.0", "HTTP/3.0"] {
            let violation = check(version, uri, &[host.as_bytes()])
                .unwrap_or_else(|| panic!("{} {} / {}", version, uri, host));
            assert!(
                violation.message.contains("name different authorities"),
                "{}",
                violation.message
            );
        }
    }

    /// Both fields present and one of them naming no authority. RFC 9114
    /// § 4.3.1 says so outright; over HTTP/2 an empty value differs from the
    /// authority the target carried.
    #[rstest]
    #[case(b"")]
    #[case(b" ")]
    #[case(b"\t ")]
    fn an_empty_host_beside_an_authority_is_reported(#[case] host: &[u8]) {
        for version in ["HTTP/2.0", "HTTP/3.0"] {
            let violation = check(version, "https://example.com/path", &[host])
                .expect("both fields are present");
            assert!(
                violation.violation == "authority_conflicting"
                    && violation.message.contains("names no authority"),
                "{}",
                violation.message
            );
        }
    }

    /// `str::trim` is Unicode whitespace, and on a value read one `char` per
    /// octet %xA0 is `obs-text` rather than a space. Trimming it would turn a
    /// `Host` no `uri-host` generates into one that matches the `:authority`.
    #[test]
    fn obs_text_is_compared_rather_than_trimmed_or_skipped() {
        let violation = check(
            "HTTP/2.0",
            "https://example.com/path",
            &[b"example.com\xA0"],
        )
        .expect("an octet no uri-host admits is not whitespace");
        assert!(
            violation.violation == "authority_conflicting"
                && violation.message.contains("name different authorities"),
            "{}",
            violation.message
        );

        // And the finding does not carry a raw control octet into the message.
        let control = check("HTTP/2.0", "https://example.com/path", &[b"exam\tple.com"])
            .expect("a control octet inside the value is a different authority");
        assert!(!control.message.contains('\t'), "{}", control.message);
    }

    /// The value is read one `char` per octet, and the percent-decoding walks it
    /// that way: an `obs-text` octet is one `char` and two UTF-8 bytes, so a
    /// byte walk would put two octets into the normal form where the wire had
    /// one. A triplet is also checked for being hexadecimal before it is read as
    /// a number, since `from_str_radix` accepts a leading `+`.
    #[test]
    fn the_normal_form_is_built_from_octets_and_from_hex_digits_only() {
        // Same octet on both sides, differing only in what precedes it, so the
        // comparison has to survive the walk rather than collapse.
        assert!(check("HTTP/2.0", "https://exam%70le.com/p", &[b"example.com"]).is_none());
        let violation = check("HTTP/2.0", "https://example.com/p", &[b"example.com\xA0"])
            .expect("an obs-text octet is not part of this authority");
        assert!(
            violation.violation == "authority_conflicting"
                && violation.message.contains("name different authorities"),
            "{}",
            violation.message
        );

        // The two halves of that, on the function itself, since the octets a
        // wrong walk would produce are ones no `HeaderValue` can carry: `%+A`
        // is not a `pct-encoded` and stays as written, and an `obs-text` octet
        // stays one character.
        assert_eq!(
            crate::helpers::authority::normal_form("exam%+Ale.com", Some("https")),
            "exam%+ale.com"
        );
        assert_eq!(
            crate::helpers::authority::normal_form("exam%70le.com:443", Some("https")),
            "example.com"
        );
        assert_eq!(
            crate::helpers::authority::normal_form("example.com\u{A0}", Some("https"))
                .chars()
                .count(),
            "example.com".len() + 1
        );
    }

    /// `OWS` around the value is not part of it, and both ends are trimmed.
    #[test]
    fn ows_around_the_value_is_not_part_of_it() {
        assert!(check(
            "HTTP/2.0",
            "https://example.com/path",
            &[b"  example.com\t"]
        )
        .is_none());
    }

    /// Nothing to compare: no `Host` line, two `Host` lines, or a target with no
    /// authority in it. Each is a neighbour's finding and none of them is a
    /// disagreement.
    #[test]
    fn a_pair_that_is_not_present_is_not_a_disagreement() {
        assert!(check("HTTP/2.0", "https://example.com/path", &[]).is_none());
        assert!(check(
            "HTTP/2.0",
            "https://example.com/path",
            &[b"example.com", b"other.com"]
        )
        .is_none());
        assert!(check("HTTP/2.0", "/path", &[b"example.com"]).is_none());
        assert!(check("HTTP/2.0", "*", &[b"example.com"]).is_none());
    }

    /// HTTP/1.0 predates both requirements, and a version that derives from no
    /// production names no syntax; the rule that reports the value is
    /// `http_version_syntax`.
    #[rstest]
    #[case("HTTP/1.0")]
    #[case("HTTP/2x")]
    #[case("")]
    fn a_version_neither_requirement_covers_is_not_measured(#[case] version: &str) {
        assert!(check(version, "https://example.com/path", &[b"other.com"]).is_none());
    }

    /// Over HTTP/1.1 an absolute-form target's authority, less its userinfo, is
    /// what `Host` must repeat. A spelling normalization removes is the `warn`
    /// sibling's, and neither an origin-form target nor a CONNECT's
    /// authority-form one has an absolute-form authority to compare.
    #[rstest]
    #[case("http://example.com/p", b"example.org", Some("host_conflicting"))]
    #[case(
        "http://example.com:8080/p",
        b"example.com:9090",
        Some("host_conflicting")
    )]
    #[case("http://example.com/p", b"", Some("host_conflicting"))]
    #[case("http://example.com/p", b"example.com", None)]
    #[case("http://user@example.com/p", b"example.com", None)]
    #[case("http://example.com/p", b"user@example.com", None)]
    #[case("http://example.com/p", b"user@example.org", Some("host_conflicting"))]
    #[case(
        "http://example.com:80/p",
        b"example.com",
        Some("host_value_conflicting")
    )]
    #[case("http://Example.COM/p", b"example.com", Some("host_value_conflicting"))]
    #[case(
        "https://example.com/p",
        b"example.com:443",
        Some("host_value_conflicting")
    )]
    #[case(
        "http://example.com/p",
        b"example.com:",
        Some("host_value_conflicting")
    )]
    #[case("https://example.com/p", b"example.com:80", Some("host_conflicting"))]
    #[case("example.com:443", b"example.com", None)]
    #[case("/p", b"other.example", None)]
    fn an_http11_absolute_form_target_is_repeated_in_host(
        #[case] uri: &str,
        #[case] host: &[u8],
        #[case] expected: Option<&str>,
    ) {
        for version in ["HTTP/1.1", "HTTP/1.2"] {
            let found = check(version, uri, &[host]);
            assert_eq!(
                found.as_ref().map(|v| v.violation.as_str()),
                expected,
                "{version} {uri} {host:?}: {found:?}"
            );
        }
    }

    #[test]
    fn needs_no_response_because_the_requirement_is_on_a_request() {
        assert!(!HostAndAuthorityConsistent.needs_response());
    }

    /// Every published example is a case this rule decides the way its label
    /// claims, on the version its label is about. The snippet is the
    /// pseudo-header form these versions actually carry, plus the `host` field
    /// line.
    #[test]
    fn published_examples_agree_with_the_rule() {
        use crate::rules::Compliance;

        let mut asserted_a_finding = false;

        for example in HostAndAuthorityConsistent.examples() {
            let mut scheme = None;
            let mut authority = None;
            let mut path = None;
            let mut host: Option<&str> = None;

            // An HTTP/1.1 example is a request-line and its `Host`, asserted on
            // that version alone.
            if let Some((method @ ("GET" | "CONNECT"), rest)) = example
                .snippet
                .lines()
                .next()
                .and_then(|l| l.split_once(' '))
            {
                let (target, version) = rest.rsplit_once(' ').expect("a request-line");
                let host = example
                    .snippet
                    .lines()
                    .find_map(|l| l.strip_prefix("Host: "))
                    .expect("every example carries a host line");
                let violation = check_method(method, version, target, &[host.as_bytes()]);
                match example.compliance {
                    Compliance::Compliant => {
                        assert!(violation.is_none(), "{}: {violation:?}", example.snippet)
                    }
                    Compliance::NonCompliant => {
                        assert!(violation.is_some(), "not reported: {}", example.snippet);
                        asserted_a_finding = true;
                    }
                }
                continue;
            }

            for line in example.snippet.lines() {
                // Split on the colon that follows the name, not on the one
                // inside `:authority`'s port — and not on `": "`, or the `host:`
                // line with an empty value is dropped and that example silently
                // becomes a request with no `Host` at all.
                let (name, value) = line[1..]
                    .split_once(':')
                    .map(|(n, v)| (&line[..1 + n.len()], v))
                    .expect("every line names a field");
                let value = value.strip_prefix(' ').unwrap_or(value);
                match name {
                    ":scheme" => scheme = Some(value),
                    ":authority" => authority = Some(value),
                    ":path" => path = Some(value),
                    "host" => host = Some(value),
                    _ => {}
                }
            }

            // The capture records the target these versions reassemble.
            let uri = match (scheme, authority, path) {
                (Some(s), Some(a), Some(p)) => format!("{}://{}{}", s, a, p),
                (None, Some(a), None) => a.to_string(),
                _ => panic!("example carries no target: {}", example.snippet),
            };
            let host = host.expect("every example carries a host line");

            // An example about the versions' disagreement says so in its label
            // and is asserted on that version alone; every other example is
            // asserted on both. The marker is exact rather than a substring
            // search for a version name, so a label that merely mentions a
            // version cannot silently halve its own coverage.
            let versions: &[&str] = match example.label {
                Some(l) if l.starts_with("HTTP/2 only") => &["HTTP/2.0"],
                Some(l) if l.starts_with("HTTP/3 only") => &["HTTP/3.0"],
                _ => &["HTTP/2.0", "HTTP/3.0"],
            };

            for version in versions {
                let violation = check(version, &uri, &[host.as_bytes()]);
                match example.compliance {
                    Compliance::Compliant => assert!(
                        violation.is_none(),
                        "compliant example reported on {}: {} -> {:?}",
                        version,
                        example.snippet,
                        violation
                    ),
                    Compliance::NonCompliant => {
                        assert!(
                            violation.is_some(),
                            "non-compliant example not reported on {}: {}",
                            version,
                            example.snippet
                        );
                        asserted_a_finding = true;
                    }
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
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "host_and_authority_consistent");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
