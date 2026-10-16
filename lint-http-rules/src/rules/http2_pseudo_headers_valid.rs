// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::authority::{
    AUTHORITY_TUNNEL_HOST_EMPTY, AUTHORITY_TUNNEL_MISSING, AUTHORITY_TUNNEL_PORT_EMPTY,
    AUTHORITY_TUNNEL_PORT_INVALID, AUTHORITY_TUNNEL_PORT_MISSING,
    AUTHORITY_TUNNEL_USERINFO_FORBIDDEN, AUTHORITY_USERINFO_FORBIDDEN, RFC_9110_9_3_6,
    RFC_9113_8_3_1, RFC_9113_8_5, RFC_9114_4_3_1, RFC_9114_4_4,
};
use crate::violations::request_target::{
    REQUEST_TARGET_ASTERISK_FORBIDDEN, REQUEST_TARGET_PATH_MISSING, RFC_9110_7_1,
};
use crate::violations::uri::{
    host_and_port, scheme_name, PERCENT_ENCODING_DIGITS_MISSING, PERCENT_ENCODING_MALFORMED,
    RFC_3986_2_1, RFC_3986_3_1, RFC_3986_3_2_2, RFC_3986_3_2_3, RFC_9110_4_2_1, RFC_9110_4_2_2,
    URI_HOST_BRACKET_FORBIDDEN, URI_HOST_CHARACTER_FORBIDDEN, URI_HOST_CLOSING_BRACKET_MISSING,
    URI_HOST_EMPTY, URI_HOST_IP_LITERAL_DELIMITER_MISSING, URI_HOST_IP_LITERAL_MALFORMED,
    URI_HOST_TRAILING_CHARACTER_FORBIDDEN, URI_PORT_CHARACTER_FORBIDDEN,
    URI_SCHEME_CHARACTER_FORBIDDEN, URI_SCHEME_EMPTY, URI_SCHEME_LEADING_LETTER_MISSING,
};
use crate::violations::ViolationDef;

pub struct Http2PseudoHeadersValid;

/// The authority's defects, which is all this rule borrows.
///
/// `:authority` carries what the authority-form of a request-target carries —
/// § 8.5 says so by pointing at that production rather than by writing one —
/// so a bracket, a character or a port number is the same defect here as in a
/// `Host` field, and the two rules answer with one id apiece for the same
/// value.
///
/// **The asterisk is the other borrowing and it is not the authority's.** A
/// `:path` of `*` on a method other than `OPTIONS` is the request *target* in a
/// form that method may not use, which RFC 9110 § 7.1 states once for every
/// version — so the entry is
/// [`request_target`](crate::violations::request_target)'s, declared here, by the
/// HTTP/3 twin, and by the rule that reads an HTTP/1.x request-line. What stays
/// at the site is this version's own sentence about where the character rides.
///
/// **A CONNECT that names no destination at all is the third**, and it is the
/// field's rather than the target's: § 8.5 is where this version says the host
/// and port ride in `:authority`, RFC 9114 § 4.4 says it for the other, and the
/// entry names both. What is left at the site is which shape the target arrived
/// in and which section governs the version that carried it.
///
/// Everything else this rule reports is about *which* pseudo-headers a message
/// carries and where: a name that is not one of the four, a pseudo-header after
/// a regular field, one repeated, one sent on a response, a CONNECT with no
/// port. None of that is a defect of a production, and the two documents that
/// require it write no grammar this catalogue could name it after.
static DECLARED: &[&ViolationDef] = &[
    &URI_HOST_CLOSING_BRACKET_MISSING,
    &URI_HOST_TRAILING_CHARACTER_FORBIDDEN,
    &URI_HOST_IP_LITERAL_DELIMITER_MISSING,
    &URI_HOST_IP_LITERAL_MALFORMED,
    &URI_HOST_BRACKET_FORBIDDEN,
    &URI_HOST_CHARACTER_FORBIDDEN,
    &URI_PORT_CHARACTER_FORBIDDEN,
    &PERCENT_ENCODING_DIGITS_MISSING,
    &PERCENT_ENCODING_MALFORMED,
    &URI_SCHEME_EMPTY,
    &URI_SCHEME_LEADING_LETTER_MISSING,
    &URI_SCHEME_CHARACTER_FORBIDDEN,
    &REQUEST_TARGET_ASTERISK_FORBIDDEN,
    &AUTHORITY_USERINFO_FORBIDDEN,
    &AUTHORITY_TUNNEL_USERINFO_FORBIDDEN,
    &REQUEST_TARGET_PATH_MISSING,
    &AUTHORITY_TUNNEL_MISSING,
    &URI_HOST_EMPTY,
    &AUTHORITY_TUNNEL_PORT_MISSING,
    &AUTHORITY_TUNNEL_PORT_EMPTY,
    &AUTHORITY_TUNNEL_HOST_EMPTY,
    &AUTHORITY_TUNNEL_PORT_INVALID,
];

/// One finding from the CONNECT reading, and the defect it reports as where
/// the catalogue names that defect.
///
/// One finding from the CONNECT reading, and the entry the catalogue names it
/// by. Every arm has one now — the authority's grammar, the userinfo the tunnel
/// form has no room for, the three ways `uri-host ":" port` derives a value
/// missing one of its two components, and a port number outside the transport's
/// namespace — so what is left of the half-converted shape
/// `expect_header_valid` settled is a plain pair.
struct Defect {
    def: &'static ViolationDef,
    message: String,
}

impl Defect {
    /// A defect the catalogue names, which by now is all of them.
    fn named(def: &'static ViolationDef, message: String) -> Self {
        Self { def, message }
    }
}

/// What a basic CONNECT's `:authority` has to be, and what is wrong with this
/// one.
///
/// The pseudo-header carries a host and a port, and the document says so by
/// pointing at the request-target form that carries the same two things. That
/// production requires neither of them — `port` is `*DIGIT` and `reg-name` is
/// `*( ... )`, so `example.com:`, `:443` and `example.com` all derive from it —
/// and the port is asked for in prose instead, twice, once by the client's
/// requirement to send it and once by the server's to reject a request that
/// does not.
///
/// **A value naming nothing at all does not arrive here**: whether the message
/// names a destination anywhere is asked once at the call site, over every shape
/// a target can take and over the `Host` field too, and this function is reached
/// only for a target that is an authority.
// cite(RFC 9113 § 8.5): "The ":authority" pseudo-header field contains the host and port to connect to (equivalent to the authority-form of the request-target of CONNECT requests; see Section 3.2.3 of [HTTP/1.1])."
// cite(RFC 9112 § 3.2.3, label: authority-form): "authority-form = uri-host ":" port"
// cite(RFC 9110 § 9.3.6): "CONNECT uses a special form of request target, unique to this method, consisting of only the host and port number of the tunnel destination, separated by a colon."
// cite(RFC 9110 § 9.3.6): "There is no default port; a client MUST send the port number even if the CONNECT request is based on a URI reference that contains an authority component with an elided port (Section 4.1)."
// cite(RFC 9110 § 9.3.6): "A server MUST reject a CONNECT request that targets an empty or invalid port number, typically by responding with a 400 (Bad Request) status code."
fn connect_authority_finding(authority: &str) -> Option<Defect> {
    let shown = crate::helpers::shown::shown_in_finding(authority);

    // Asked before the grammar so the answer names what is wrong: a userinfo
    // makes the host look like a port to any reader splitting on the colon.
    // The form is a `uri-host` and a `port` and has no third component, and the
    // sentence naming the two is one paragraph above the grammar.
    //
    // What is shown is the elided form: a userinfo is where credentials
    // travel, and a report printing the password would be one more place they
    // are written down in clear. The elision is the shared helper's, with
    // RFC 3986 § 3.2.1's sentence on it.
    if authority.contains('@') {
        let shown = crate::helpers::authority::userinfo_password_withheld(authority)
            .map(|redacted| crate::helpers::shown::shown_in_finding(&redacted))
            .unwrap_or(shown);
        return Some(Defect::named(
            &AUTHORITY_TUNNEL_USERINFO_FORBIDDEN,
            format!(
                "CONNECT ':authority' '{shown}' carries a userinfo subcomponent and its '@' \
                 delimiter: the field is only the host and port number of the tunnel destination"
            ),
        ));
    }

    if let Err(defect) = crate::helpers::authority::validate_host_and_optional_port(authority) {
        let message = defect.message();
        return Some(Defect::named(
            host_and_port(defect),
            format!("CONNECT ':authority' '{shown}' is not a host and port: {message}"),
        ));
    }

    // Both halves of the production are `*`-quantified, so the emptiness of
    // either is a question for the prose rather than for the grammar. The port
    // is required outright; the host is what "the host and port number of the
    // tunnel destination" leaves nothing of if it is absent.
    //
    // The reading is the shared helper's, because § 9.3.6 states these
    // sentences once for every version and the HTTP/3 twin asks them of the
    // same reassembled `:authority`. What stays here is this version's own
    // sentence: the helper names the value's defect and the site names the
    // field it was read from.
    crate::helpers::authority::validate_connect_tunnel_authority(authority)
        .err()
        .map(|defect| {
            Defect::named(
                crate::violations::authority::connect_tunnel(defect),
                format!("CONNECT ':authority' '{shown}' {}", defect.message()),
            )
        })
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9113_8_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9113",
    section: Some("8.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3",
    note: "HTTP Control Data — what a pseudo-header field is, and that a request carrying an invalid one is malformed. Its two requirements about the field block itself (ordering before regular field lines, one occurrence per name) are not checked: a capture holds no pseudo-header fields and no field order.",
};
const RFC_9113_8_3_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9113",
    section: Some("8.3.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.2",
    note: "Response Pseudo-Header Fields — `:status` is always present in this model and its range is RFC 9110 §15's, so nothing here reads it",
};
const RFC_9110_9_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("9.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.1",
    note: "Overview of methods — `method = token`, and the token is case-sensitive, which is why CONNECT and OPTIONS are matched exactly",
};
const RFC_9112_3_2_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("3.2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.3",
    note: "authority-form — the production RFC 9113 §8.5 points at for what `:authority` carries on a CONNECT, and where both halves turn out to be `*`-quantified",
};
const RFC_8441_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8441",
    section: Some("4"),
    url: "https://www.rfc-editor.org/rfc/rfc8441.html#section-4",
    note: "The Extended CONNECT Method — `:protocol` is what distinguishes it, and on such a request `:scheme` and `:path` MUST be included. A capture records no `:protocol`, which is why an absolute-form CONNECT target is accepted.",
};
const RFC_6335_6: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6335",
    section: Some("6"),
    url: "https://www.rfc-editor.org/rfc/rfc6335.html#section-6",
    note: "Port Number Ranges — the 16-bit namespace that bounds a CONNECT port above, and the reserved edge values that are why `0` is not reported",
};

impl RuleMeta for Http2PseudoHeadersValid {
    fn id(&self) -> &'static str {
        "http2_pseudo_headers_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("HTTP/2 Pseudo-Headers Validity")
    }

    fn description(&self) -> &'static str {
        "HTTP/2 carries a request's control data as pseudo-header fields — `:method`, `:scheme`, `:authority` and `:path` — and this rule reads what each of them conveyed. **It runs on HTTP/2 requests only.** It had no version gate at all until this audit, so every finding below was also made of HTTP/1.1 and HTTP/3 messages, described as HTTP/2, alongside the report from whichever rule owns the question on those versions.\n\n**The fields are not in the captured field section.** A transport that carries control data as pseudo-headers hands its library a method and a target URI reassembled from `:scheme`, `:authority` and `:path`, and that is what a capture records. So each check reads the component the pseudo-header conveyed, and the checks are shaped by which of the request-target forms the reassembly produced.\n\n- **A non-CONNECT request sends exactly one `:path`.** `*` is that value for a server-wide OPTIONS request and for no other method (RFC 9110 §7.1: \"These forms MUST NOT be used with other methods\"). Otherwise a target with no path at all is reported: an `http` or `https` URI without a path component sends `/`.\n- **A basic CONNECT's `:authority` is a host and a port.** `authority-form = uri-host \":\" port` requires neither — both halves are `*`-quantified — so the prose is what asks for them: RFC 9110 §9.3.6 has no default port, requires the client to send one even when the URI reference elided it, and requires a server to reject an empty or invalid port number.\n- **A CONNECT names that destination somewhere or it names nothing.** RFC 9113 §8.5 puts the host and port in `:authority`, and a capture shows that field reassembled into the target — or, where a library moved it, as a `Host` field. A request carrying neither is asking for a tunnel to nothing, and is one finding whether its target was empty, a path or an asterisk; a `Host` field answers the question, because nothing in a capture separates one a sender wrote from one a library wrote for it.\n- **A port above 65535 is reported; `0` is not.** The bound is not the grammar's — `port = *DIGIT` has none, which is why `host_header` reports no port for being out of range. It is that RFC 9113 §8.5 has the proxy open a *TCP* connection to this host and port and TCP's port namespace is sixteen bits wide (RFC 6335 §6). `0` sits inside that namespace as a reserved edge value, and no sentence here makes a reserved port an invalid one.\n- **An `http` or `https` target names a host.** The generic syntax admits an empty one — `reg-name` is `*( … )`, which is why `file:///etc/hosts` is a URI in daily use — and the two scheme definitions do not: RFC 9110 §4.2.1 and §4.2.2 each forbid a sender from generating a reference with an empty host identifier and tell a recipient to reject one. The scheme is the condition, and `:scheme` is deliberately open, so a target under any other scheme with the same shape is outside the sentence and is not reported. Nor is a target the capture rebuilt: without `:authority` the transport drops `:scheme`, the target is rebuilt from `Host`, and an absent, empty, repeated or invalid `Host` leaves its authority empty (RFC 9112 §3.3), so the finding is made only beside one `Host` naming a host and port; the absence is the `Host` field's finding.\n- **The reassembled `:scheme` and `:authority` are read when the target is in absolute form**: the scheme against `scheme = ALPHA *( ALPHA / DIGIT / \"+\" / \"-\" / \".\" )`, the authority against `uri-host [ \":\" port ]`, and — for an `http` or `https` target only, because that is how §8.3.1 writes the MUST NOT — a userinfo subcomponent. `:scheme` is deliberately not restricted to `http` and `https`, so nothing here asks whether it is a scheme anybody serves.\n\n**What this rule declines, and why.**\n\n- **Which CONNECT this is, when the target is in absolute form.** RFC 8441's extended CONNECT is marked by a `:protocol` pseudo-header, and on such a request `:scheme` and `:path` MUST be included — exactly what a basic CONNECT MUST omit. A capture records no `:protocol`, so a `CONNECT https://example.com/ws` is a conforming extended CONNECT and a malformed basic one with nothing to choose between them. It is accepted. What *is* reported is a CONNECT naming no destination anywhere — no authority in the target, whatever shape it took, and no `Host` field beside it — which is one finding rather than one per shape.\n- **The method token itself.** `method = token` admits no whitespace and no empty string, and a value failing it names nothing for the branches above to turn on, so the rule stops. `request_method_token_valid` reports it, on every version. The method is compared as written throughout — `connect` is not CONNECT and `options` is not OPTIONS (RFC 9110 §9.1) — where the case-folding this replaced *suppressed* findings.\n- **The characters inside the target.** Whitespace and a malformed percent-encoding triplet were both reported here and by `request_uri_percent_encoding_valid`, which reads the whole target on every version. Both duplicates are gone.\n- **Where the pseudo-headers sat, and how many there were.** RFC 9113 §8.3 requires them to precede every regular field line and forbids a repeated name. The capture holds no pseudo-header fields and no field order, so neither has a representation to check.\n- **Whether a `Host` field agrees with `:authority`.** §8.3.1 forbids a client from generating a request where they differ. `host_and_authority_consistent` asks it, of this version and of HTTP/3, and keeps the two documents apart on what comparing the values means.\n\n**Nothing here reads the response.** RFC 9113 §8.3.2 requires a response to carry exactly one `:status` pseudo-header field, which the canonical transaction model always supplies as a `u16`, so its absence has no representation to check; and the range that value must fall in is RFC 9110 §15's, which is the same for every HTTP version and is reported by `status_code_valid_range`."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9113_8_3,
            RFC_9113_8_3_1,
            // The other version's copy of the userinfo MUST NOT. This rule
            // never reads an HTTP/3 message, and it declares the section
            // because the entry it reports names both: an operator reading one
            // finding should be able to find the requirement in whichever
            // document governs the traffic in front of them.
            RFC_9114_4_3_1,
            RFC_9113_8_3_2,
            RFC_9113_8_5,
            // The other version's account of a CONNECT's construction, declared
            // for the reason the userinfo section above is: the entry for a
            // request that names no destination names both documents, because
            // the requirement is written once per version and neither is the one
            // in force here.
            RFC_9114_4_4,
            RFC_9110_9_1,
            RFC_9110_9_3_6,
            RFC_9110_7_1,
            RFC_9112_3_2_3,
            RFC_8441_4,
            RFC_6335_6,
            RFC_3986_3_2_2,
            RFC_3986_3_2_3,
            RFC_3986_2_1,
            // The two scheme definitions, one sentence apiece and one entry
            // between them: an `http` or `https` reference names an origin
            // server, and neither may leave the host empty.
            RFC_9110_4_2_1,
            RFC_9110_4_2_2,
            RFC_3986_3_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: ":method: GET\n:scheme: https\n:authority: example.com\n:path: /",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: ":method: OPTIONS\n:scheme: https\n:authority: example.com\n:path: *",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: ":method: CONNECT\n:authority: example.com:443",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "Extended CONNECT: :protocol is not recorded in a capture, so a CONNECT \
                     carrying :scheme and :path is accepted",
                ),
                snippet: ":method: CONNECT\n:protocol: websocket\n:scheme: https\n:authority: example.com\n:path: /ws",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A non-CONNECT request with no :path, and no :scheme whose URI form would supply one"),
                snippet: ":method: GET\n:authority: example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("The asterisk is OPTIONS's :path value and no other method's"),
                snippet: ":method: GET\n:scheme: https\n:authority: example.com\n:path: *",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A CONNECT has no default port, so the port is sent"),
                snippet: ":method: CONNECT\n:authority: example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("An 'https' target's authority carries no userinfo"),
                snippet: ":method: GET\n:scheme: https\n:authority: user:pass@example.com\n:path: /",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "A CONNECT whose destination is in neither of the two places it can travel",
                ),
                snippet: ":method: CONNECT\n:path: /tunnel",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "A tunnel destination is a host and a port, and a userinfo is a third \
                     component the form has no room for",
                ),
                snippet: ":method: CONNECT\n:authority: user:pass@example.com:443",
            },
        ]
    }
}

impl Rule for Http2PseudoHeadersValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // Only applies to HTTP/2 transactions. The gate is scoping, not a
            // normative check, so it carries no cite; each requirement below cites
            // the sentence it enforces. Four consecutive iterations recorded that
            // this gate was missing: without it every finding below was made of an
            // HTTP/1.1 or HTTP/3 message too, in the words of a version that
            // message was not, and on top of the report from whichever rule owns
            // the question there. What it reads is the major digit rather than a
            // string: this version has no version field on the wire, so the value
            // is one a writer chose, and `http_version` is where the production
            // lives.
            if !crate::http_version::is_major(&tx.request.version, 2) {
                return None;
            }

            // The pseudo-header fields themselves are not in the captured field
            // section — a transport that carries control data as `:method`,
            // `:scheme`, `:authority` and `:path` hands its library a method and a
            // reassembled target URI, and that is what the canonical transaction
            // records. So each check below reads the component the pseudo-header
            // conveyed, and the two `§ 8.3` requirements about the field block
            // itself (ordering, and one occurrence per name) are unenforceable
            // here; `description()` says so.

            // Read as written. `method = token` is `1*tchar`, which admits no
            // whitespace for a trim to find and no empty string, so a value failing
            // it derives from no `method` and names nothing for the branches below
            // to turn on -- neither the CONNECT restrictions nor the asterisk's one
            // method. `request_method_token_valid` reports it, of every
            // version, and reported it here too: trimming this value hid the
            // leading space from *this* rule without hiding it from that one.
            // cite(RFC 9113 § 8.3.1): "The ":method" pseudo-header field includes the HTTP method (Section 9 of [HTTP])."
            // The production stands alone in § 9.1 at fourteen characters, under the
            // extractor's floor; the collected grammar's copy is where it can be
            // quoted, at the cost of the neighbour that follows it there.
            // cite(RFC 9110 § A): "method = token minute = 2DIGIT"
            // cite(RFC 9113 § 8.3): "Endpoints MUST treat a request or response that contains undefined or invalid pseudo-header fields as malformed (Section 8.1.1)."
            let method = tx.request.method.as_str();
            if method.is_empty() || crate::helpers::token::find_invalid_token_char(method).is_some()
            {
                return None;
            }

            // The target as the transport reassembled it, read as written for the
            // same reason: a `:path` or `:authority` with whitespace around it
            // derives from no field value, and the character is
            // `request_uri_percent_encoding_valid`'s finding on every
            // version.
            // cite(RFC 9113 § 8.2.1): "A field value MUST NOT start or end with an ASCII whitespace character (ASCII SP or HTAB, 0x20 or 0x09)."
            let target = tx.request.uri.as_str();

            // Compared as written, because the method token is case-sensitive:
            // `connect` is a method this specification does not define and owns
            // none of CONNECT's restrictions. The fold this replaced *suppressed*
            // findings -- a lowercase `connect` took the tunnel branch and skipped
            // the `:path` requirement, and a lowercase `options` was handed the
            // asterisk -- and `request_target_form_valid` had already
            // settled the same question the same way one iteration earlier.
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            // cite(RFC 9113 § 8.5): "The ":method" pseudo-header field is set to CONNECT."
            let is_connect = method == "CONNECT";

            // Which of the three forms the transport reassembled is what says which
            // CONNECT this is, and it is the only thing that does: the capture
            // records no `:protocol`, so an absolute-form target -- `:scheme` and
            // `:path` present alongside `:authority` -- is a conforming extended
            // CONNECT and a malformed basic one, indistinguishable. `description()`
            // publishes that decline; the sibling HTTP/3 rule takes the same one.
            // cite(RFC 8441 § 4): "A new pseudo-header field :protocol MAY be included on request HEADERS indicating the desired protocol to be spoken on the tunnel created by CONNECT."
            // cite(RFC 8441 § 4): "On requests that contain the :protocol pseudo-header field, the :scheme and :path pseudo-header fields of the target URI (see Section 5) MUST also be included."
            let absolute_form = crate::helpers::scheme::scheme_authority_marker(target);

            if is_connect {
                // Whether this request names a tunnel destination at all, asked
                // once for every shape the target can take. Three of the four
                // forms carry no authority — nothing, a path, an asterisk — and
                // which of them arrived says what the sender was attempting
                // rather than what is missing, so they are one finding. The
                // `Host` field is the other place the value can be, and a
                // capture cannot tell an authority a sender wrote there from
                // one a library moved there out of `:authority`; the entry
                // carries that reading, and the section governing this version
                // is what stays in the message.
                //
                // The entry names § 8.5 and RFC 9114 § 4.4, one document per
                // version and neither governing the other.
                // cite(RFC 9110 § 7.2): "In HTTP/2 [HTTP/2] and HTTP/3 [HTTP/3], the Host header field is, in some cases, supplanted by the ":authority" pseudo-header field of a request's control data."
                let target_authority =
                    crate::helpers::request_target::extract_authority_from_request_target(target);
                if target_authority.is_none() && !tx.request.headers.contains_key("host") {
                    return Some(ctx.report_with(
                        &AUTHORITY_TUNNEL_MISSING,
                        format!(
                            "CONNECT request target '{}' names no host and port, and no 'Host' \
                             field names one either: a CONNECT's ':authority' is the host and port \
                             of the tunnel destination (RFC 9113 §8.5)",
                            crate::helpers::shown::shown_in_finding(target)
                        ),
                    ));
                }

                // The authority-form target, which is the one form whose whole
                // value is that destination — and therefore the only one this
                // version's § 8.5 requirements can be read against. An
                // absolute-form target is the extended CONNECT this rule
                // declines to tell apart; an origin-form one names its authority
                // in a `Host` field, which `host_header` reads.
                // cite(RFC 9113 § 8.5): "The ":authority" pseudo-header field contains the host and port to connect to (equivalent to the authority-form of the request-target of CONNECT requests; see Section 3.2.3 of [HTTP/1.1])."
                // cite(RFC 9113 § 8.5): "A CONNECT request that does not conform to these restrictions is malformed (Section 8.1.1)."
                if target_authority.is_some() && absolute_form.is_none() {
                    if let Some(defect) = connect_authority_finding(target) {
                        return Some(ctx.report_with(defect.def, defect.message));
                    }
                }
            } else {
                // The asterisk is a `:path` value on this version rather than a
                // request-target of its own, and the method that may send it is
                // the same one on all three — which is why the entry is the
                // request target's and § 7.1's two sentences are quoted there
                // rather than here. What stays is this version's own account of
                // where the character rides.
                // cite(RFC 9113 § 8.3.1): "A request in asterisk form (for OPTIONS) includes the value '*' for the ":path" pseudo-header field."
                if target == "*" {
                    if method != "OPTIONS" {
                        return Some(ctx.report_with(
                            &REQUEST_TARGET_ASTERISK_FORBIDDEN,
                            format!(
                                "Asterisk ('*') is the ':path' value of a server-wide OPTIONS \
                                 request and of nothing else, and this request's ':method' is \
                                 '{method}'"
                            ),
                        ));
                    }
                } else {
                    // The entry names this section and RFC 9114 § 4.3.1, which
                    // states the same requirement for the other version, so the
                    // message names the one governing here. Both quotes are on
                    // the entry; the reading that an absent `:path` and a blank
                    // one arrive identically is there too.
                    if crate::helpers::request_target::extract_path_from_request_target(target)
                        .is_none()
                    {
                        return Some(ctx.report_with(
                            &REQUEST_TARGET_PATH_MISSING,
                            format!(
                                "Request target '{}' carries no path, and every non-CONNECT request \
                                 sends exactly one ':path': an 'http' or 'https' URI with no path \
                                 component sends '/' (RFC 9113 §8.3.1)",
                                crate::helpers::shown::shown_in_finding(target)
                            ),
                        ));
                    }
                }
            }

            // What `:scheme` and `:authority` conveyed, in the one shape a capture
            // shows them: the transport reassembled them into the target URI, so a
            // target in absolute form is where they can still be read back. The
            // test is the marker rather than `contains("://")` -- a `://` past the
            // first component delimiter is ordinary query data, and reading an
            // authority out of `/r?next=http:///p` reported an origin-form target
            // for a missing authority it never claimed to have.
            // cite(RFC 9113 § 8.3.1): "The ":scheme" pseudo-header field includes the scheme portion of the request target."
            // cite(RFC 9113 § 8.3.1): "The ":authority" pseudo-header field conveys the authority portion (Section 3.2 of [RFC3986]) of the target URI (Section 7.1 of [HTTP])."
            if let Some(marker) = absolute_form {
                // The scheme is the characters before the marker, and the helper
                // carries the production. Nothing here asks whether it is one
                // anybody serves: this pseudo-header is deliberately open.
                // cite(RFC 9113 § 8.3.1): "":scheme" is not restricted to "http" and "https" schemed URIs."
                if let Some(defect) = crate::helpers::scheme::scheme_if_present(target) {
                    return Some(ctx.report_with(
                        scheme_name(defect),
                        format!(
                            "Request target's scheme is not a scheme name: {}",
                            defect.message()
                        ),
                    ));
                }

                let scheme = &target[..marker];

                // The shared extractor already walks to the delimiter that
                // terminates an authority, and it answers `None` for an authority
                // of no characters. Inside this branch the target is in absolute
                // form, so that is the only `None` reachable — which is what makes
                // the conflation this rule could not live with elsewhere usable
                // here as the finding itself.
                //
                // **The scheme is the condition**, as it is for the userinfo MUST
                // NOT below. RFC 3986 admits an empty host — `reg-name` is
                // `*( … )` — so `file:///etc/hosts` is a URI in daily use, and
                // `:scheme` is deliberately not restricted to the two schemes
                // HTTP mints identifiers in. What the entry names is those two
                // schemes' own sentences, so a target under any other scheme is
                // outside them and this rule reported it for years anyway.
                let Some(authority) =
                    crate::helpers::request_target::extract_authority_from_request_target(target)
                else {
                    // **And the target is the client's only beside a `Host` a
                    // rebuild would have used.** Without `:authority` the
                    // transport drops `:scheme`, having no URI to hold a scheme
                    // and a path, and the capture rebuilds the target from
                    // `Host`; an absent, empty or invalid one leaves the
                    // authority empty. That `https:///p` is the capture's, and
                    // the absence it stands for is `host_missing`'s or the
                    // `Host` field's own finding.
                    if (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
                        && crate::helpers::authority::host_names_an_authority(&tx.request.headers)
                    {
                        // The entry names § 4.2.1 and § 4.2.2, one per scheme, so
                        // the message names the one that governs the value read.
                        let section = if scheme.eq_ignore_ascii_case("http") {
                            "4.2.1"
                        } else {
                            "4.2.2"
                        };
                        return Some(ctx.report_with(
                            &URI_HOST_EMPTY,
                            format!(
                                "Request target '{}' names the scheme '{scheme}' and then no \
                                 authority: an '{scheme}' URI's host identifies the origin server, \
                                 and a sender may not leave it empty (RFC 9110 §{section})",
                                crate::helpers::shown::shown_in_finding(target)
                            ),
                        ));
                    }
                    return None;
                };

                // The MUST NOT names the two schemes it is about, and the scheme is
                // the left half of the value being read -- so a userinfo under some
                // other scheme is outside it and is not reported.
                //
                // The entry names this section and RFC 9114 § 4.3.1, which states
                // the same prohibition for the other version, so the message names
                // the one that governs here. The password half is withheld from
                // the finding: the elision is the shared helper's, with RFC 3986
                // § 3.2.1's sentence on it.
                if authority.contains('@')
                    && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
                {
                    let shown = crate::helpers::authority::userinfo_password_withheld(&authority)
                        .unwrap_or_else(|| authority.to_string());
                    return Some(ctx.report_with(
                        &AUTHORITY_USERINFO_FORBIDDEN,
                        format!(
                            "Authority '{}' of an '{scheme}' target carries the deprecated userinfo \
                             subcomponent and its '@' delimiter (RFC 9113 §8.3.1)",
                            crate::helpers::shown::shown_in_finding(&shown)
                        ),
                    ));
                }

                // `uri-host [ ":" port ]` is one question with one answer, and the
                // shared reader is where it lives: the bracket that distinguishes
                // an IP literal, the address inside it, and a port of digits. The
                // copy this replaced guessed at an unbracketed IPv6 literal by
                // counting colons.
                if let Err(defect) =
                    crate::helpers::authority::validate_host_and_optional_port(&authority)
                {
                    return Some(ctx.report_with(
                        host_and_port(defect),
                        format!(
                            "Authority '{}' is not a host and port: {}",
                            crate::helpers::shown::shown_in_finding(&authority),
                            defect.message()
                        ),
                    ));
                }
            }

            // **The response half is not this rule's.** This branch used to report a
            // status outside 100–599 as a `:status` defect, and it ran on *every*
            // transaction: this rule has no version gate, so an out-of-range status in
            // an HTTP/1.1 status-line was reported here, as a pseudo-header the message
            // never carried, on top of the report from the rule that owns the question.
            // Two of this rule's own tests asserted it, both built on
            // `make_test_transaction_with_response`, whose responses are HTTP/1.1.
            //
            // The range is RFC 9110 § 15's and holds for every version. RFC 9113
            // § 8.3.2 defines `:status` as carrying "the HTTP status code field (see
            // Section 15 of [HTTP])" and states no range of its own, so there was never
            // an HTTP/2 sentence under the check; `status_code_valid_range` asks
            // it of every version. What § 8.3.2 does require — that the field be present
            // in all responses, including interim ones — cannot fail in this model:
            // `ResponseInfo.status` is a `u16` that always holds a value.
            //
            // cite(RFC 9113 § 8.3.2): "For HTTP/2 responses, a single ":status" pseudo-header field is defined that carries the HTTP status code field (see Section 15 of [HTTP])."
            // cite(RFC 9113 § 8.3.2): "This pseudo-header field MUST be included in all responses, including interim responses; otherwise, the response is malformed (Section 8.1.1)."

            None
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &Http2PseudoHeadersValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn h2() -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.version = "HTTP/2.0".into();
        tx.request.headers = hyper::HeaderMap::new();
        tx
    }

    fn judge(tx: &crate::http_transaction::HttpTransaction) -> Option<String> {
        let rule = Http2PseudoHeadersValid;
        crate::test_helpers::run_rule(
            &rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .map(|v| v.message)
    }

    /// The authority is one production wherever it is read, and this is the
    /// assertion: a CONNECT `:authority` and a `Host` field value draw the same
    /// id for the same value, out of two rules that share no code and read two
    /// different parts of the message. What each still says in its own words is
    /// which of the two carried it.
    #[rstest]
    #[case("[::1:443", "uri_host_closing_bracket_missing")]
    #[case("[not-an-address]:443", "uri_host_ip_literal_malformed")]
    #[case("exa mple.com:443", "uri_host_character_forbidden")]
    #[case("example.com:44a", "uri_port_character_forbidden")]
    #[case("exa%zzmple.com:443", "percent_encoding_malformed")]
    fn an_authority_and_a_host_field_report_one_id(#[case] value: &str, #[case] id: &str) {
        let mut tx = h2();
        tx.request.method = "CONNECT".into();
        tx.request.uri = value.into();
        let authority = crate::test_helpers::run_rule(
            &Http2PseudoHeadersValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "http2_pseudo_headers_valid",
            ]),
        )
        .expect("a finding");
        assert_eq!(authority.violation, id, "{value}");
        assert!(authority.message.contains("':authority'"), "{value}");

        let tx = crate::test_helpers::make_test_transaction_with_headers(&[("host", value)]);
        let host = crate::test_helpers::run_rule(
            &super::super::host_header::HostHeader,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["host_header"]),
        )
        .expect("a finding");
        assert_eq!(host.violation, id, "{value}");
        assert!(host.message.contains("Host field value"), "{value}");
    }

    fn judge_request(method: &str, target: &str) -> Option<String> {
        let mut tx = h2();
        tx.request.method = method.into();
        tx.request.uri = target.into();
        judge(&tx)
    }

    /// Ask a named rule the same question, so a "not this rule's finding" test
    /// says who the finding *is* rather than only that it left.
    fn judge_by(
        rule: &dyn crate::rules::Rule,
        tx: &crate::http_transaction::HttpTransaction,
    ) -> Option<String> {
        crate::test_helpers::run_rule(
            rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .map(|v| v.message)
    }

    // --- The version gate ---

    /// Every finding this rule makes is about a message that arrived under
    /// HTTP/2. It had no gate at all, so each of these was reported — in the
    /// words of a version the message was not — on top of the report from the
    /// rule that owns the question on that version.
    #[rstest]
    #[case("HTTP/1.1", "CONNECT", "/tunnel")]
    #[case("HTTP/1.1", "GET", "*")]
    #[case("HTTP/1.0", "GET", "example.com:443")]
    #[case("HTTP/3.0", "CONNECT", "/tunnel")]
    #[case("HTTP/3.0", "GET", "*")]
    // A value that derives from no `HTTP-version` names no major version, so it
    // is not this one either.
    #[case("HTTP/2", "GET", "*")]
    #[case("http/2.0", "GET", "*")]
    fn another_version_is_not_this_rules_message(
        #[case] version: &str,
        #[case] method: &str,
        #[case] target: &str,
    ) {
        let mut tx = h2();
        tx.request.version = version.into();
        tx.request.method = method.into();
        tx.request.uri = target.into();
        assert_eq!(judge(&tx), None, "{version} {method} {target}");
    }

    /// The same two messages over HTTP/1.1 are still reported — by the rule
    /// whose sentences are about a request-line.
    #[rstest]
    #[case("CONNECT", "/tunnel")]
    #[case("GET", "*")]
    fn the_http1_owner_still_reports_them(#[case] method: &str, #[case] target: &str) {
        let mut tx = h2();
        tx.request.version = "HTTP/1.1".into();
        tx.request.method = method.into();
        tx.request.uri = target.into();
        let owner = crate::rules::request_target_form_valid::RequestTargetFormValid;
        assert!(judge_by(&owner, &tx).is_some(), "{method} {target}");
    }

    // --- The method token ---

    /// `method = token` is `1*tchar`. A value failing it names nothing for the
    /// branches to turn on, and it is reported — of every version — by the rule
    /// that owns the production. The trim this replaced hid the leading space
    /// from here and from nobody else.
    #[rstest]
    #[case("", "/x")]
    #[case(" GET", "/x")]
    #[case("GET ", "/x")]
    #[case("GE T", "/x")]
    #[case("GE\u{20AC}T", "/x")]
    fn a_value_that_is_no_method_stops_the_rule(#[case] method: &str, #[case] target: &str) {
        assert_eq!(judge_request(method, target), None, "{method:?}");

        let mut tx = h2();
        tx.request.method = method.into();
        tx.request.uri = target.into();
        let owner = crate::rules::request_method_token_valid::RequestMethodTokenValid;
        // That rule reads a required `registered_methods` array, and an absent
        // one stops the whole rule rather than only its case finding — so the
        // handover has to be exercised with a configuration a deployment would
        // actually have.
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[owner.id()]);
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        table.insert(
            "registered_methods".to_string(),
            toml::Value::Array(vec![toml::Value::String("GET".into())]),
        );
        cfg.rules
            .insert(owner.id().to_string(), toml::Value::Table(table));
        assert!(
            crate::test_helpers::run_rule(
                &owner,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            )
            .is_some(),
            "method {method:?} is reported by nobody"
        );
    }

    /// The method token is case-sensitive, and the fold this replaced
    /// *suppressed* both findings: a lowercase `connect` took the tunnel branch
    /// and skipped the `:path` requirement, and a lowercase `options` was
    /// handed the asterisk.
    #[test]
    fn a_lowercase_connect_is_not_connect() {
        let message = judge_request("connect", "example.com:443").expect("reported");
        assert!(message.contains("carries no path"), "{message}");
    }

    #[rstest]
    #[case("options")]
    #[case("Options")]
    #[case("GET")]
    #[case("POST")]
    #[case("HEAD")]
    fn the_asterisk_belongs_to_options_written_that_way(#[case] method: &str) {
        let message = judge_request(method, "*").expect("reported");
        assert!(message.contains("Asterisk"), "{message}");
        assert!(message.contains(method), "{message}");
    }

    #[test]
    fn options_asterisk_is_the_one_that_derives() {
        assert_eq!(judge_request("OPTIONS", "*"), None);
    }

    // --- :path ---

    #[rstest]
    #[case("GET", "https://example.com/p")]
    #[case("GET", "/p")]
    #[case("GET", "/")]
    #[case("GET", "/?q=search")]
    // `path-abempty` may be empty, and the reassembly supplies the `/` the
    // sentence asks for.
    #[case("GET", "https://example.com")]
    #[case("POST", "/submit")]
    fn a_path_is_there(#[case] method: &str, #[case] target: &str) {
        assert_eq!(judge_request(method, target), None, "{target}");
    }

    #[rstest]
    #[case("GET", "example.com:443")]
    #[case("GET", "")]
    #[case("POST", "example.com")]
    fn a_non_connect_request_with_no_path_is_reported(#[case] method: &str, #[case] target: &str) {
        let message = judge_request(method, target).expect("reported");
        assert!(message.contains("carries no path"), "{message}");
    }

    // --- CONNECT ---

    #[rstest]
    #[case("example.com:443")]
    #[case("[::1]:443")]
    #[case("192.0.2.1:80")]
    #[case("example.com:65535")]
    // `0` is inside TCP's namespace: a reserved value at the edge of a range,
    // not an invalid port number. The check this replaced reported it under the
    // same message as 70000.
    #[case("example.com:0")]
    fn a_basic_connect_names_a_host_and_a_port(#[case] target: &str) {
        assert_eq!(judge_request("CONNECT", target), None, "{target}");
    }

    /// The same three ids the HTTP/1.x rule reports for a request-target with
    /// half an authority: `uri-host ":" port` derives all of these, and the
    /// prose in § 9.3.6 is what refuses them.
    #[rstest]
    #[case("example.com", "authority_tunnel_port_missing")]
    #[case("example.com:", "authority_tunnel_port_empty")]
    #[case(":443", "authority_tunnel_host_empty")]
    fn a_connect_authority_with_one_component_answers_to_the_destinations_ids(
        #[case] target: &str,
        #[case] violation: &str,
    ) {
        let mut tx = h2();
        tx.request.method = "CONNECT".into();
        tx.request.uri = target.into();
        let v = crate::test_helpers::run_rule(
            &Http2PseudoHeadersValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "http2_pseudo_headers_valid",
            ]),
        )
        .expect("reported");
        assert_eq!(v.violation, violation, "{target}");
        assert!(v.cite.is_some(), "{}", v.message);
    }

    #[rstest]
    #[case("example.com", "names no port")]
    #[case("example.com:", "ends at the colon")]
    #[case(":443", "and no host")]
    #[case("user:pass@example.com:443", "userinfo")]
    #[case("example.com:70000", "invalid port number")]
    #[case("example.com:99999999999999999999", "invalid port number")]
    #[case("[::1:443", "not a host and port")]
    #[case("fe80::1:80", "not a host and port")]
    #[case("exa mple.com:443", "not a host and port")]
    fn a_basic_connect_authority_that_is_not_one(#[case] target: &str, #[case] expected: &str) {
        let message = judge_request("CONNECT", target).expect("reported");
        assert!(message.contains(expected), "{target}: {message}");
    }

    /// RFC 8441's extended CONNECT sends `:scheme` and `:path` beside
    /// `:authority`, and the `:protocol` field that says so is not in a capture.
    /// So an absolute-form CONNECT target is a conforming extended CONNECT and
    /// a malformed basic one, with nothing to choose between them. Every one of
    /// these was reported as "must not include a path" before this audit — the
    /// WebSocket-over-HTTP/2 bootstrap among them.
    #[rstest]
    #[case("https://example.com/ws")]
    #[case("http://example.com/ws")]
    #[case("https://example.com:8443/chat?room=1")]
    fn an_extended_connect_is_indistinguishable_and_is_accepted(#[case] target: &str) {
        assert_eq!(judge_request("CONNECT", target), None, "{target}");
    }

    /// A CONNECT that names no destination is one finding whatever shape its
    /// target took: nothing at all, a path, an asterisk. Each of the three used
    /// to be a separate answer here and in the sibling HTTP/3 rule, and the two
    /// rules did not agree on which of them was reportable.
    #[rstest]
    #[case("")]
    #[case("/ws")]
    #[case("*")]
    fn a_connect_naming_no_destination_anywhere_is_one_finding(#[case] target: &str) {
        let mut tx = h2();
        tx.request.method = "CONNECT".into();
        tx.request.uri = target.into();
        let v = crate::test_helpers::run_rule(
            &Http2PseudoHeadersValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "http2_pseudo_headers_valid",
            ]),
        )
        .expect("reported");
        assert_eq!(v.violation, "authority_tunnel_missing", "{target}");
        assert!(v.message.contains("names no host and port"), "{target}");
    }

    /// A `Host` field is the other place the destination arrives, and a capture
    /// cannot tell an authority a sender wrote there from one a library moved
    /// there out of `:authority`. So the same three targets are accepted beside
    /// one — which is what the origin-form site already did, now done for every
    /// shape.
    #[rstest]
    #[case("")]
    #[case("/ws")]
    #[case("*")]
    fn a_host_field_names_the_destination_the_target_did_not(#[case] target: &str) {
        let mut tx = h2();
        tx.request.method = "CONNECT".into();
        tx.request.uri = target.into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("host", "ex.com")]);
        assert_eq!(judge(&tx), None, "{target}");
    }

    // --- The reassembled :scheme and :authority ---

    #[test]
    fn a_scheme_that_is_no_scheme_name_is_reported() {
        let message = judge_request("GET", "1http://example.com/").expect("reported");
        assert!(message.contains("not a scheme name"), "{message}");
    }

    /// The two scheme definitions forbid an empty host identifier, and the
    /// message names whichever of the two governs the value read. Beside a
    /// `Host` naming an authority, which a rebuilt target would have carried,
    /// so the empty one was written.
    #[rstest]
    #[case("https:///p", "4.2.2")]
    #[case("https://", "4.2.2")]
    #[case("https://?q=1", "4.2.2")]
    #[case("http:///p", "4.2.1")]
    #[case("HTTP:///p", "4.2.1")]
    fn an_absolute_target_with_no_authority_is_reported(
        #[case] target: &str,
        #[case] section: &str,
    ) {
        let mut tx = h2();
        tx.request.method = "GET".into();
        tx.request.uri = target.into();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("host", "example.com")]);
        let v = crate::test_helpers::run_rule(
            &Http2PseudoHeadersValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "http2_pseudo_headers_valid",
            ]),
        )
        .expect("reported");
        assert_eq!(v.violation, "uri_host_empty", "{target}");
        assert!(v.message.contains("then no authority"), "{}", v.message);
        assert!(v.message.contains(section), "{target}: {}", v.message);
    }

    /// **A target rebuilt from an absent, empty, repeated or invalid `Host` is
    /// the capture's, not the client's.** Without `:authority` the transport
    /// drops `:scheme`, the capture rebuilds the target from `Host`, and RFC
    /// 9112 § 3.3 leaves its authority empty: `https:///p` is written for the
    /// client, and the absence is reported once, as itself, by the rule that
    /// reads `Host`.
    #[rstest]
    #[case::no_host(&[])]
    #[case::empty_host(&[""])]
    #[case::invalid_host(&["exa mple.com"])]
    #[case::two_hosts(&["a.example", "b.example"])]
    fn a_target_rebuilt_from_no_usable_host_is_not_the_clients(#[case] hosts: &[&str]) {
        let mut tx = h2();
        tx.request.method = "GET".into();
        tx.request.uri = "https:///p".into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&Vec::from_iter(
            hosts.iter().map(|h| ("host", *h)),
        ));
        let ids: Vec<_> = crate::test_helpers::run_rule_all(
            &Http2PseudoHeadersValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "http2_pseudo_headers_valid",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert!(
            !ids.iter().any(|id| id == "uri_host_empty"),
            "{hosts:?}: {ids:?}"
        );
    }

    /// **The scheme is the condition.** RFC 3986 admits an empty host —
    /// `reg-name` is `*( … )` — and only the `http` and `https` definitions
    /// forbid one, while `:scheme` is deliberately open. A `file:` reference
    /// with three slashes is the everyday case, and it was reported here for as
    /// long as the finding named no sentence.
    #[rstest]
    #[case("file:///etc/hosts")]
    #[case("ftp:///pub")]
    #[case("coap+ws:///r")]
    fn another_schemes_empty_authority_is_outside_the_sentence(#[case] target: &str) {
        assert_eq!(judge_request("GET", target), None, "{target}");
    }

    /// A `://` past the first component delimiter is ordinary query data. The
    /// `contains("://")` this replaced read an authority out of it and reported
    /// an origin-form target for a missing authority it never claimed to have —
    /// the helper's own doc comment names `?next=` as the everyday case.
    #[rstest]
    #[case("/r?next=http:///p")]
    #[case("/r?redirect_uri=https://other.example/cb")]
    #[case("/r#frag://x")]
    fn a_url_inside_a_query_is_not_this_target_s_authority(#[case] target: &str) {
        assert_eq!(judge_request("GET", target), None, "{target}");
    }

    /// The MUST NOT names the two schemes it is about, so a userinfo under any
    /// other scheme is outside it.
    #[rstest]
    #[case("http://user:pass@example.com/p", true)]
    #[case("https://user@example.com/p", true)]
    #[case("HTTPS://user@example.com/p", true)]
    #[case("ftp://user:pass@example.com/p", false)]
    #[case("coap+ws://user@example.com/p", false)]
    fn userinfo_is_reported_for_http_and_https_targets(
        #[case] target: &str,
        #[case] reported: bool,
    ) {
        let message = judge_request("GET", target);
        assert_eq!(
            message.as_deref().is_some_and(|m| m.contains("userinfo")),
            reported,
            "{target}: {message:?}"
        );
    }

    /// Both userinfo findings withhold the password: the finding is about
    /// credentials arriving where a server logs, and a lint report must not be
    /// one more place they are written down in clear (RFC 3986 § 3.2.1). A
    /// userinfo with no secret is shown as written — the same sentence exempts
    /// an empty tail.
    #[test]
    fn userinfo_findings_withhold_the_password() {
        let msg = judge_request("CONNECT", "user:s3cret@example.com:443").expect("reported");
        assert!(msg.contains("'user:...@example.com:443'"), "{msg}");
        assert!(!msg.contains("s3cret"), "{msg}");

        let msg = judge_request("GET", "http://user:s3cret@example.com/p").expect("reported");
        assert!(msg.contains("'user:...@example.com'"), "{msg}");
        assert!(!msg.contains("s3cret"), "{msg}");

        let msg = judge_request("GET", "https://user@example.com/p").expect("reported");
        assert!(msg.contains("'user@example.com'"), "{msg}");
    }

    #[rstest]
    #[case("https://[::1]:8443/p", None)]
    #[case("https://[::1/p", Some("not a host and port"))]
    #[case("https://exa mple.com/p", Some("not a host and port"))]
    #[case("https://example.com:8443/p", None)]
    fn the_reassembled_authority_is_a_host_and_a_port(
        #[case] target: &str,
        #[case] expected: Option<&str>,
    ) {
        let message = judge_request("GET", target);
        match expected {
            None => assert_eq!(message, None, "{target}"),
            Some(sub) => assert!(
                message.as_deref().is_some_and(|m| m.contains(sub)),
                "{target}: {message:?}"
            ),
        }
    }

    // --- Two duplicates surrendered to the rule that owns the target's octets ---

    /// Whitespace and a malformed percent-encoding triplet were reported here
    /// *and* by the rule that reads the whole target on every version. Each case
    /// asserts the duplicate is gone and the owner still reports it.
    #[rstest]
    #[case("/foo bar")]
    #[case("/bad%2G")]
    #[case("/incomplete%2")]
    #[case("/a{b}c")]
    fn the_targets_octets_are_not_this_rules_finding(#[case] target: &str) {
        assert_eq!(judge_request("GET", target), None, "{target}");

        let mut tx = h2();
        tx.request.method = "GET".into();
        tx.request.uri = target.into();
        let owner =
            crate::rules::request_uri_percent_encoding_valid::RequestUriPercentEncodingValid;
        assert!(
            judge_by(&owner, &tx).is_some(),
            "target {target} is reported by nobody"
        );
    }

    // --- The response half ---

    /// The status range is RFC 9110 § 15's, is the same for every HTTP version,
    /// and is `status_code_valid_range`'s finding. Both statuses here
    /// were asserted as violations of *this* rule until the branch was removed —
    /// on HTTP/1.1 responses, which is what the shared fixture builds and what
    /// this then-ungated rule was reporting.
    #[rstest]
    #[case(99)]
    #[case(700)]
    fn out_of_range_status_is_not_this_rules_finding(#[case] status: u16) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.request.version = "HTTP/2.0".into();
        if let Some(ref mut resp) = tx.response {
            resp.version = "HTTP/2.0".into();
        }
        assert_eq!(judge(&tx), None);

        let owner = crate::rules::status_code_valid_range::StatusCodeValidRange;
        assert!(
            judge_by(&owner, &tx).is_some(),
            "status {status} is reported by nobody"
        );
    }

    // --- Scope, id and config ---

    #[test]
    fn needs_no_response() {
        assert!(!Http2PseudoHeadersValid.needs_response());
    }

    #[test]
    fn id_returns_correct_value() {
        assert_eq!(Http2PseudoHeadersValid.id(), "http2_pseudo_headers_valid");
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "http2_pseudo_headers_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// **A bare IPv6 where a host goes is a missing pair of brackets**, and
    /// until the reading moved into the shared `uri-host [ ":" port ]` reader
    /// this site answered `uri_port_character_forbidden` instead: nothing marks
    /// where the address stopped, so the split took the first colon and the
    /// rest read as a port. The operator was told to fix a port they had not
    /// written. Only the two rules that kept a private copy of the test got it
    /// right; this was one of the seven that did not.
    #[rstest]
    #[case("https://fe80::1/p", "fe80::1")]
    #[case("https://2001:db8::1/p", "2001:db8::1")]
    #[case("https://fe80::abcd:8080/p", "fe80::abcd:8080")]
    fn a_bare_ipv6_authority_names_its_brackets_and_not_a_port(
        #[case] target: &str,
        #[case] authority: &str,
    ) {
        assert_eq!(
            judge_request("GET", target),
            Some(format!(
                "Authority '{authority}' is not a host and port: IPv6 literal '{authority}' must be enclosed in square brackets"
            ))
        );
    }

    /// The same address inside its brackets is an authority.
    #[rstest]
    #[case("https://[fe80::1]/p")]
    #[case("https://[2001:db8::1]:8080/p")]
    fn a_bracketed_ipv6_authority_is_an_authority(#[case] target: &str) {
        assert_eq!(judge_request("GET", target), None);
    }
}
