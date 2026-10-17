// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::authority::{
    AUTHORITY_TUNNEL_HOST_EMPTY, AUTHORITY_TUNNEL_PORT_EMPTY, AUTHORITY_TUNNEL_PORT_INVALID,
    RFC_9110_9_3_6,
};
use crate::violations::request_target::{
    REQUEST_TARGET_ASTERISK_FORBIDDEN, REQUEST_TARGET_AUTHORITY_FORM_FORBIDDEN,
    REQUEST_TARGET_CONNECT_FORM_INVALID, REQUEST_TARGET_EMPTY, REQUEST_TARGET_FORM_AMBIGUOUS,
    REQUEST_TARGET_MALFORMED, REQUEST_TARGET_WHITESPACE_FORBIDDEN, RFC_9110_2_2, RFC_9110_7_1,
    RFC_9112_3_2, RFC_9112_3_2_3,
};
use crate::violations::uri::{
    RFC_9110_4_2_1, RFC_9110_4_2_2, RFC_9110_4_2_4, URI_HOST_EMPTY, URI_USERINFO_FORBIDDEN,
};
use crate::violations::ViolationDef;

/// The one finding of this rule the catalogue names: the asterisk sent with a
/// method that may not use it, which is the request *target* being in a
/// method-specific form and is stated once for every version of HTTP. The HTTP/2
/// and HTTP/3 pseudo-header rules declare the same entry for the same defect
/// spelled as a `:path`.
///
/// **The overlap is the last of them, and the only one that condemns nothing**:
/// a target deriving from the authority-form and the absolute-form at once is
/// reported as the ambiguity it is, because one of its two readings is
/// conforming and the request-line says nothing that chooses. With it this rule
/// declares an entry for every finding it makes.
///
/// **A port outside the transport's namespace is the fourth**, and it is the
/// destination's too: `port = *DIGIT` bounds nothing, so what refuses `70000` is
/// the sentence saying this method opens a *TCP* connection and the sixteen bits
/// TCP's registry uses. The HTTP/2 twin has read it that way since it was
/// converted; this rule had not read it at all.
///
/// **A CONNECT in some other form is the third**, and it is the mirror of the
/// second: § 7.1 forbids another method from reaching for CONNECT's form, and
/// RFC 9112 § 3.2.3 requires CONNECT to use it. Two directions, two sentences,
/// two ids — and this one can only ever have this declarer, because the
/// multiplexed versions cannot tell a basic CONNECT with a `:path` from RFC
/// 8441's extended one.
///
/// **Two of what it reports are not the target's at all**: a CONNECT naming a
/// port and no host, and one ending at the colon with no port, are the tunnel
/// destination's halves — the same two defects the HTTP/2 rule reads out of an
/// `:authority`, under the same ids and RFC 9110 § 9.3.6's sentences. The
/// element is spelled differently on the two versions and the requirement is
/// not, which is [`authority`](crate::violations::authority)'s to hold.
///
/// **The other half of that same MUST NOT is the second**: a host and port sent
/// with a method that is not CONNECT, which only a request-line can show — the
/// multiplexed versions reassemble an authority into the target without saying
/// where the client wrote it.
///
/// **Three more are the target's own**, and all three are an HTTP/1.x
/// request-line's alone: whitespace where no form admits any, a target of no
/// characters, and a target deriving from none of the four. Over the multiplexed
/// versions a capture holds the URI the transport reassembled, so none of them
/// has evidence to be read from there — which is why these three entries have
/// one declarer where the asterisk has three.
///
/// The rest of what this rule reports is about the request-*line* — a target
/// deriving from two forms at once, a CONNECT with half an authority — and
/// each of those is a reading of its own.
static DECLARED: &[&ViolationDef] = &[
    &REQUEST_TARGET_ASTERISK_FORBIDDEN,
    &REQUEST_TARGET_WHITESPACE_FORBIDDEN,
    &REQUEST_TARGET_EMPTY,
    &REQUEST_TARGET_MALFORMED,
    &REQUEST_TARGET_AUTHORITY_FORM_FORBIDDEN,
    &AUTHORITY_TUNNEL_HOST_EMPTY,
    &AUTHORITY_TUNNEL_PORT_EMPTY,
    &AUTHORITY_TUNNEL_PORT_INVALID,
    &REQUEST_TARGET_CONNECT_FORM_INVALID,
    &REQUEST_TARGET_FORM_AMBIGUOUS,
    &URI_HOST_EMPTY,
    &crate::violations::uri::URI_AUTHORITY_MISSING,
    &URI_USERINFO_FORBIDDEN,
];

/// Which of the four productions a request-target derives from.
///
/// The four are alternatives of one rule, and alternation is not exclusive: a
/// target derives from at least one of them or from none, and "none" is a
/// finding rather than a case to fall through.
// cite(RFC 9112 § 3.2, label: request-target forms): "request-target = origin-form / absolute-form / authority-form / asterisk-form"
#[derive(Debug, PartialEq, Eq)]
enum TargetForm<'a> {
    Origin,
    Absolute,
    /// Both halves are carried because both are `*`-quantified and the sentences
    /// asking for a name and a number are prose beside the grammar rather than
    /// the grammar: `port` is `*DIGIT` and `reg-name` is `*( unreserved /
    /// pct-encoded / sub-delims )`, so `example.com:`, `:443` and even `:` all
    /// derive from this production.
    ///
    /// `also_absolute` records that the same value derives from `absolute-form`
    /// as well, which decides how a finding about it can be worded.
    Authority {
        host: &'a str,
        port: &'a str,
        also_absolute: bool,
    },
    Asterisk,
}

impl TargetForm<'_> {
    /// What to call the form in a finding, in the specification's own words.
    fn named(&self) -> &'static str {
        match self {
            TargetForm::Origin => "origin-form (an absolute path and, if there is one, a query)",
            TargetForm::Absolute => "absolute-form (a full target URI)",
            TargetForm::Authority { .. } => "authority-form (a host and port)",
            TargetForm::Asterisk => "asterisk-form ('*')",
        }
    }
}

/// Which production this request-target derives from, or `None` when it derives
/// from no form at all.
///
/// The order is the reading order a recipient has: `"*"` and a leading `"/"` are
/// each unambiguous, and what is left is the pair a colon can open.
///
/// **That pair overlaps, and the overlap is wider than it looks.** `scheme` is
/// `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` and `hier-part` admits a rootless
/// path, so *any* value of the shape `<scheme>:<digits>` derives from
/// `absolute-URI` as well as from `uri-host ":" port` -- `example.com:443`, and
/// `tel:8005551212` and `urn:123` just as much. The grammar does not resolve it
/// and neither can a rule reading one request-line, so the ambiguity is carried
/// out to the caller in `also_absolute` and reported as what it is. What does
/// *not* overlap is a left half no `scheme` generates: `192.0.2.1:443` and
/// `[::1]:443` open with a digit and a bracket, and are a host and port and
/// nothing else.
// cite(RFC 9112 § 3.2.1, label: origin-form): "origin-form    = absolute-path [ "?" query ]"
// cite(RFC 9112 § 3.2.2, label: absolute-form): "absolute-form  = absolute-URI"
// cite(RFC 9112 § 3.2.3, label: authority-form): "authority-form = uri-host ":" port"
// cite(RFC 3986 § 4.3, label: absolute-URI): "absolute-URI  = scheme ":" hier-part [ "?" query ]"
//
// The asterisk's production is quoted from the collected grammar, which drags in
// the line under it: where § 3.2.4 prints it, `asterisk-form  = "*"` is nineteen
// characters once the double space is collapsed, below what a fragment can be.
// The `authority` on the tail is that next line and is read nowhere here.
// cite(RFC 9112 § A, label: asterisk-form): "asterisk-form = "*" authority = <authority, see [URI], Section 3.2>"
fn classify(target: &str) -> Option<TargetForm<'_>> {
    // The one-character production. What a method may do with it is the caller's
    // question; that it is the whole target is this one's.
    if target == "*" {
        return Some(TargetForm::Asterisk);
    }

    // `absolute-path` is `1*( "/" segment )`, so a target opening with any other
    // character derives from no `origin-form`. What is *inside* the path and
    // query is not read here: `request_target_no_fragment` and
    // `request_uri_percent_encoding_valid` are the rules that ask.
    // cite(RFC 9110 § 4.1, label: absolute-path): "absolute-path = 1*( "/" segment )"
    if target.starts_with('/') {
        return Some(TargetForm::Origin);
    }

    // The colon that could open either remaining form has to be in the first
    // component: past a "/", "?" or "#" a colon is ordinary data. A target with
    // none is a relative reference, which is not one of the four.
    // cite(RFC 3986 § 4.2): "A path segment that contains a colon character (e.g., "this:that") cannot be used as the first segment of a relative-path reference, as it would be mistaken for a scheme name."
    let first_component = &target[..target.find(['/', '?', '#']).unwrap_or(target.len())];
    let colon = first_component.find(':')?;

    // The scheme is the only part of an `absolute-URI` this rule reads: the
    // production admits a rootless path (`mailto:user@example.com`), so
    // requiring the "//" of an authority would report a target it generates.
    let also_absolute = crate::helpers::scheme::validate_scheme_name(&target[..colon]).is_ok();

    // `uri-host ":" port` with both halves as their own productions say -- which
    // is `Host`'s reader, one bracket stricter: the colon is required here.
    if let (host, Some(port)) = crate::helpers::authority::split_host_and_port(target) {
        if crate::helpers::authority::validate_host_and_optional_port(target).is_ok() {
            return Some(TargetForm::Authority {
                host,
                port,
                also_absolute,
            });
        }
    }

    also_absolute.then_some(TargetForm::Absolute)
}

pub struct RequestTargetFormValid;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_6335_6: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6335",
    section: Some("6"),
    url: "https://www.rfc-editor.org/rfc/rfc6335.html#section-6",
    note: "Port Number Ranges — the 16-bit namespace that bounds a CONNECT's port above, and the reserved edge values that are why `0` is not reported",
};
const RFC_9112_3_2_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("3.2.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.4",
    note: "asterisk-form: the server-wide OPTIONS request's target",
};

impl RuleMeta for RequestTargetFormValid {
    fn id(&self) -> &'static str {
        "request_target_form_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reads an HTTP/1.x request-line's request-target and asks two things: which of the four forms it derives from, and whether the method it was sent with may use that form.\n\n`request-target = origin-form / absolute-form / authority-form / asterisk-form` (RFC 9112 §3.2). A target derives from at least one of the four or from none, and \"none\" is reported: RFC 9110 §2.2 forbids a sender from generating a protocol element that matches no ABNF rule, and RFC 9112 §3.2 has the recipient of an invalid request-line answer 400 (Bad Request). An empty request-target is reported the same way, whatever the method — every one of the four derives at least one character.\n\n**Two of the forms belong to one method each.** RFC 9110 §7.1 states both and closes with \"These forms MUST NOT be used with other methods\": the asterisk is a server-wide OPTIONS request's target, and a host and port is a CONNECT's. So `GET *` and `GET 192.0.2.1:443` are reported, and so is a CONNECT whose target is a path, a full URI, or anything else that is not a host and port. The method is compared as written, because the method token is case-sensitive (RFC 9110 §9.1) — `connect` is not CONNECT and owns neither form.\n\n**A CONNECT's host and port are both required, and the grammar requires neither.** `authority-form = uri-host \":\" port` is built from two `*`-quantified productions: `port` is `*DIGIT` (RFC 3986 §3.2.3) and `reg-name` is `*( unreserved / pct-encoded / sub-delims )`, so `example.com:`, `:443` and even `:` all derive from it. The name and the number are asked for in prose — RFC 9112 §3.2.3's \"It consists of only the uri-host and port number of the tunnel destination, separated by a colon\" and its sentence sending the scheme's default port when the target URI elides one, and RFC 9110 §7.1's \"the host name and port number of the tunnel destination\". Each missing half is reported as itself; a target with no colon at all is reported as not being a host and port.\n\n**Some targets derive from two forms, and the finding says so rather than picking one.** `scheme` is `ALPHA *( ALPHA / DIGIT / \"+\" / \"-\" / \".\" )` and `hier-part` admits a rootless path, so anything shaped `<scheme>:<digits>` is an `absolute-URI` as well as a `uri-host \":\" port` — `example.com:443`, and `tel:8005551212` and `urn:123` exactly as much. Nothing in the request-line chooses between them, so the report states both readings: as a host and port it is a form only CONNECT may use, and as an absolute-URI it asks a proxy for a resource in a scheme named after the left half. Two recipients on one chain may route it two ways, and that is the finding. Where the left half is one no `scheme` generates — `192.0.2.1:443`, `[2001:db8::1]:443`, `:80` — there is no ambiguity and the report says outright that the form is CONNECT's.\n\n**Whitespace is reported on its own, and so is a CR, LF or FF.** RFC 9112 §3.2 excludes whitespace from the request-target by name, one paragraph below the four forms, and gives the reason: the request-line is malformed, and a recipient is asked not to autocorrect it because it might be deliberately crafted to bypass a security filter along the request chain. The check covers the wider class because no component of any of the four forms admits a CR, LF or FF either, and because this rule reads no path characters — without it, `/pa%0Dth` sent raw would pass as an ordinary absolute path.\n\n**An absolute-form target may not carry a userinfo.** RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in an `http` or `https` reference sent as a target URI. A capture records an origin-form target rebuilt from `Host`, copying the field's value whole, so a userinfo in the target is read as the client's own writing only where `Host` carries none; where it does, `host_userinfo_forbidden` reports the `Host` and this rule adds nothing beside it. The finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1).\n\n**Nor may it name no host.** RFC 9110 §4.2.1 and §4.2.2 forbid a sender to generate an `http` or `https` URI with an empty host identifier, so `GET http:///p` is reported. A capture writes exactly that value when it rebuilds an origin-form target beside a `Host` that is absent, empty, repeated or invalid (RFC 9112 §3.3), so the finding is made only beside one `Host` naming a host and port, which a reconstruction would have written into the target. A target naming no authority at all (`GET http:/h.example/p`) fails the two schemes' own grammars; a reconstruction always writes the `//`, so that one is reported whatever `Host` says.\n\n**What this rule does not decide.**\n\n- **Whether origin-form or absolute-form was the right choice.** §3.2.1 requires the absolute path and query when the request goes directly to an origin server, and §3.2.2 requires the full target URI when it goes to a proxy — and no captured message says which the client believed it was addressing. Both are therefore accepted from every method other than CONNECT. §3.2.2's \"A server MUST accept the absolute-form in requests even though most HTTP/1.1 clients will only send the absolute-form to a proxy\" is why that silence is the right answer rather than a tolerance.\n- **What is inside a path, query or scheme.** A leading `/` is the whole of the origin-form test here; `request_target_no_fragment` and `request_uri_percent_encoding_valid` read the characters. A scheme is checked for being a scheme, not for being one anybody serves.\n- **Anything sent over HTTP/2 or HTTP/3.** Those versions carry the request target's components in pseudo-header fields, where the asterisk is a `:path` value (RFC 9113 §8.3.1, RFC 9114 §4.3.1) and a CONNECT's destination is an `:authority` with no `:path` at all. A capture of such a request holds the target URI its transport reassembled, not a request-target, so an asterisk arrives inside an authority and measuring it against these productions would report the reassembly rather than the sender. `http2_pseudo_headers_valid` and `http3_pseudo_headers_valid` are the rules that read pseudo-header fields, and the second of them asks §7.1's question about the asterisk in its own version's terms.\n- **A CONNECT this proxy itself handled.** A CONNECT request is answered by the tunnel and never becomes a transaction here, so the CONNECT findings above are reachable only in a capture recorded elsewhere and read back in."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9112_3_2,
            RFC_9112_3_2_3,
            RFC_9112_3_2_4,
            RFC_9110_7_1,
            RFC_9110_2_2,
            // Where the two components a CONNECT names are required, once for
            // every version: the entries this rule borrows for a target with
            // half an authority carry its sentences, so the docs name it here.
            RFC_9110_9_3_6,
            // The width the port number is measured against, which no HTTP
            // document states: § 9.3.6 says a server rejects an invalid port and
            // this is what says which numbers those are.
            RFC_6335_6,
            RFC_9110_4_2_1,
            RFC_9110_4_2_2,
            RFC_9110_4_2_4,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// Every sentence read here is addressed to the client that generated the
    /// request-line, so the rule has to run on a capture whose upstream never
    /// answered as well as on a complete exchange: the request-line was already
    /// wrong when it was sent.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("Request"),
                snippet: "OPTIONS * HTTP/1.1\nCONNECT www.example.com:80 HTTP/1.1\nGET /where?q=now HTTP/1.1\nGET http://www.example.org/pub/WWW/TheProject.html HTTP/1.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Request"),
                snippet: "GET * HTTP/1.1\nGET 192.0.2.1:443 HTTP/1.1\nGET example.com:443 HTTP/1.1\nCONNECT /not-a-host-and-port HTTP/1.1\nCONNECT www.example.com: HTTP/1.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "Nothing where the element goes: every one of the four forms derives at \
                     least one character",
                ),
                snippet: "GET  HTTP/1.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "`port` is `*DIGIT` and bounds nothing, so the grammar admits a number \
                     the transport has no room for",
                ),
                snippet: "CONNECT example.com:70000 HTTP/1.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "A space a user agent failed to encode out of a hypertext reference, \
                     which a recipient is asked not to autocorrect",
                ),
                snippet: "GET /a path with spaces HTTP/1.1",
            },
        ]
    }
}

impl Rule for RequestTargetFormValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // **`tx.request.uri` is the target URI on every version, and this
            // gate does not separate it from a request-target.** It was written
            // as though it did: the note here used to say the four forms are a
            // request-line's and that a version 1 message therefore carries one.
            // A capture records § 3.3's reconstruction, and two of the four
            // forms are reconstructed on HTTP/1.x exactly as all of them are on
            // the multiplexed versions -- an origin-form target arrives as an
            // absolute URI built from `Host`, and a server-wide OPTIONS as the
            // origin with nothing after it. So `https://example.com/p` is what a
            // client talking to a proxy wrote in absolute-form and what a client
            // inside a tunnel wrote as `/p`, and nothing in the record chooses.
            // The three entries below that are read out of a request-line --
            // whitespace inside the target, a target of no characters, a target
            // deriving from none of the four -- have no evidence to be read from
            // when the target was reconstructed, which is most of the traffic
            // there is.
            //
            // **What the gate still buys is the two forms that are recorded
            // verbatim.** An absolute-form target is the target URI and is
            // written as the sender wrote it; a CONNECT's authority-form target
            // likewise. Over HTTP/2 and HTTP/3 the same authority arrives inside
            // a reassembly and the pseudo-header rules read it there, so
            // measuring it here as well would draw one conclusion twice.
            //
            // The gate is the major digit, which is the digit the first sentence
            // below gives the meaning to, so both HTTP/1.0 and HTTP/1.1 are measured
            // and `HTTP/1x` is nobody's version. Quoting RFC 9112 § 1's "HTTP/1.1
            // message syntax" here would argue for a narrower gate than the one
            // written: § 2.3 is the sentence that says HTTP/1.**x**. The test was a
            // `starts_with("HTTP/1.")` hand copy of the production until
            // 2026-08-03; `http_version` owns it now, and reads the digit rather
            // than the prefix a writer happened to choose.
            // cite(RFC 9110 § 2.5): "The first digit (major version) indicates the messaging syntax"
            // cite(RFC 9110 § 7.1): "For historical reasons, the parsed target URI components, collectively referred to as the "request target", are sent within the message control data and the Host header field"
            // cite(RFC 9110 § 7.1): "This reconstruction is specific to each major protocol version."
            // cite(RFC 9112 § 2.3): "The version of an HTTP/1.x message is indicated by an HTTP-version field in the start-line."
            // cite(RFC 9112 § 2.3, label: HTTP-version): "HTTP-version  = HTTP-name "/" DIGIT "." DIGIT"
            // cite(RFC 9113 § 8.3.1): "A request in asterisk form (for OPTIONS) includes the value '*' for the ":path" pseudo-header field."
            // cite(RFC 9113 § 8.3.1): "Note that request targets for CONNECT or asterisk-form OPTIONS requests never include authority information"
            // cite(RFC 9114 § 4.3.1): "An OPTIONS request that does not include a path component includes the value * (ASCII 0x2a) for the :path pseudo-header field"
            if !crate::http_version::is_major(&tx.request.version, 1) {
                return None;
            }

            // The method decides which forms are open to this request, and it is
            // matched as written: a `connect` is not a CONNECT with a typo, it is a
            // method nobody has defined, and the two method-specific forms belong to
            // the two methods that are.
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            let method = tx.request.method.as_str();
            let target = tx.request.uri.as_str();

            // A request-target read back from a capture can hold characters that
            // print as nothing or, worse, print as something else -- an escape
            // sequence in a finding is a finding nobody can read. Rendered once, for
            // every message below.
            let shown = crate::helpers::shown::shown_in_finding(target);

            // Asked before the forms, so that the answer names the character rather
            // than the production it fell out of. The class measured is the wider
            // one: § 5.6.3's whitespace is SP and HTAB, and `is_ascii_whitespace`
            // adds CR, LF and FF -- which belong here because no component of any of
            // the four admits them either. `request_uri_percent_encoding_valid`
            // now reads the characters inside the target and reports every one no
            // URI is composed from, whitespace among them, so a space over HTTP/1.x
            // draws a finding from each of us -- and they say different things. That
            // one is about the alphabet a URI is written in, on every version; this
            // one is about the request-line, which is why it names the malformed
            // start-line and the recipient asked not to autocorrect it.
            // cite(RFC 9112 § 3.2): "No whitespace is allowed in the request-target."
            // cite(RFC 9112 § 3.2): "Unfortunately, some user agents fail to properly encode or exclude whitespace found in hypertext references, resulting in those disallowed characters being sent as the request-target in a malformed request-line."
            // cite(RFC 9112 § 3.2): "A recipient SHOULD NOT attempt to autocorrect and then process the request without a redirect, since the invalid request-line might be deliberately crafted to bypass security filters along the request chain."
            // cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
            if let Some(ws) = target.chars().find(|c| c.is_ascii_whitespace()) {
                return Some(ctx.report_with(
                    &REQUEST_TARGET_WHITESPACE_FORBIDDEN,
                    format!(
                        "Request-target '{shown}' contains '{}', and no whitespace is allowed in a request-target -- nor a CR, LF or FF, which no component of any of the four forms admits. The request-line carrying it is malformed, and a recipient is asked not to autocorrect it, since a request-line like this one might be deliberately crafted to bypass a security filter along the request chain",
                        crate::helpers::shown::shown_in_finding(&ws.to_string())
                    ),
                ));
            }

            // A property of the target and of no method, so it is asked before the
            // method-specific readings: every one of the four derives at least one
            // character.
            // cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
            // cite(RFC 9112 § 3.2): "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded."
            if target.is_empty() {
                return Some(ctx.report_with(
                    &REQUEST_TARGET_EMPTY,
                    "Request carries an empty request-target. Every one of the four forms derives at least one character -- an absolute path opens with '/', an absolute-URI has a scheme and its colon, a host and port has the colon between them, and the asterisk is itself -- so the empty string is none of them and the request-line naming it is invalid".into(),
                ));
            }

            let form = classify(target);

            // Both method-specific forms are covered by one MUST NOT, written in the
            // version-independent document where the request target's components are
            // defined rather than in either version's syntax.
            // cite(RFC 9110 § 7.1): "There are two unusual cases for which the request target components are in a method-specific form"
            // cite(RFC 9110 § 7.1): "These forms MUST NOT be used with other methods."
            // The judge yields the defect the catalogue names beside the wording.
            // Every arm has one now, so the pair is a `&ViolationDef` and not an
            // `Option` of one: the half-converted shape `expect_header_valid`
            // settled is gone from here, and with it the arm that reported at the
            // rule's own severity.
            let (def, message): (&'static ViolationDef, String) = match (&form, method) {
                // A CONNECT is judged against the one form it may be in, whichever of
                // the others it is in instead -- and against the *contents* of that
                // form, because both halves of `uri-host ":" port` are `*`-quantified
                // and derive nothing at all: the name and the number are asked for in
                // prose, in these three sentences.
                // cite(RFC 9110 § 7.1): "For CONNECT (Section 9.3.6), the request target is the host name and port number of the tunnel destination, separated by a colon."
                // cite(RFC 9112 § 3.2.3): "It consists of only the uri-host and port number of the tunnel destination, separated by a colon (":")."
                // cite(RFC 9112 § 3.2.3): "When making a CONNECT request to establish a tunnel through one or more proxies, a client MUST send only the host and port of the tunnel destination as the request-target."
                (Some(TargetForm::Authority { host: "", .. }), "CONNECT") => (
                    &AUTHORITY_TUNNEL_HOST_EMPTY,
                    format!(
                        "CONNECT request-target '{shown}' names no host. `uri-host` derives the empty string -- `reg-name` is `*( unreserved / pct-encoded / sub-delims )` -- so the grammar admits this, and the tunnel destination is a host name and a port number, of which a recipient here has at most one"
                    ),
                ),
                // The port is `*DIGIT`, so the colon alone satisfies the grammar and
                // the number is again the prose's, in the sentence that says what a
                // client does when the target URI has no port to copy.
                // cite(RFC 9112 § 3.2.3): "The client obtains the host and port from the target URI's authority component, except that it sends the scheme's default port if the target URI elides the port."
                (Some(TargetForm::Authority { port: "", .. }), "CONNECT") => (
                    &AUTHORITY_TUNNEL_PORT_EMPTY,
                    format!(
                        "CONNECT request-target '{shown}' carries the port's delimiter and no port. `port` is `*DIGIT`, so the grammar admits this, and a client with no port to copy sends the scheme's default one -- a recipient reading this has a host and no number to open the tunnel on"
                    ),
                ),
                // The number is inside the grammar and outside the transport.
                // `port` is `*DIGIT` and bounds nothing, so what refuses `70000`
                // is that this method opens a TCP connection to the host and
                // port — sixteen bits of namespace — and that a server is
                // required to reject a request targeting an invalid port number.
                // The same reading the HTTP/2 twin makes of an `:authority`, and
                // the same reader carrying the width; `0` is inside the
                // namespace and is not reported.
                // cite(RFC 9112 § 3.2.3): "When making a CONNECT request to establish a tunnel through one or more proxies, a client MUST send only the host and port of the tunnel destination as the request-target."
                // cite(RFC 6335 § 6): "TCP, UDP, UDP-Lite, SCTP, and DCCP use 16-bit namespaces for their port number registries."
                (Some(TargetForm::Authority { port, .. }), "CONNECT")
                    if crate::helpers::authority::port_number(port).is_none() =>
                {
                    (
                        &AUTHORITY_TUNNEL_PORT_INVALID,
                        format!(
                            "CONNECT request-target '{shown}' targets the port '{port}', and a TCP port number is one of 65536 values: `port` is `*DIGIT` and bounds nothing, so the number is the transport's to refuse and a server is required to reject a CONNECT targeting an invalid one"
                        ),
                    )
                }
                (Some(TargetForm::Authority { .. }), "CONNECT") => return None,
                (Some(other), "CONNECT") => (
                    &REQUEST_TARGET_CONNECT_FORM_INVALID,
                    format!(
                        "CONNECT request-target '{shown}' is {}, and a CONNECT sends only the host and port of the tunnel destination, separated by a colon. A recipient has nowhere to open the tunnel to",
                        other.named()
                    ),
                ),
                (None, "CONNECT") => (
                    &REQUEST_TARGET_MALFORMED,
                    format!(
                        "CONNECT request-target '{shown}' derives from none of the four forms, and a CONNECT sends only the host and port of the tunnel destination, separated by a colon. A recipient has nowhere to open the tunnel to"
                    ),
                ),

                // The one arm the catalogue names. § 7.1's two sentences are on the
                // entry; what stays here is HTTP/1.1's own account of the form, which
                // is where the *asterisk-form* production and its MUST are written.
                // cite(RFC 9112 § 3.2.4): "The "asterisk-form" of request-target is only used for a server-wide OPTIONS request"
                // cite(RFC 9112 § 3.2.4): "When a client wishes to request OPTIONS for the server as a whole, as opposed to a specific named resource of that server, the client MUST send only "*" (%x2A) as the request-target."
                (Some(TargetForm::Asterisk), m) if m != "OPTIONS" => (
                    &REQUEST_TARGET_ASTERISK_FORBIDDEN,
                    format!(
                        "Asterisk-form request-target '*' was sent with method '{m}'. The asterisk is the request target of a server-wide OPTIONS request and of nothing else, and the two method-specific forms must not be used with other methods, so '{m} *' names nothing for the request to be applied to"
                    ),
                ),

                // The value derives from `absolute-URI` as well, so the finding is the
                // disagreement rather than a verdict on which reading was meant: the
                // request-line says nothing that chooses, and the two readings send
                // the request to two different places.
                // cite(RFC 9112 § 3.2.3): "The "authority-form" of request-target is only used for CONNECT requests"
                (
                    Some(TargetForm::Authority {
                        host,
                        port,
                        also_absolute: true,
                    }),
                    m,
                ) => (
                    &REQUEST_TARGET_FORM_AMBIGUOUS,
                    format!(
                        "Request-target '{shown}' was sent with method '{m}' and derives from two of the four forms: as a host and port it is the host '{host}' on port '{port}', which is a CONNECT's request target and no other method's, and as an absolute-URI it asks a proxy for a resource in a scheme named '{host}'. Nothing else in the request-line chooses between them, so two recipients on the same chain may route it two ways"
                    ),
                ),
                // No `scheme` generates this left half, so the value is a host and
                // port and nothing else -- and it is CONNECT's.
                // cite(RFC 9112 § 3.2.3): "The "authority-form" of request-target is only used for CONNECT requests"
                (Some(TargetForm::Authority { .. }), m) => (
                    &REQUEST_TARGET_AUTHORITY_FORM_FORBIDDEN,
                    format!(
                        "Authority-form request-target '{shown}' was sent with method '{m}'. The host-and-port form is a CONNECT's request target and no other method's, and the two method-specific forms must not be used with other methods"
                    ),
                ),

                // Neither remaining form is method-specific, and which of them a
                // client owes is decided by something no message states: origin-form
                // is what a request made directly to an origin server carries and
                // absolute-form is what a request made to a proxy carries, and a
                // capture does not say which the client believed it was addressing.
                // So both are accepted from every other method -- and a server is
                // required to accept the absolute-form whether or not it is a proxy,
                // which is the sentence that makes silence the right answer here
                // rather than a tolerance.
                // cite(RFC 9112 § 3.2.1): "When making a request directly to an origin server, other than a CONNECT or server-wide OPTIONS request (as detailed below), a client MUST send only the absolute path and query components of the target URI as the request-target."
                // cite(RFC 9112 § 3.2.2): "When making a request to a proxy, other than a CONNECT or server-wide OPTIONS request (as detailed below), a client MUST send the target URI in "absolute-form" as the request-target."
                // cite(RFC 9112 § 3.2.2): "A server MUST accept the absolute-form in requests even though most HTTP/1.1 clients will only send the absolute-form to a proxy."
                (Some(_), _) => return None,

                // The four are alternatives of one production, so a value deriving
                // from none of them is not an odd request-target: it is a
                // request-line a recipient is asked to answer 400 to.
                // cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
                // cite(RFC 9112 § 3.2): "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded."
                (None, _) => (
                    &REQUEST_TARGET_MALFORMED,
                    format!(
                        "Request-target '{shown}' derives from none of the four forms: it is not an absolute path, not a full target URI with a scheme, not a host and port, and not the asterisk. The request-line carrying it is invalid, and a recipient is asked to answer 400 (Bad Request) rather than guess which was meant"
                    ),
                ),
            };

            Some(ctx.report_with(def, message))
        };
        let mut out = Vec::from_iter(finding());
        out.extend(target_userinfo(tx, ctx));
        out.extend(target_empty_host(tx, ctx));
        out.extend(target_authority_missing(tx, ctx));
        out
    }
}

/// An absolute-form target that is an `http` or `https` reference carrying a
/// userinfo, unless the record could have rebuilt it from `Host`.
///
/// **The version gate is the one above, for the same reason.** Over HTTP/2 and
/// HTTP/3 the authority arrives in `:authority`, whose own sentence
/// `authority_userinfo_forbidden` reads, and the target is its reassembly.
///
/// **A userinfo in `Host` is that field's finding, and this one stays quiet
/// beside it.** A capture rebuilds an origin-form target from `Host` and copies
/// the field's value whole, so a target carrying the same credential may be the
/// reconstruction rather than anything the client wrote in its request-line;
/// `host_userinfo_forbidden` names it in the field that certainly carried it.
/// With `Host` clean, a userinfo in the target can only have been written
/// there, which only the absolute form can do.
///
/// Read beside the form walk rather than inside it: a userinfo is no defect of
/// the form, and the walk's findings are about something else.
// cite(RFC 9110 § 4.2.4): "A sender MUST NOT generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated within a message as a target URI or field value."
// cite(RFC 9112 § 3.3): "The target URI is the request-target when the request-target is in absolute-form."
fn target_userinfo(
    tx: &crate::http_transaction::HttpTransaction,
    ctx: &crate::rules::RuleContext<'_>,
) -> Option<Violation> {
    if !crate::http_version::is_major(&tx.request.version, 1) {
        return None;
    }
    let target = tx.request.uri.as_str();
    crate::helpers::scheme::scheme_prefix(target)?;
    let userinfo = crate::helpers::authority::http_reference_userinfo(target)?;
    let host_carries_one =
        crate::helpers::headers::field_lines_as_written(&tx.request.headers, "host")
            .iter()
            .any(|line| line.contains('@'));
    if host_carries_one {
        return None;
    }
    Some(ctx.report_with(&URI_USERINFO_FORBIDDEN, userinfo.message("Request target")))
}

/// An absolute-form target that is an `http` or `https` reference naming no
/// host, unless the record could have rebuilt it from `Host`.
///
/// **The reconstruction writes exactly this value.** A capture states an
/// origin-form target as § 3.3's target URI, whose authority is `Host`'s
/// value, and an absent, empty, repeated or invalid `Host` leaves that
/// authority empty: `GET /p` beside no `Host` is recorded as `http:///p`, and
/// the client wrote no URI at all. So the finding is made only beside one
/// `Host` line naming a host and port, which a reconstruction would have
/// written into the target; with that `Host`, an empty host in the target can
/// only have been written there. A `Host` that is missing, empty or invalid is
/// that field's own finding.
///
/// The version gate is `target_userinfo`'s, for its reason: over HTTP/2 and
/// HTTP/3 the target is the reassembly of pseudo-header fields, which
/// `http2_pseudo_headers_valid` reads.
// cite(RFC 9110 § 4.2.1): "A sender MUST NOT generate an "http" URI with an empty host identifier."
// cite(RFC 9110 § 4.2.2): "A sender MUST NOT generate an "https" URI with an empty host identifier."
fn target_empty_host(
    tx: &crate::http_transaction::HttpTransaction,
    ctx: &crate::rules::RuleContext<'_>,
) -> Option<Violation> {
    if !crate::http_version::is_major(&tx.request.version, 1) {
        return None;
    }
    let target = tx.request.uri.as_str();
    crate::helpers::scheme::scheme_prefix(target)?;
    let empty = crate::helpers::authority::http_reference_empty_host(target)?;
    if !crate::helpers::authority::host_names_an_authority(&tx.request.headers) {
        return None;
    }
    Some(ctx.report_with(&URI_HOST_EMPTY, empty.message("Request target")))
}

/// An HTTP/1.x absolute-form target that is an `http` or `https` reference
/// naming no authority: `GET http:/h.example/p`.
///
/// No `Host` guard is needed, unlike [`target_empty_host`]: a capture rebuilds
/// a target as `scheme "://" authority path`, so a target without the `//` is
/// one the client wrote.
// cite(RFC 9110 § 4.2.1): "http-URI = "http" "://" authority path-abempty [ "?" query ]"
fn target_authority_missing(
    tx: &crate::http_transaction::HttpTransaction,
    ctx: &crate::rules::RuleContext<'_>,
) -> Option<Violation> {
    if !crate::http_version::is_major(&tx.request.version, 1) {
        return None;
    }
    let missing =
        crate::helpers::authority::http_reference_authority_missing(tx.request.uri.as_str())?;
    Some(ctx.report_with(
        &crate::violations::uri::URI_AUTHORITY_MISSING,
        missing.message("Request target"),
    ))
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RequestTargetFormValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// A value that derives from both the authority-form and the absolute-form
    /// reports the ambiguity rather than either reading of it: `example.com` is
    /// a `scheme` as well as a `reg-name`, and nothing else in the request-line
    /// chooses. The unambiguous case beside it — a left half no `scheme` can
    /// open — is the entry that says the MUST NOT was broken.
    #[rstest]
    #[case("example.com:443", "request_target_form_ambiguous")]
    #[case("tel:8005551212", "request_target_form_ambiguous")]
    #[case("192.0.2.1:443", "request_target_authority_form_forbidden")]
    fn an_overlap_reports_the_ambiguity_and_not_a_verdict(
        #[case] target: &str,
        #[case] violation: &str,
    ) {
        let rule = RequestTargetFormValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "GET".into();
        tx.request.uri = target.into();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, violation, "{target}");
        // The ambiguous one carries no citation, because no sentence is known to
        // have been broken; its neighbour carries § 7.1's.
        assert_eq!(
            v.cite.is_some(),
            violation != "request_target_form_ambiguous",
            "{target}"
        );
    }

    /// The port a tunnel cannot be opened on. `port = *DIGIT` bounds nothing, so
    /// the number answers to the transport this method names — and `0` is inside
    /// that namespace, a reserved value rather than an invalid one.
    #[rstest]
    #[case("example.com:70000", Some("authority_tunnel_port_invalid"))]
    #[case(
        "example.com:99999999999999999999",
        Some("authority_tunnel_port_invalid")
    )]
    #[case("example.com:0", None)]
    #[case("example.com:65535", None)]
    fn a_port_outside_the_transports_namespace_is_reported(
        #[case] target: &str,
        #[case] violation: Option<&str>,
    ) {
        let rule = RequestTargetFormValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "CONNECT".into();
        tx.request.uri = target.into();
        let finding = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        match violation {
            Some(id) => assert_eq!(finding.expect("a finding").violation, id, "{target}"),
            None => assert!(finding.is_none(), "{target}"),
        }
    }

    /// A CONNECT whose target is one of the other three forms names no tunnel
    /// destination. `_invalid` rather than `_malformed`: the value derives from
    /// a form, and from the wrong one — where a target deriving from none of the
    /// four is the same defect whatever method carried it.
    #[rstest]
    #[case("/path", "request_target_connect_form_invalid")]
    #[case("https://example.com/", "request_target_connect_form_invalid")]
    #[case("*", "request_target_connect_form_invalid")]
    #[case("example.com", "request_target_malformed")]
    fn a_connect_in_another_form_names_no_destination(
        #[case] target: &str,
        #[case] violation: &str,
    ) {
        let rule = RequestTargetFormValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "CONNECT".into();
        tx.request.uri = target.into();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, violation, "{target}");
    }

    /// A CONNECT with half an authority answers to the tunnel destination's ids,
    /// which the HTTP/2 rule reports for the same two shapes out of an
    /// `:authority` — the element is spelled differently on the two versions and
    /// § 9.3.6's sentences are not.
    #[rstest]
    #[case(":80", "authority_tunnel_host_empty")]
    #[case(":", "authority_tunnel_host_empty")]
    #[case("example.com:", "authority_tunnel_port_empty")]
    fn a_connect_with_half_an_authority_answers_to_the_destinations_ids(
        #[case] target: &str,
        #[case] violation: &str,
    ) {
        let rule = RequestTargetFormValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "CONNECT".into();
        tx.request.uri = target.into();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, violation, "{target}");
        assert!(v.cite.is_some(), "{}", v.message);
    }

    /// The two halves of one sentence are two ids: an operator who accepts
    /// `GET example.com:443` from some client has no reason to accept `GET *`
    /// with it, and a capture shows which of the two arrived.
    #[rstest]
    #[case("GET", "192.0.2.1:443", "request_target_authority_form_forbidden")]
    #[case("GET", ":80", "request_target_authority_form_forbidden")]
    #[case("GET", "*", "request_target_asterisk_forbidden")]
    fn the_two_method_specific_forms_are_two_entries(
        #[case] method: &str,
        #[case] target: &str,
        #[case] violation: &str,
    ) {
        let rule = RequestTargetFormValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = method.into();
        tx.request.uri = target.into();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, violation, "{method} {target}");
        assert!(v.cite.is_some(), "{}", v.message);
    }

    /// § 4.2.4 on the target, read where the record can say who wrote it: an
    /// HTTP/1.x absolute-form target beside a `Host` with no userinfo of its
    /// own. A `Host` carrying one is `host_userinfo_forbidden`'s, and the
    /// target may be its reconstruction; HTTP/2's is `:authority`'s.
    #[rstest]
    #[case::absolute_form("http://user:s3cret@example.com/p", "HTTP/1.1", None, true)]
    #[case::https_on_1_0("https://user@example.com/p", "HTTP/1.0", None, true)]
    #[case::beside_a_clean_host("http://u@example.com/p", "HTTP/1.1", Some("example.com"), true)]
    #[case::host_carries_it("http://u@example.com/p", "HTTP/1.1", Some("u@example.com"), false)]
    #[case::second_version("https://u@example.com/p", "HTTP/2.0", None, false)]
    #[case::other_scheme("ftp://u@example.com/f", "HTTP/1.1", None, false)]
    #[case::rootless("mailto:user@example.com", "HTTP/1.1", None, false)]
    #[case::at_in_path("http://example.com/~u@x", "HTTP/1.1", None, false)]
    #[case::origin_form("//u@example.com/p", "HTTP/1.1", None, false)]
    fn a_userinfo_in_an_absolute_form_target_is_reported(
        #[case] uri: &str,
        #[case] version: &str,
        #[case] host: Option<&str>,
        #[case] reported: bool,
    ) {
        let rule = RequestTargetFormValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "GET".into();
        tx.request.uri = uri.into();
        tx.request.version = version.into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&Vec::from_iter(
            host.map(|h| ("host", h)),
        ));
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .into_iter()
        .filter(|v| v.violation == "uri_userinfo_forbidden")
        .collect();
        assert_eq!(found.len(), usize::from(reported), "{uri}: {found:?}");
        if let Some(v) = found.first() {
            assert_eq!(v.party, Some(crate::lint::Party::Client));
            assert!(!v.message.contains("s3cret"), "{}", v.message);
            assert!(v.message.starts_with("Request target '"), "{}", v.message);
        }
    }

    fn judge(method: &str, uri: &str, version: &str) -> Option<String> {
        let rule = RequestTargetFormValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = method.into();
        tx.request.uri = uri.into();
        tx.request.version = version.into();

        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
        .map(|v| {
            assert_eq!(v.rule, "request_target_form_valid");
            v.message
        })
    }

    #[rstest]
    // The specification's own examples, which are what set the boundary here:
    // §3.2.1's, §3.2.2's, §3.2.3's and §3.2.4's request-lines all stay clean.
    #[case("GET", "/where?q=now")]
    #[case("GET", "http://www.example.org/pub/WWW/TheProject.html")]
    #[case("CONNECT", "www.example.com:80")]
    #[case("OPTIONS", "*")]
    // An OPTIONS naming a resource is not the server-wide form and is not asked
    // to be.
    #[case("OPTIONS", "/resource")]
    // An `absolute-URI` need not be hierarchical, so a rootless one derives from
    // absolute-form. It used to be reported as a host and port.
    #[case("GET", "mailto:user@example.com")]
    // A colon past the first component is data, and the value is a path.
    #[case("GET", "/v1/entities/x:batchGet")]
    // An empty segment is a segment: `absolute-path = 1*( "/" segment )`.
    #[case("GET", "//evil.example/p")]
    // A bracketed IPv6 literal with its port is a `uri-host ":" port`.
    #[case("CONNECT", "[2001:db8::1]:443")]
    // Not ASCII, and not a form either -- `café` is no `scheme` (the production
    // is `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`) and no `reg-name`, so the
    // three byte-slicing steps of the classification have to reach that verdict
    // rather than a panic. The path case is an origin-form and stays clean for
    // the same reason `/v1/entities/x:batchGet` does: this rule reads no path
    // characters.
    #[case("GET", "/café")]
    // One character past the port and the overlap is gone: `port` is `*DIGIT`,
    // so `443/x` is no port and the value can only be the `absolute-URI`. The
    // asymmetry with `example.com:443` is the grammar's, not a tolerance.
    #[case("GET", "example.com:443/x")]
    // `absolute-URI` carries no fragment, and a `#` here is
    // `request_target_no_fragment`'s finding rather than a form question.
    #[case("GET", "http://example.com/p#frag")]
    fn accepted(#[case] method: &str, #[case] uri: &str) {
        assert_eq!(judge(method, uri, "HTTP/1.1"), None);
    }

    #[rstest]
    #[case("GET", "*", "server-wide OPTIONS")]
    #[case("POST", "*", "server-wide OPTIONS")]
    // The method is matched as written, so a lowercase spelling is a method that
    // owns neither of the two forms.
    #[case("options", "*", "server-wide OPTIONS")]
    // Derives from both forms: `example.com` is a `scheme` as well as a
    // `reg-name`, and `443` is a `path-rootless` as well as a `port`.
    #[case("GET", "example.com:443", "derives from two of the four forms")]
    #[case("connect", "example.com:443", "derives from two of the four forms")]
    // The same overlap, with nothing host-like about the left half -- and the
    // report has to say the same thing about it, or the rule is reading the dot.
    #[case("GET", "tel:8005551212", "derives from two of the four forms")]
    #[case("GET", "urn:123", "derives from two of the four forms")]
    // No `scheme` opens with a digit or a bracket, so these derive from the
    // host-and-port form alone and the finding can say so outright. They answer
    // to the *other* half of § 7.1's MUST NOT — the entry the asterisk's sibling
    // in the catalogue, and the id an operator silences separately from it.
    #[case("GET", "192.0.2.1:443", "host-and-port form is a CONNECT's")]
    #[case("GET", "[2001:db8::1]:443", "host-and-port form is a CONNECT's")]
    // `uri-host` derives the empty string, so this is an authority-form with no
    // host in it -- and `:80` is no `absolute-URI` either, since `scheme`'s
    // leading `ALPHA` is not optional.
    #[case("GET", ":80", "host-and-port form is a CONNECT's")]
    #[case("CONNECT", ":80", "names no host")]
    #[case("CONNECT", ":", "names no host")]
    #[case("CONNECT", "/path", "host and port of the tunnel destination")]
    #[case(
        "CONNECT",
        "https://example.com/",
        "host and port of the tunnel destination"
    )]
    #[case("CONNECT", "*", "host and port of the tunnel destination")]
    // No colon at all: not a `uri-host ":" port`, and not any other form either.
    #[case("CONNECT", "example.com", "host and port of the tunnel destination")]
    // The colon is there and the port is not. `port = *DIGIT` derives that; the
    // prose asking for a number is what does not.
    #[case("CONNECT", "example.com:", "delimiter and no port")]
    // An empty request-target is one finding whatever the method, so the CONNECT
    // wording does not take it over.
    #[case("GET", "", "empty request-target")]
    #[case("CONNECT", "", "empty request-target")]
    #[case("GET", "resource/x", "none of the four forms")]
    #[case("GET", "foo|bar", "none of the four forms")]
    // A scheme has to begin with a letter, so this derives from no
    // `absolute-URI`, and `1foo` with a `bar` after the colon is no host and
    // port either.
    #[case("GET", "1foo:bar", "none of the four forms")]
    #[case("GET", "café:80", "none of the four forms")]
    #[case("GET", "/pa th", "no whitespace is allowed")]
    #[case("GET", "http://exa mple.org/", "no whitespace is allowed")]
    // The wider class: a CR in an origin-form target is not `pchar` either, and
    // nothing else in this rule reads a path's characters.
    #[case("GET", "/pa\rth", "no whitespace is allowed")]
    #[case("GET", "/pa\nth", "no whitespace is allowed")]
    fn reported(#[case] method: &str, #[case] uri: &str, #[case] expected: &str) {
        let message = judge(method, uri, "HTTP/1.1").expect("a finding");
        assert!(
            message.contains(expected),
            "expected {expected:?} in {message:?}"
        );
    }

    #[rstest]
    // Both the value and the offending character are rendered, because a finding
    // is unreadable either way round: a character that prints as nothing leaves
    // an empty pair of quotes, and one that prints as an escape sequence takes
    // the rest of the line with it.
    #[case("GET", "/pa\tth", "\\t")]
    #[case("GET", "/pa\rth", "\\r")]
    #[case("GET", "foo\u{1b}[2Jbar", "\\u{1b}")]
    #[case("GET", "foo\u{7}bar", "\\u{7}")]
    fn a_character_that_prints_as_nothing_survives_into_the_finding(
        #[case] method: &str,
        #[case] uri: &str,
        #[case] expected: &str,
    ) {
        let message = judge(method, uri, "HTTP/1.1").expect("a finding");
        assert!(message.contains(expected), "{message}");
    }

    #[rstest]
    // Over HTTP/2 and HTTP/3 the capture holds the target URI the transport
    // reassembled from pseudo-header fields. An asterisk arrives inside it, and
    // measuring the result against the request-line's productions would report
    // the reassembly: `https://example.com*` is neither an authority-form nor an
    // asterisk-form, and the sender wrote neither.
    #[case("GET", "https://example.com*", "HTTP/2.0")]
    #[case("GET", "https://example.com*", "HTTP/3.0")]
    #[case("GET", "example.com:443", "HTTP/2.0")]
    #[case("GET", "example.com:443", "HTTP/3.0")]
    #[case("GET", "", "HTTP/3.0")]
    fn a_version_with_no_request_line_is_not_measured(
        #[case] method: &str,
        #[case] uri: &str,
        #[case] version: &str,
    ) {
        assert_eq!(judge(method, uri, version), None);
    }

    #[test]
    fn both_minor_versions_of_the_major_one_are_measured() {
        // The gate is the major digit, the one that indicates the messaging
        // syntax, and the period after it is `HTTP-version`'s.
        assert!(judge("GET", "*", "HTTP/1.0").is_some());
        assert!(judge("GET", "*", "HTTP/1.1").is_some());
        assert!(judge("GET", "*", "HTTP/1x").is_none());
    }

    #[test]
    fn needs_no_response() {
        let rule = RequestTargetFormValid;
        assert!(!rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        // Enable the rule as it would be in a user's config
        crate::test_helpers::enable_rule(&mut cfg, "request_target_form_valid");
        // Should validate and produce an engine without error
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// Each published request-line is judged the way its example is labelled.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        let rule = RequestTargetFormValid;
        for example in rule.examples() {
            let expect_violation =
                matches!(example.compliance, crate::rules::Compliance::NonCompliant);
            // Only the request-lines. This walk used to take every line as
            // `method SP target SP version` and panic on anything else, which
            // made the reader the author of the rule's examples: a header line
            // beside a request-line -- the shape every other rule's examples
            // are written in -- ended the test with `an HTTP-version` and no
            // finding. The lines it skips are judged by the shared suite,
            // which builds the whole message; what is unit-tested here is
            // `judge` itself, one request-line at a time.
            let mut judged = 0;
            for line in example.snippet.lines() {
                let parts: Vec<&str> = line.split(' ').collect();
                let (Some(method), Some(version)) = (parts.first(), parts.last()) else {
                    continue;
                };
                if parts.len() < 3 || !version.starts_with("HTTP/") {
                    continue;
                }
                // Everything between the two, joined back with the spaces it
                // was split on: a target carrying whitespace is one of the
                // findings, so a reader that took the second word alone would
                // hand `judge` a different target from the one published.
                let target = parts[1..parts.len() - 1].join(" ");
                judged += 1;
                assert_eq!(
                    judge(method, &target, version).is_some(),
                    expect_violation,
                    "{line}"
                );
            }
            // A skip that swallowed the whole example would leave this test
            // green over nothing.
            assert!(
                judged > 0,
                "no request-line judged in {:?}",
                example.snippet
            );
        }
    }

    /// § 4.2.1 and § 4.2.2 on an HTTP/1.x absolute-form target, beside one
    /// `Host` naming a host and port. A capture rebuilds an origin-form target
    /// from `Host` and writes `http:///p` when `Host` is absent, empty,
    /// repeated or invalid, so beside any of those the value may be the
    /// reconstruction and nothing is reported; HTTP/2's target is the
    /// reassembly of pseudo-header fields.
    #[rstest]
    #[case::http("http:///p", "HTTP/1.1", &["example.com"], true)]
    #[case::https_on_1_0("https:///p", "HTTP/1.0", &["example.com:443"], true)]
    #[case::no_host("http:///p", "HTTP/1.1", &[], false)]
    #[case::empty_host("http:///p", "HTTP/1.1", &[""], false)]
    #[case::invalid_host("http:///p", "HTTP/1.1", &["exa mple.com"], false)]
    #[case::two_hosts("http:///p", "HTTP/1.1", &["a.example", "b.example"], false)]
    #[case::second_version("http:///p", "HTTP/2.0", &["example.com"], false)]
    #[case::other_scheme("ftp:///p", "HTTP/1.1", &["example.com"], false)]
    #[case::a_host("http://example.com/p", "HTTP/1.1", &["example.com"], false)]
    // A request-target has no network-path form: `///p` is an absolute-path.
    #[case::absolute_path("///p", "HTTP/1.1", &["example.com"], false)]
    fn an_empty_host_in_an_absolute_form_target_is_reported(
        #[case] uri: &str,
        #[case] version: &str,
        #[case] hosts: &[&str],
        #[case] reported: bool,
    ) {
        let rule = RequestTargetFormValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "GET".into();
        tx.request.uri = uri.into();
        tx.request.version = version.into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&Vec::from_iter(
            hosts.iter().map(|h| ("host", *h)),
        ));
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .into_iter()
        .filter(|v| v.violation == "uri_host_empty")
        .collect();
        assert_eq!(
            found.len(),
            usize::from(reported),
            "{uri} {hosts:?}: {found:?}"
        );
        if let Some(v) = found.first() {
            assert_eq!(v.party, Some(crate::lint::Party::Client));
            assert!(v.message.starts_with("Request target '"), "{}", v.message);
        }
    }

    /// An HTTP/1.x absolute-form target naming no authority; a capture never
    /// writes one, so no `Host` guard applies.
    #[rstest]
    #[case("http:/h.example/p", "HTTP/1.1", true)]
    #[case("https:h.example", "HTTP/1.0", true)]
    #[case("http://h.example/p", "HTTP/1.1", false)]
    #[case("http:/h.example/p", "HTTP/2.0", false)]
    fn a_target_naming_no_authority_is_reported(
        #[case] uri: &str,
        #[case] version: &str,
        #[case] reported: bool,
    ) {
        let rule = RequestTargetFormValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "GET".into();
        tx.request.uri = uri.into();
        tx.request.version = version.into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("host", "h.example")]);
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .into_iter()
        .filter(|v| v.violation == "uri_authority_missing")
        .count();
        assert_eq!(found, usize::from(reported), "{uri} {version}");
    }
}
