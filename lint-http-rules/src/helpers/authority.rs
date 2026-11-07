// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! An authority: who is being addressed. Where the component begins and ends,
//! the `userinfo` in front of it, and the `host [ ":" port ]` that is the rest.
//!
//! **`authority = [ userinfo "@" ] host [ ":" port ]` is one production and the
//! four readings here are its four parts**, which is why they share a module and
//! not merely a file: [`authority_component`] answers where § 3.2's component
//! stops, [`split_userinfo`] where the credential half ends,
//! [`split_host_and_port`] where the colon that delimits a port is — and it is
//! the only colon that does, since an `IP-literal` carries its own —, and
//! [`validate_uri_host`] what the host may be made of.
//!
//! **The brackets are what separate the three host alternatives, and nothing
//! else does.** `IPv4address` generates nothing `reg-name` does not also
//! generate, so a dotted quad out of range is a perfectly good registered name;
//! `IP-literal` is the one place in the whole URI syntax where a square bracket
//! appears. Every defect this module reports about a host is therefore either a
//! bracket in the wrong place or a character no `reg-name` admits.
//!
//! **Two questions that look like this one are deliberately elsewhere.** What a
//! *serialized origin* is — an authority with a scheme in front and nothing
//! after it — is the origin grammar's question, because the sentence that
//! forbids the path is that grammar's and not § 3.2's. And whether a run of digits lands in
//! the sixteen-bit namespace a transport registers ports in is [`port_number`]'s
//! rather than [`validate_host_and_optional_port`]'s: `port = *DIGIT` bounds
//! nothing at either end, so the range needs a sentence naming a transport, and
//! that sentence is always the caller's.

use crate::helpers::percent_encoding::{percent_encoding_defect, PercentEncodingDefect};
use crate::helpers::scheme::scheme_prefix;
use crate::helpers::uri::{is_sub_delim, is_unreserved};
/// The address a host names when it is written as one: an IPv4 address in
/// dotted decimal, or an IPv6 address in or out of its `IP-literal` brackets.
///
/// This is not [`validate_uri_host`]'s question. A dotted quad out of range is
/// a `reg-name` the grammar admits, and what a caller asks here is whether the
/// host is an address at all — a cookie domain matches an address only exactly,
/// and an address in the loopback range names the machine asking.
// cite(RFC 3986 § 3.2.2, label: host grammar): "host        = IP-literal / IPv4address / reg-name"
pub fn ip_address(host: &str) -> Option<std::net::IpAddr> {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .parse()
        .ok()
}

/// Split an authority into its `userinfo` subcomponent and the `host [ ":" port ]`
/// that follows the `@`, with the delimiter itself discarded.
///
/// The split is at the **last** `@`, and that is not a tolerance: neither
/// `userinfo` nor `reg-name` admits an at-sign, so an authority the grammar
/// generates holds at most one. Taking the last leaves the host half — the one
/// a caller goes on to measure — as short as the value allows, so a second
/// at-sign stays in the userinfo rather than reading as a host character.
/// [`reference_host_defect`] is what reports it there; this comment used to
/// say it was reported when nothing read the userinfo's characters at all.
// cite(RFC 3986 § 3.2, label: authority grammar): "authority   = [ userinfo "@" ] host [ ":" port ]"
// cite(RFC 3986 § 3.2.1): "userinfo    = *( unreserved / pct-encoded / sub-delims / ":" )"
// cite(RFC 3986 § 3.2.1): "The user information, if present, is followed by a commercial at-sign ("@") that delimits it from the host."
pub fn split_userinfo(authority: &str) -> (Option<&str>, &str) {
    match authority.rfind('@') {
        Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
        None => (None, authority),
    }
}

/// `Some(authority with the password elided)`, or `None` when there is nothing
/// to elide.
///
/// The point of a userinfo finding is that credentials arrived somewhere a
/// server logs, and a lint report is one more place they would be written down
/// in clear. The sentence asking for this names the *first* colon and exempts
/// an empty tail, so `user:@host` has nothing to elide and `user:s3cret@host`
/// becomes `user:...@host`.
///
/// Shared on its second caller: `referer_uri_valid` wrote this for the
/// field whose MUST NOT names the component, and the two pseudo-header rules
/// print an authority rather than a whole reference — the elision is the same
/// decision in both shapes, so the authority form lives here and
/// [`reference_password_withheld`] substitutes it back into a whole value.
// cite(RFC 3986 § 3.2.1): "Applications should not render as clear text any data after the first colon (":") character found within a userinfo subcomponent unless the data after the colon is the empty string (indicating no password)."
pub fn userinfo_password_withheld(authority: &str) -> Option<String> {
    let (Some(userinfo), host_and_port) = split_userinfo(authority) else {
        return None;
    };
    let (user, secret) = userinfo.split_once(':')?;
    if secret.is_empty() {
        return None;
    }
    Some(format!("{user}:...@{host_and_port}"))
}

/// A whole reference with the password half of its userinfo withheld, or
/// `None` when there is nothing to withhold.
///
/// [`userinfo_password_withheld`] is the decision, made on an authority; this
/// puts the redacted authority back into the reference a finding shows. The
/// first occurrence of the authority is the component itself: a value with a
/// password to withhold has an `@` and a `:` in its authority, and neither
/// can appear in the scheme in front of it.
pub fn reference_password_withheld(reference: &str) -> Option<String> {
    let authority = authority_component(reference)?;
    let redacted = userinfo_password_withheld(authority)?;
    Some(reference.replacen(authority, &redacted, 1))
}

/// An `http` or `https` URI reference that carries the userinfo subcomponent,
/// read by [`http_reference_userinfo`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceUserinfo<'a> {
    reference: &'a str,
    /// The scheme as written, or `None` for a network-path reference.
    scheme: Option<&'a str>,
}

impl ReferenceUserinfo<'_> {
    /// The sentence a finding states, with `subject` naming where the
    /// reference was written ("Location value", "Request target").
    ///
    /// The reference is shown with its password withheld, and the sentence
    /// says so when it is: a report printing it would be one more place the
    /// credential is written down in clear.
    pub fn message(&self, subject: &str) -> String {
        let withheld = reference_password_withheld(self.reference);
        let shown =
            crate::helpers::shown::shown_in_finding(withheld.as_deref().unwrap_or(self.reference));
        let reference = match self.scheme {
            Some(scheme) => format!("an \"{}\" URI reference", scheme.to_ascii_lowercase()),
            None => "a network-path reference, which takes the target URI's \"http\" or \
                     \"https\" scheme,"
                .to_owned(),
        };
        let mut message = format!(
            "{subject} '{shown}' carries a userinfo subcomponent and its '@' delimiter: a sender \
             MUST NOT generate one in {reference} sent as a target URI or a field value, and a \
             recipient is told to treat it as an error, since it is likely there to obscure the \
             authority (RFC 9110 §4.2.4)"
        );
        if withheld.is_some() {
            message.push_str(
                ". What follows the userinfo's first colon is withheld here (RFC 3986 §3.2.1)",
            );
        }
        message
    }
}

/// The userinfo an `http` or `https` URI reference carries, or `None`.
///
/// **The scheme is the condition.** § 4.2.4 is written for the two schemes
/// HTTP mints identifiers in, so `ftp://user@host/f` is outside it. A
/// reference with no scheme and an authority — the network-path reference
/// `//user@host/p` — takes its scheme from the base it resolves against, and
/// in an HTTP message that base is a target URI, whose scheme is one of the
/// two; so it is inside.
///
/// **The `@` read is the authority's.** [`authority_component`] ends the
/// component at the first `/`, `?` or `#`, so an at-sign in a path or a query
/// is data. An empty userinfo, `https://@host/`, is still the delimiter the
/// sentence names.
// cite(RFC 9110 § 4.2.4): "A sender MUST NOT generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated within a message as a target URI or field value."
// cite(RFC 3986 § 4.2): "A relative reference that begins with two slash characters is termed a network-path reference"
pub fn http_reference_userinfo(reference: &str) -> Option<ReferenceUserinfo<'_>> {
    let scheme = scheme_prefix(reference);
    if let Some(scheme) = scheme {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return None;
        }
    }
    let (userinfo, _) = split_userinfo(authority_component(reference)?);
    userinfo.map(|_| ReferenceUserinfo { reference, scheme })
}

/// The `authority` a URI reference carries, or `None` when it carries none.
///
/// § 3.2's sentence is the whole of this function, in both directions: the
/// component is *preceded* by a double slash and *terminated* by the next "/",
/// "?" or "#" character, or by the end of the value. The two slashes are what
/// the search is for, and a scheme in front of them is optional — both
/// alternatives of the generic syntax that reach an authority open with them
/// and only with them, `hier-part` and `relative-part` each writing
/// `"//" authority path-abempty`.
///
/// **`Some("")` is an authority; `None` is the absence of one.** `host` may be
/// a `reg-name`, which is `*( ... )`, so `http://` carries an empty authority
/// where `http:/path` carries none — and RFC 9110 § 4.2.1's and § 4.2.2's MUST
/// NOTs are about exactly the first of those, which is why the empty one is
/// returned rather than folded away here. A caller that compares one authority
/// against another has nothing to compare in that case and folds it itself;
/// [`super::reference::reference_authority`] is that caller, and says so at its own site.
///
/// The `//` must follow the scheme's colon immediately, which is why the scheme
/// is taken with [`scheme_prefix`] rather than by looking for a `://`: in
/// `a:b://c` the scheme is `a` and `b://c` is a `path-rootless`, so the value
/// carries no authority at all.
// cite(RFC 3986 § 4.3, label: absolute-URI): "absolute-URI  = scheme ":" hier-part [ "?" query ]"
// cite(RFC 3986 § 3): "hier-part   = "//" authority path-abempty / path-absolute / path-rootless / path-empty"
// cite(RFC 3986 § 4.2, label: relative-part): "relative-part = "//" authority path-abempty / path-absolute / path-noscheme / path-empty"
// cite(RFC 3986 § 3.2): "The authority component is preceded by a double slash ("//") and is terminated by the next slash ("/"), question mark ("?"), or number sign ("#") character, or by the end of the URI."
// cite(RFC 3986 § 3.2.2): "reg-name    = *( unreserved / pct-encoded / sub-delims )"
pub fn authority_component(value: &str) -> Option<&str> {
    let after_slashes = match scheme_prefix(value) {
        Some(scheme) => value[scheme.len() + 1..].strip_prefix("//")?,
        None => value.strip_prefix("//")?,
    };
    let end = after_slashes
        .find(['/', '?', '#'])
        .unwrap_or(after_slashes.len());
    Some(&after_slashes[..end])
}

/// The scheme of a reference that identifies an origin server and names no
/// host, if the value is one.
///
/// **Not a grammar question, which is why it is a reader of its own.** The
/// generic syntax admits an empty host — `reg-name` is `*( ... )` and
/// `authority` is one alternative of a `hier-part` — so `file:///etc/hosts` is a
/// URI in daily use and nothing in RFC 3986 objects to `https:///p` either. What
/// objects is each of the two scheme definitions HTTP mints identifiers in: an
/// `http` or `https` URI names the origin server in its authority, and a sender
/// may not leave that identifier empty.
///
/// So the scheme is the condition. It is matched without regard to case,
/// because a scheme is compared that way, and it is returned rather than
/// discarded: the two sentences are written once per scheme, so a caller naming
/// the one that governs its value needs to know which scheme it read.
///
/// A userinfo is stepped over rather than reported — `https://user@/p` names no
/// host either, and the credential is [`http_reference_userinfo`]'s separate
/// finding, which every caller makes beside this one.
// cite(RFC 9110 § 4.2.1): "A sender MUST NOT generate an "http" URI with an empty host identifier."
// cite(RFC 9110 § 4.2.2): "A sender MUST NOT generate an "https" URI with an empty host identifier."
// cite(RFC 9110 § 4.2.3): "The scheme and host are case-insensitive and normally provided in lowercase; all other components are compared in a case-sensitive manner."
pub fn empty_host_scheme(value: &str) -> Option<&str> {
    let scheme = scheme_prefix(value)?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let (_, host_and_port) = split_userinfo(authority_component(value)?);
    let (host, _) = split_host_and_port(host_and_port);
    host.is_empty().then_some(scheme)
}

/// An `http` or `https` reference whose scheme no `//` follows, read by
/// [`http_reference_authority_missing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceAuthorityMissing<'a> {
    reference: &'a str,
    scheme: &'a str,
}

impl ReferenceAuthorityMissing<'_> {
    /// The sentence a finding states, with `subject` naming where the
    /// reference was written.
    pub fn message(&self, subject: &str) -> String {
        let lower = self.scheme.to_ascii_lowercase();
        format!(
            "{subject} '{}' names the scheme '{}' and no authority: an \"{lower}\" URI is \
             `\"{lower}\" \"://\" authority path-abempty`, and without the `//` an RFC 3986 \
             parser reads a URI naming no host where the URL Standard's reads the next \
             segment as one (RFC 9110 §{})",
            crate::helpers::shown::shown_in_finding(self.reference),
            crate::helpers::shown::shown_in_finding(self.scheme),
            if self.scheme.eq_ignore_ascii_case("http") {
                "4.2.1"
            } else {
                "4.2.2"
            },
        )
    }
}

/// The scheme of an `http` or `https` reference that carries no authority at
/// all, its scheme's colon followed by anything but `//`; `None` otherwise.
///
/// The other half of [`empty_host_scheme`], which answers for an authority
/// written empty. A reference with no scheme is a relative one and takes the
/// base's authority, so it is never this.
// cite(RFC 9110 § 4.2.1): "http-URI = "http" "://" authority path-abempty [ "?" query ]"
pub fn http_reference_authority_missing(reference: &str) -> Option<ReferenceAuthorityMissing<'_>> {
    let scheme = scheme_prefix(reference)?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    (!reference[scheme.len() + 1..].starts_with("//"))
        .then_some(ReferenceAuthorityMissing { reference, scheme })
}

/// Whether a request's `Host` is one field line naming a host and port: the
/// `Host` a capture would have written into a target it rebuilt.
///
/// **A captured target is not always one the client wrote.** An origin-form
/// HTTP/1.x target, and an HTTP/2 or HTTP/3 request with no `:authority`
/// (whose `:scheme` the transport drops, having no URI to put it in), are
/// recorded as § 3.3's target URI, whose authority is `Host`'s value; an
/// absent, empty, repeated or invalid `Host` leaves it empty, so `https:///p`
/// is what the capture wrote. Beside a `Host` this answers yes for, a
/// reconstruction would have named that host, and an empty one in the target
/// was written there.
// cite(RFC 9112 § 3.3): "If there is no Host header field or if its field value is empty or invalid, the target URI's authority component is empty."
pub fn host_names_an_authority(headers: &hyper::HeaderMap) -> bool {
    let lines = crate::helpers::headers::field_lines_as_written(headers, "host");
    let [line] = lines.as_slice() else {
        return false;
    };
    let (host, port) = split_host_and_port(crate::helpers::headers::trim_ows(line));
    !host.is_empty()
        && validate_uri_host(host).is_ok()
        && port.is_none_or(|port| port.chars().all(|c| c.is_ascii_digit()))
}

/// An `http` or `https` URI reference that names no host, read by
/// [`http_reference_empty_host`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceEmptyHost<'a> {
    reference: &'a str,
    /// The scheme as written, or `None` for a network-path reference.
    scheme: Option<&'a str>,
}

impl ReferenceEmptyHost<'_> {
    /// The sentence a finding states, with `subject` naming where the
    /// reference was written ("Refresh URL", "Request target"), and the
    /// section that governs the scheme read: both, for a network-path
    /// reference, whose scheme is the target URI's.
    ///
    /// The reference is shown with its password withheld, as
    /// [`ReferenceUserinfo::message`] shows it: `https://u:pw@/p` names no host
    /// and carries a userinfo, and the finding about its host is one more
    /// place the credential would be written down.
    pub fn message(&self, subject: &str) -> String {
        let withheld = reference_password_withheld(self.reference);
        let shown =
            crate::helpers::shown::shown_in_finding(withheld.as_deref().unwrap_or(self.reference));
        match self.scheme {
            Some(scheme) => format!(
                "{subject} '{shown}' names the scheme '{}' and then an empty host identifier, so \
                 it identifies no origin server: a sender MUST NOT generate an \"{}\" URI with \
                 one (RFC 9110 §{})",
                crate::helpers::shown::shown_in_finding(scheme),
                scheme.to_ascii_lowercase(),
                if scheme.eq_ignore_ascii_case("http") {
                    "4.2.1"
                } else {
                    "4.2.2"
                },
            ),
            None => format!(
                "{subject} '{shown}' is a network-path reference naming an empty host \
                 identifier, and it takes the target URI's \"http\" or \"https\" scheme, so it \
                 identifies no origin server: a sender MUST NOT generate either URI with one \
                 (RFC 9110 §4.2.1, §4.2.2)"
            ),
        }
    }
}

/// The empty host an `http` or `https` URI reference names, or `None`.
///
/// [`empty_host_scheme`]'s reading, carried with the reference so every
/// reader writes one sentence. **The two are one class of value with
/// [`http_reference_userinfo`]'s**: § 4.2.4's sentence names a reference
/// generated "as a target URI or field value", and § 4.2.1's and § 4.2.2's are
/// about every `http` and `https` URI a sender generates, so a reader asking
/// one of a URL owes the other.
///
/// **And the same network-path reading.** `///p` has an authority and it is
/// empty; it resolves against a target URI whose scheme is one of the two,
/// and RFC 3986 § 5.2.2's algorithm keeps a reference's authority when it has
/// one, so the URI it names is `https:///p`. A request-target is never a network-path reference — `///p`
/// there is an `absolute-path` — so the target's reader asks for a scheme
/// before it asks this.
// cite(RFC 3986 § 4.2): "A relative reference that begins with two slash characters is termed a network-path reference"
pub fn http_reference_empty_host(reference: &str) -> Option<ReferenceEmptyHost<'_>> {
    if let Some(scheme) = empty_host_scheme(reference) {
        return Some(ReferenceEmptyHost {
            reference,
            scheme: Some(scheme),
        });
    }
    if scheme_prefix(reference).is_some() {
        return None;
    }
    let (_, host_and_port) = split_userinfo(authority_component(reference)?);
    let (host, _) = split_host_and_port(host_and_port);
    host.is_empty().then_some(ReferenceEmptyHost {
        reference,
        scheme: None,
    })
}

/// Validate a `uri-host`: an IP literal in brackets, or a registered name.
///
/// The three alternatives are not three checks. `IPv4address` generates nothing
/// `reg-name` does not also generate — every `dec-octet` is DIGIT and `.` is
/// `unreserved` — so a dotted quad that is out of range is a perfectly good
/// registered name and is not a syntax finding here. What separates the
/// alternatives is the brackets, which appear in no other host form.
///
/// The two sets `reg-name` is written out of are [`is_unreserved`] and
/// [`is_sub_delim`], and their productions are quoted there rather than here:
/// this function composes them, it does not transcribe them.
// cite(RFC 3986 § 3.2.2): "host        = IP-literal / IPv4address / reg-name"
// cite(RFC 3986 § 3.2.2): "reg-name    = *( unreserved / pct-encoded / sub-delims )"
pub fn validate_uri_host(host: &str) -> Result<(), UriHostDefect<'_>> {
    if let Some(rest) = host.strip_prefix('[') {
        // cite(RFC 3986 § 3.2.2): "IP-literal = "[" ( IPv6address / IPvFuture  ) "]""
        // A `]` before the end closed the literal, and what follows it is
        // the defect: `[::1]x` carries both brackets, and reading it as one
        // that never closed named the bracket it has. The literal is read
        // first, since what it holds comes earlier in the value.
        let (inner, after) = match rest.strip_suffix(']') {
            Some(inner) => (inner, None),
            None => match rest.split_once(']') {
                Some((inner, after)) => (inner, after.chars().next()),
                None => return Err(UriHostDefect::UnclosedBracket(host)),
            },
        };
        if !(inner.parse::<std::net::Ipv6Addr>().is_ok() || is_ipvfuture(inner)) {
            return Err(UriHostDefect::NotAnIpLiteral(inner));
        }
        return match after {
            Some(character) => Err(UriHostDefect::TrailingCharacter { character, host }),
            None => Ok(()),
        };
    }

    if host.contains([']', '[']) {
        return Err(UriHostDefect::Bracket(host));
    }

    // The triplet is the whole of `pct-encoded`, and it is read by the module
    // that owns that production rather than here. Its two hex digits are DIGIT
    // and ALPHA, so the character walk below has nothing left to say about them.
    if let Some(defect) = percent_encoding_defect(host) {
        return Err(UriHostDefect::PercentEncoding(defect));
    }
    // The production read left to right: `unreserved`, the `%` that opens a
    // `pct-encoded`, `sub-delims`, and nothing else — no `:` and no `@`, which
    // is the whole of the difference between this alphabet and `pchar`'s.
    for c in host.chars() {
        if !(is_unreserved(c) || c == '%' || is_sub_delim(c)) {
            return Err(UriHostDefect::BadCharacter { character: c, host });
        }
    }
    Ok(())
}

/// What a `uri-host` fails to be.
///
/// The first three are all about brackets, which is the module doc's point made
/// as a type: the brackets are what separate the three alternatives, so a
/// bracket problem is the only kind of "wrong alternative" this production has.
/// [`Bracket`](Self::Bracket) is the value that has one somewhere no host form
/// puts one, which is different from an IP literal that opened correctly and
/// then failed.
///
/// [`PercentEncoding`](Self::PercentEncoding) nests
/// [`super::percent_encoding::PercentEncodingDefect`] rather than flattening
/// its two cases in, because a malformed triplet is the same defect wherever it
/// is read — which is the sentence that gave it a module of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriHostDefect<'a> {
    /// A `[`-led host with no closing `]`, carrying the whole host.
    UnclosedBracket(&'a str),
    /// Brackets around something that is neither an `IPv6address` nor an
    /// `IPvFuture`, carrying what was inside them.
    NotAnIpLiteral(&'a str),
    /// A bracket somewhere other than around an IP literal. § 3.2.2 calls the
    /// literal the only place in the URI syntax where one appears.
    Bracket(&'a str),
    /// A malformed `pct-encoded` triplet in what would otherwise be a
    /// `reg-name`.
    PercentEncoding(PercentEncodingDefect<'a>),
    /// A character no `reg-name` admits: not `unreserved`, not the `%` that
    /// opens a triplet, not `sub-delims`.
    BadCharacter {
        /// The character.
        character: char,
        /// The host it was found in.
        host: &'a str,
    },
    /// An IP literal whose `]` closed it before the host ends, and the first
    /// character after that `]`.
    TrailingCharacter {
        /// The character.
        character: char,
        /// The host it was found in.
        host: &'a str,
    },
}

impl UriHostDefect<'_> {
    /// The finding fragment.
    pub fn message(self) -> String {
        match self {
            Self::UnclosedBracket(host) => format!("IP literal '{}' is missing its ']'", host),
            Self::NotAnIpLiteral(inner) => format!("'{}' is not an IPv6 address", inner),
            Self::Bracket(host) => format!(
                "'{}' holds a bracket, which appears in no host form but an IP literal",
                host
            ),
            Self::PercentEncoding(defect) => defect.message(),
            Self::BadCharacter { character, host } => {
                format!(
                    "invalid character {} in host '{}'",
                    crate::helpers::shown::describe_char(character),
                    crate::helpers::shown::shown_in_finding(host)
                )
            }
            Self::TrailingCharacter { character, host } => format!(
                "{} follows the ']' that closes IP literal '{}'",
                crate::helpers::shown::describe_char(character),
                host
            ),
        }
    }
}

/// `IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`
///
/// Nothing has ever been registered under it, which is the reason to read it
/// rather than to leave a bracketed literal that is not an IPv6 address as a
/// finding: the production exists, and a rule that reports what a grammar
/// generates is wrong however unlikely the value.
// cite(RFC 3986 § 3.2.2): "IPvFuture  = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )"
fn is_ipvfuture(s: &str) -> bool {
    let Some(rest) = s.strip_prefix(['v', 'V']) else {
        return false;
    };
    let Some(dot) = rest.find('.') else {
        return false;
    };
    let (version, tail) = (&rest[..dot], &rest[dot + 1..]);
    if version.is_empty() || !version.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    !tail.is_empty()
        && tail
            .chars()
            .all(|c| is_unreserved(c) || is_sub_delim(c) || c == ':')
}

/// Where the `uri-host` ends and `":" port` begins, with neither half examined.
///
/// Only a colon after the closing bracket separates a port: every colon inside an
/// IP literal belongs to the address, and the brackets are the only thing marking
/// where it stopped.
///
/// The port half is `Some("")` for a value ending in its delimiter, because that
/// is a real distinction: `port` is `*DIGIT`, so `example.com:` carries a port of
/// no digits and `example.com` carries no port at all. Two productions one bracket
/// apart tell those cases apart -- `Host = uri-host [ ":" port ]` generates both,
/// `authority-form = uri-host ":" port` only the first -- so a caller reading the
/// stricter one asks for the `Some` and a caller reading `Host` does not care.
// cite(RFC 3986 § 3.2.2): "A host identified by an Internet Protocol literal address, version 6 [RFC3513] or later, is distinguished by enclosing the IP literal within square brackets ("[" and "]")."
// cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
// cite(RFC 3986 § 3.2.3): "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (":") character."
pub fn split_host_and_port(value: &str) -> (&str, Option<&str>) {
    let colon = match value.starts_with('[') {
        true => value.find(']').and_then(|close| {
            value[close + 1..]
                .find(':')
                .map(|offset| close + 1 + offset)
        }),
        false => value.find(':'),
    };

    match colon {
        Some(i) => (&value[..i], Some(&value[i + 1..])),
        None => (value, None),
    }
}

/// What a browser's URL parser makes of an `http` or `https` reference's
/// host and port where RFC 3986 admits both.
#[derive(Debug, PartialEq)]
pub enum UrlAuthorityReading<'a> {
    /// A port past the sixteen bits a URL's port holds.
    PortTooWide(&'a str),
    /// A host ending in a number that the IPv4 parser refuses.
    HostRefused(&'a str),
    /// A host the IPv4 parser reads as an address it does not spell.
    HostReadAs { host: &'a str, address: String },
}

/// The URL Standard's reading of a reference's authority, where it differs
/// from what the reference spells: `None` for a reference under another
/// scheme, with no authority, whose host is an IP literal or does not end in
/// a number, or whose address is written as the dotted quad it is. A
/// network-path reference takes the target URI's scheme, and is read too.
// cite(URL § 4.1): "A URL’s port is either null or a 16-bit unsigned integer that identifies a networking port."
// cite(URL § 3.5): "If last is not the empty string and contains only ASCII digits, then return true."
pub fn url_standard_reading(reference: &str) -> Option<UrlAuthorityReading<'_>> {
    if let Some(scheme) = super::scheme::scheme_prefix(reference) {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return None;
        }
    }
    let (_, host_and_port) = split_userinfo(authority_component(reference)?);
    let (host, port) = split_host_and_port(host_and_port);
    if let Some(port) = port.filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
        if port_number(port).is_none() {
            return Some(UrlAuthorityReading::PortTooWide(port));
        }
    }
    if host.is_empty() || host.starts_with('[') {
        return None;
    }
    // The host parser percent-decodes before it asks whether the host ends in
    // a number, so `%30%78%63%30%2e%30%32%35%30.01` is `0xc0.0250.01`, which
    // it reads as 192.168.0.1; read as written it was reported refused.
    let domain = url_standard_domain(host)?;
    if !ends_in_a_number(&domain) {
        return None;
    }
    match ipv4_address(&domain) {
        None => Some(UrlAuthorityReading::HostRefused(host)),
        Some(address) => {
            let dotted = std::net::Ipv4Addr::from(address).to_string();
            (dotted != domain).then_some(UrlAuthorityReading::HostReadAs {
                host,
                address: dotted,
            })
        }
    }
}

/// The domain the URL Standard's host parser reads before it asks whether
/// the host ends in a number: the host percent-decoded, an `%` not followed
/// by two hex digits kept as it is. `None` where a decoded octet is not
/// ASCII, since that domain goes through IDNA's mapping, which this does not
/// model, so nothing is said of it.
// cite(URL § 3.5): "Let domain be the result of running UTF-8 decode without BOM on the percent-decoding of input."
fn url_standard_domain(host: &str) -> Option<String> {
    let bytes = host.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let decoded = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        let (octet, width) = decoded.map_or((bytes[i], 1), |octet| (octet, 3));
        if !octet.is_ascii() {
            return None;
        }
        out.push(char::from(octet));
        i += width;
    }
    Some(out)
}

/// The URL Standard's ends-in-a-number checker: whether the last label, a
/// trailing empty one set aside, is decimal digits or a `0x` number.
fn ends_in_a_number(host: &str) -> bool {
    let mut parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    let last = parts.last().copied().unwrap_or_default();
    (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
        || hex_digits(last).is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The URL Standard's IPv4 parser over a host that ends in a number: the
/// address, or `None` where it returns failure.
// cite(URL § 3.5): "If parts’s size is greater than 4, IPv4-too-many-parts validation error, return failure."
// cite(URL § 3.5): "If any but the last item in numbers is greater than 255, then return failure."
fn ipv4_address(host: &str) -> Option<u32> {
    let mut parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    if parts.len() > 4 {
        return None;
    }
    let numbers: Vec<u128> = parts
        .iter()
        .map(|p| ipv4_number(p))
        .collect::<Option<_>>()?;
    let (last, init) = numbers.split_last()?;
    if init.iter().any(|n| *n > 255) {
        return None;
    }
    let width = 256u128.pow(5 - numbers.len() as u32);
    if *last >= width {
        return None;
    }
    let mut address = *last;
    for (counter, n) in init.iter().enumerate() {
        address += n * 256u128.pow(3 - counter as u32);
    }
    u32::try_from(address).ok()
}

/// What follows a `0x` or `0X` prefix, or `None` where there is none; the
/// prefix is two ASCII octets, so the rest starts on a character boundary.
fn hex_digits(input: &str) -> Option<&str> {
    input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
}

/// The URL Standard's IPv4 number parser: `0x` is hexadecimal, a leading `0`
/// octal, anything else decimal. A number too wide for the arithmetic is
/// returned as the widest one, which every bound above refuses.
// cite(URL § 3.5): "If input contains at least two code points and the first two code points are either "0X" or "0x", then:"
fn ipv4_number(input: &str) -> Option<u128> {
    if input.is_empty() {
        return None;
    }
    let (digits, radix) = if let Some(digits) = hex_digits(input) {
        (digits, 16)
    } else if input.len() >= 2 && input.starts_with('0') {
        (&input[1..], 8)
    } else {
        (input, 10)
    };
    if digits.is_empty() {
        return Some(0);
    }
    if !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    Some(u128::from_str_radix(digits, radix).unwrap_or(u128::MAX))
}

/// The port a run of digits designates, or `None` when it designates none.
///
/// **This is not `port`'s grammar and must never be confused for it.**
/// `port = *DIGIT` bounds nothing at either end, which is why
/// [`validate_host_and_optional_port`] declines the range and why
/// `host_header` reports no port for being out of range. What this
/// answers is the *other* question — whether the number lands in the sixteen-bit
/// namespace a transport registers its ports in — and **the licence to ask it is
/// the caller's**, because it takes a sentence naming the transport or the type.
/// Its three callers each carry their own: RFC 9113 § 8.5's TCP connection for a
/// CONNECT `:authority`, RFC 7838 § 2's ALPN-name-includes-TLS for an
/// `alt-authority`, and the URL Standard's *16-bit unsigned integer* for a
/// serialized origin, which is the only one of the three where the width is
/// stated of the value itself rather than reached through the transport.
///
/// **`0` is a port.** It is inside the namespace — a reserved value at the edge
/// of a range, held back for extending the ranges later — and reserved is not
/// invalid. Two of the three callers already read it that way after their own
/// audits; the third rejected it, so `Origin: https://example.com:0` was not a
/// serialized origin.
///
/// Empty and non-digit inputs are `None` too, which is the same answer for a
/// different reason: they derive from no `port` at all. A caller wanting to tell
/// the two apart measures the characters first, and all three do.
// cite(RFC 3986 § 3.2.3): "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (":") character."
// cite(RFC 6335 § 6): "TCP, UDP, UDP-Lite, SCTP, and DCCP use 16-bit namespaces for their port number registries."
// cite(RFC 6335 § 6): "Reserved port numbers include values at the edges of each range, e.g., 0, 1023, 1024, etc., which may be used to extend these ranges or the overall port number space in the future."
pub fn port_number(digits: &str) -> Option<u16> {
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    // Sixteen bits, written as sixteen bits rather than as the literal 65535:
    // the width is the whole of what the cited sentence says, and a type cannot
    // be spelled wrong. A `*DIGIT` of any length either fits or overflows, and
    // both mean the same thing here — a number outside the namespace — so the
    // overflow is the answer rather than an early return.
    //
    // The digit scan above is what makes this parser safe to reach for: on its
    // own, `u16::from_str` accepts a leading '+', which no `*DIGIT` writes.
    digits.parse::<u16>().ok()
}

/// Validate a `Host` field value: a `uri-host` and, optionally, a port.
///
/// The port is `*DIGIT` — no upper bound and no lower one. A number no
/// transport could carry is a syntax question for nobody, and a colon with
/// nothing after it is a port of no digits, which is what the second sentence
/// below is addressing when it asks a URI producer to leave the delimiter off
/// as well. A rule wanting the TCP range wants a different sentence than these.
// cite(RFC 9110 § 7.2, label: Host grammar): "Host = uri-host [ ":" port ]"
// cite(RFC 3986 § 3.2.3): "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (":") character."
// cite(RFC 3986 § 3.2.3): "URI producers and normalizers should omit the port component and its ":" delimiter if port is empty or if its value would be the same as that of the scheme's default."
pub fn validate_host_and_optional_port(value: &str) -> Result<(), HostAndPortDefect<'_>> {
    // **Asked before the split, because the split is what destroys the
    // evidence.** The brackets are the only thing marking where an IPv6 address
    // stopped, so without them there is no colon that can be called a
    // delimiter: `split_host_and_port` takes the first one, and `fe80::1`
    // arrives below as a host `fe80` -- which is a perfectly good `reg-name` --
    // and a port `:1`. Every caller then reported `uri_port_character_forbidden`
    // and told an operator to fix a port, where the repair is a pair of
    // brackets round the host.
    //
    // **It is here rather than at a report site because it is this production's
    // question.** Two of the nine rules calling this reader kept a private copy
    // of the test and got it right; the other seven had no copy and got the
    // wrong answer, which is the same defect a hand-kept copy of any shared
    // production has. The disjunction is both shapes the ambiguity takes: a
    // value that is entirely an address, and an address with a port-like
    // suffix that nothing can delimit.
    // cite(RFC 3986 § 3.2.2): "A host identified by an Internet Protocol literal address, version 6 [RFC3513] or later, is distinguished by enclosing the IP literal within square brackets ("[" and "]")."
    // cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
    if value.parse::<std::net::Ipv6Addr>().is_ok()
        || crate::helpers::ipv6::looks_like_unbracketed_ipv6_with_port(value)
    {
        return Err(HostAndPortDefect::IpLiteralDelimiterMissing(value));
    }
    // **And a value written as an address that is not one** is no host and
    // port either, for the same reason: the split would report `2001:db8::zz`
    // as the host `2001` with a port holding a 'd'. The address is what is
    // wrong, so the finding is the IP literal's, carrying the whole value.
    if crate::helpers::ipv6::looks_like_unbracketed_ipv6(value) {
        return Err(HostAndPortDefect::Host(UriHostDefect::NotAnIpLiteral(
            value,
        )));
    }

    let (host, port) = split_host_and_port(value);

    validate_uri_host(host).map_err(HostAndPortDefect::Host)?;

    if let Some(port) = port {
        if let Some(c) = port.chars().find(|c| !c.is_ascii_digit()) {
            return Err(HostAndPortDefect::PortCharacter { character: c, port });
        }
    }
    Ok(())
}

/// The `uri-host [ ":" port ]` of a URI reference, measured, or `None` when the
/// reference carries no authority to measure.
///
/// **The composition is the point, not either half.** Four fields carry a
/// `URI-reference` written from the generic syntax — `Referer`, `Location`,
/// `Content-Location` and the target of a `Link` — and the question each of
/// them has to ask about a host is the same one, because the production is the
/// same production. Written out at a report site it is three steps that are
/// easy to stop after one: find the authority, drop the `userinfo` the `@`
/// delimits, and read what is left. Three of the four fields stopped before the
/// third step, so the reference is assembled here once and each caller is left
/// with the sentence its own field says.
///
/// **The `userinfo` is dropped rather than reported**, because whether the
/// component is allowed is a question about the reference and not about its
/// host: RFC 9110 § 4.2.4 forbids it in an `http` or `https` reference in any
/// of the four, which [`http_reference_userinfo`] reads beside this, and
/// § 10.1.3 forbids it in a `Referer` by name, which that field's rule reports
/// under its own sentence. What a caller must not do is let the component make
/// the host look like a port to a reader splitting on the colon, which is why
/// it comes off here either way.
///
/// **An empty host is not a defect of this production** and does not come back
/// from here: `reg-name` is `*( ... )`, so `http://` derives, and the MUST NOT
/// that refuses it belongs to the two schemes rather than to the grammar —
/// [`empty_host_scheme`] is that question, asked separately by every caller
/// that has it.
// cite(RFC 3986 § 3.2): "authority   = [ userinfo "@" ] host [ ":" port ]"
pub fn reference_host_defect(reference: &str) -> Option<ReferenceAuthorityDefect<'_>> {
    let authority = authority_component(reference)?;
    let (userinfo, host_and_port) = split_userinfo(authority);
    // `userinfo` admits no `@`, and `split_userinfo` leaves every `@` but the
    // last in it. The other characters a userinfo refuses either end the
    // authority (`/`, `?`, `#`) or are refused across the whole reference.
    // cite(RFC 3986 § 3.2.1): "userinfo    = *( unreserved / pct-encoded / sub-delims / ":" )"
    if userinfo.is_some_and(|u| u.contains('@')) {
        let (host, _) = split_host_and_port(host_and_port);
        return Some(ReferenceAuthorityDefect::UserinfoAtSign { host });
    }
    validate_host_and_optional_port(host_and_port)
        .err()
        .map(ReferenceAuthorityDefect::HostAndPort)
}

/// What a `uri-host [ ":" port ]` fails to be.
///
/// Two halves and therefore two variants: everything the host can be wrong
/// about is [`UriHostDefect`]'s and is nested rather than flattened, because a
/// host is the same production wherever it is read and this composition adds
/// nothing to it. What the composition does add is the second half — a `port`
/// of `*DIGIT` — and that is the only defect spelled out here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostAndPortDefect<'a> {
    /// The `uri-host` half.
    Host(UriHostDefect<'a>),
    /// An IPv6 address with no brackets round it, carrying the whole value.
    ///
    /// **Here and not in [`UriHostDefect`], although it is a defect of the
    /// host.** Until the brackets are there nobody can say where the host was,
    /// so the only reader that can detect it is the one holding both halves
    /// before they are told apart -- and a variant on the host's own enum
    /// would be an arm [`validate_uri_host`] never returns, reachable in the
    /// mapping and dead at every one of its direct callers.
    IpLiteralDelimiterMissing(&'a str),
    /// A character in the port that is not a `DIGIT`. There is no out-of-range
    /// variant beside it: `port = *DIGIT` bounds nothing at either end, and a
    /// rule wanting the transport's namespace wants [`port_number`] and a
    /// sentence of its own.
    PortCharacter {
        /// The character.
        character: char,
        /// The port it was found in.
        port: &'a str,
    },
}

/// What a reference's authority fails to be: its userinfo, or the
/// `uri-host [ ":" port ]` after it.
///
/// **A wrapper, and not a third variant of [`HostAndPortDefect`].** Only
/// [`reference_host_defect`] holds the userinfo, so a userinfo variant there
/// would be an arm every other caller of the host-and-port reader can never
/// reach and its shared mapper would still answer with, which is the dead arm
/// that enum's own comment refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceAuthorityDefect<'a> {
    /// An authority with more than one `@`, which `userinfo` does not admit.
    /// The userinfo itself is not carried, since what follows its first colon
    /// may be a password a report must not print; the host after the last
    /// `@` is.
    UserinfoAtSign {
        /// The host after the last `@`, where a browser's URL parser begins it.
        host: &'a str,
    },
    /// The host and port after the userinfo.
    HostAndPort(HostAndPortDefect<'a>),
}

impl HostAndPortDefect<'_> {
    /// The finding fragment.
    pub fn message(self) -> String {
        match self {
            Self::Host(defect) => defect.message(),
            Self::IpLiteralDelimiterMissing(value) => {
                format!(
                    "IPv6 literal '{}' must be enclosed in square brackets",
                    value
                )
            }
            Self::PortCharacter { character, port } => {
                format!("invalid character '{}' in port '{}'", character, port)
            }
        }
    }
}

impl ReferenceAuthorityDefect<'_> {
    /// The finding fragment.
    pub fn message(self) -> String {
        match self {
            Self::HostAndPort(defect) => defect.message(),
            Self::UserinfoAtSign { host } => format!(
                "the authority holds more than one '@', and `userinfo` admits none, so where \
                 the host begins is the parser's choice: one splitting at the first '@' reads \
                 part of the userinfo as the host, and one splitting at the last, as a \
                 browser's URL parser does, {}",
                if host.is_empty() {
                    "finds no host after it and refuses the reference".to_owned()
                } else {
                    format!(
                        "reads the host '{}'",
                        crate::helpers::shown::shown_in_finding(host)
                    )
                }
            ),
        }
    }
}

/// What RFC 9110 § 9.3.6 asks of a CONNECT's tunnel destination past what the
/// grammar can refuse.
///
/// `authority-form = uri-host ":" port` quantifies both halves with `*`, so a
/// value naming no port, no host, or a port outside the transport's namespace
/// all derive from the production — and the method's own section is what
/// refuses them. That makes this a *prose* reading rather than a grammar one,
/// and it is separate from [`validate_host_and_optional_port`] for that reason:
/// the grammar half answers the same way in every field that carries an
/// authority, and this half answers only for CONNECT.
///
/// **It assumes the grammar half already passed.** A caller runs
/// [`validate_host_and_optional_port`] first and reports its `Err`; what
/// arrives here is a value whose host and port are both well formed, so the
/// only questions left are the ones the prose adds.
///
/// The reading is shared because the sentences are: § 9.3.6 states them once
/// for every version, and the rules reading HTTP/2 and HTTP/3 pseudo-headers
/// both ask them of the same reassembled `:authority`. Each caller keeps its
/// own sentence — the section governing its version is what a message names —
/// and what is shared is which defect the value has.
pub fn validate_connect_tunnel_authority(value: &str) -> Result<(), ConnectTunnelDefect<'_>> {
    let (host, port) = split_host_and_port(value);
    match port {
        None => Err(ConnectTunnelDefect::PortMissing),
        Some("") => Err(ConnectTunnelDefect::PortEmpty),
        Some(port) if host.is_empty() => Err(ConnectTunnelDefect::HostEmpty { port }),
        Some(port) if port_number(port).is_none() => Err(ConnectTunnelDefect::PortInvalid { port }),
        Some(_) => Ok(()),
    }
}

/// What a CONNECT's `uri-host ":" port` fails to be once its grammar holds.
///
/// Four variants because § 9.3.6 asks four things, and the order they are asked
/// in is the order a value loses components: a port that is not there at all, a
/// port delimiter with nothing after it, a port with no host before it, and a
/// number outside the sixteen bits the transport addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectTunnelDefect<'a> {
    /// No colon anywhere in the value, so no port was written. A CONNECT has no
    /// default port to supply one.
    PortMissing,
    /// The port's delimiter with no digits after it.
    PortEmpty,
    /// A port with nothing before its delimiter, so the value names nothing to
    /// open a tunnel to.
    HostEmpty {
        /// The port it named instead.
        port: &'a str,
    },
    /// A port of digits naming no port in TCP's namespace. `0` is not one of
    /// these: it is inside the namespace, and no sentence here makes a reserved
    /// port an invalid one — the bound is [`port_number`]'s.
    PortInvalid {
        /// The digits.
        port: &'a str,
    },
}

impl ConnectTunnelDefect<'_> {
    /// The finding fragment, naming the value's own defect rather than the
    /// production it failed.
    pub fn message(self) -> String {
        match self {
            Self::PortMissing => "names no port, and a CONNECT has no default port: a client \
                 sends the port number even when the URI reference it started from elided one"
                .to_string(),
            Self::PortEmpty => {
                "ends at the colon with no port number, which a server is required to reject"
                    .to_string()
            }
            Self::HostEmpty { port } => format!(
                "names the port '{port}' and no host, so it names nothing to open a tunnel to"
            ),
            Self::PortInvalid { port } => format!(
                "targets an invalid port number: a TCP port number is one of 65536 values and \
                 '{port}' is not among them, so the connection this CONNECT asks for cannot be \
                 opened to it"
            ),
        }
    }
}

/// One authority in the normal form scheme-based normalization gives it.
///
/// RFC 9110 § 4.2.3 is where what that normalization involves for an "http"
/// or "https" URI is written down, so this function is that list restricted
/// to the one component an authority is: the host is lower-cased, a
/// percent-encoded octet standing for an unreserved character is decoded, and
/// a port that is empty or the scheme's default goes. The list's fourth item —
/// an empty path being equivalent to `/` — is about a component no authority
/// has.
///
/// **Two authorities with one normal form name one authority, and a caller
/// comparing two URIs compares these rather than the octets.** The section
/// licenses the reading without naming a method: "Two HTTP URIs that are
/// equivalent after normalization (using any method) can be assumed to
/// identify the same resource". A reader that reports a *difference* is the
/// one that needs it — a `Content-Location` naming the target with its default
/// port written out names the target — and so is one that reports an
/// *equality*, which misses every spelling the octets keep apart.
///
/// What is *not* folded is as cited as what is. The same sentence that makes
/// the host case-insensitive says every other component is compared with
/// case, so a userinfo subcomponent is carried through as written.
///
/// **The scheme is the caller's to supply, and `None` elides nothing.** A
/// default port is a property of the scheme, and the target of an origin-form
/// request states none (RFC 9112 § 3.3 takes it from the connection), so a
/// caller that cannot name the scheme gets the port compared as written.
///
/// The port is compared as the number § 3.2.3 says it is — so `:080` names
/// the port "http" defaults to — but only where every character in it is a
/// digit, because a value like `+443` parses as a number and derives from no
/// `port`. An empty port is elided only where the scheme defines a default
/// to elide it against, which is the last sentence below.
///
// cite(RFC 9110 § 4.2.3): "Two HTTP URIs that are equivalent after normalization (using any method) can be assumed to identify the same resource, and any HTTP component MAY perform normalization."
// cite(RFC 9110 § 4.2.3): "If the port is equal to the default port for a scheme, the normal form is to omit the port subcomponent."
// cite(RFC 9110 § 4.2.3): "The scheme and host are case-insensitive and normally provided in lowercase; all other components are compared in a case-sensitive manner."
// cite(RFC 9110 § 4.2.3): "Characters other than those in the "reserved" set are equivalent to their percent-encoded octets: the normal form is to not encode them (see Sections 2.1 and 2.2 of [URI])."
// cite(RFC 3986 § 3.2.3): "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (":") character."
// cite(RFC 9110 § 4.2.1): "If the port subcomponent is empty or not given, TCP port 80 (the reserved port for WWW services) is the default."
// cite(RFC 9110 § 4.2.2): "If the port subcomponent is empty or not given, TCP port 443 (the reserved port for HTTP over TLS) is the default."
// cite(RFC 3986 § 6.2.3): "Normalization should not remove delimiters when their associated component is empty unless licensed to do so by the scheme specification."
pub fn normal_form(value: &str, scheme: Option<&str>) -> String {
    // Where the userinfo ends is `authority`'s question and not this rule's;
    // the shared reader owns it, and this was the copy that hand-wrote it.
    let (userinfo, host_and_port) = crate::helpers::authority::split_userinfo(value);
    let (host, port) = crate::helpers::authority::split_host_and_port(host_and_port);

    // Only the two schemes RFC 9110 gives a default port to, matched without
    // regard to case because the scheme is case-insensitive by the sentence
    // above. A target in authority-form — a CONNECT — carries no scheme at
    // all, and § 9.3.6 gives that method no default port either, so nothing
    // is elided from one.
    let default_port = match scheme.map(str::to_ascii_lowercase).as_deref() {
        Some("http") => Some(80u32),
        Some("https") => Some(443u32),
        _ => None,
    };

    let mut out = String::with_capacity(value.len());
    if let Some(userinfo) = userinfo {
        out.push_str(userinfo);
        out.push('@');
    }
    // The order is forced and the second pass is not decoration. Decoding
    // has to run *before* the case fold, because `%50` is `P` and only a
    // fold after the decode makes `EXAM%50LE.com` and `example.com` one
    // host. But that fold then reaches the hexadecimal of the triplets the
    // decode left behind — `%2F` comes back out as `%2f` — which undoes
    // § 6.2.2.1, the sentence cited on the decoder itself. So the decode is
    // run once more over the folded value: it re-uppercases those digits and
    // can decode nothing new, every `unreserved` triplet having gone in the
    // first pass. This was invisible while the decoder was private here,
    // because the step it performs was undone one line later and only the
    // comparison was ever looked at — both sides being folded the same way,
    // the contradiction cost a verdict nothing and cost the *published
    // normal form* its cited spelling.
    //
    // cite(RFC 3986 § 6.2.2.1): "For all URIs, the hexadecimal digits within a percent-encoding triplet (e.g., "%3a" versus "%3A") are case-insensitive and therefore should be normalized to use uppercase letters for the digits A-F."
    let host = crate::helpers::percent_encoding::decode_unreserved(host);
    out.push_str(&crate::helpers::percent_encoding::decode_unreserved(
        &host.to_ascii_lowercase(),
    ));

    if let Some(port) = port {
        let elided = match default_port {
            None => false,
            Some(default) => {
                port.is_empty()
                    || (port.bytes().all(|b| b.is_ascii_digit())
                        && port.parse::<u32>().ok() == Some(default))
            }
        };
        if !elided {
            out.push(':');
            out.push_str(port);
        }
    }

    out
}

#[cfg(test)]
mod tests {

    /// **The bracket question belongs to the composition, and this is what it
    /// used to answer instead.** Without the brackets nothing marks where an
    /// IPv6 address stopped, so `split_host_and_port` takes the first colon and
    /// `fe80::1` reads as a host `fe80` -- a perfectly good `reg-name` -- and a
    /// port `:1`. Every caller without a private copy of this test therefore
    /// reported `uri_port_character_forbidden` and told an operator to fix a
    /// port, where the repair is a pair of brackets round the host. Two of the
    /// nine rules kept that copy and seven did not.
    ///
    /// Both arms of the disjunction are here, because they are two shapes of
    /// one ambiguity: a value that is entirely an address, and an address with
    /// a port-like suffix nothing can delimit.
    #[rstest::rstest]
    #[case("fe80::1")]
    #[case("::1")]
    #[case("2001:db8::1")]
    #[case("fe80::abcd:8080")]
    #[case("::ffff:192.0.2.1")]
    fn a_bare_ipv6_is_a_missing_delimiter_and_never_a_bad_port(#[case] value: &str) {
        let defect = validate_host_and_optional_port(value).expect_err(value);
        assert_eq!(
            crate::violations::uri::host_and_port(defect).id,
            "uri_host_ip_literal_delimiter_missing",
            "{value}"
        );
        assert_eq!(
            defect.message(),
            format!("IPv6 literal '{value}' must be enclosed in square brackets")
        );
    }

    /// The brackets are the whole of what the reader wants, so the same
    /// addresses inside them derive -- with a port and without one. A check
    /// that fired on a bracketed literal would refuse every IPv6 host there is.
    #[rstest::rstest]
    #[case("[fe80::1]")]
    #[case("[::1]:443")]
    #[case("[2001:db8::1]:8080")]
    fn the_same_address_inside_its_brackets_is_a_host(#[case] value: &str) {
        assert_eq!(validate_host_and_optional_port(value), Ok(()));
    }

    /// Written as an address and not one: no host and port either, and the
    /// finding is the address's, naming the whole value. Split at the first
    /// colon, each was a host (`2001`, `fe80`, `1`) with a port holding a hex
    /// digit, a `%` or a colon. Nine groups are not this: the first eight are
    /// an address and the ninth a port nothing delimits, which is the
    /// missing-bracket case above.
    #[rstest::rstest]
    #[case("2001:db8::zz")]
    #[case("fe80::1%eth0")]
    #[case("1:2:3:4:5:6:7:8:9:10")]
    #[case("2001:db8::zz:443")]
    fn an_address_that_is_not_one_is_never_a_bad_port(#[case] value: &str) {
        let defect = validate_host_and_optional_port(value).expect_err(value);
        assert_eq!(
            crate::violations::uri::host_and_port(defect).id,
            "uri_host_ip_literal_malformed",
            "{value}"
        );
        assert_eq!(
            defect.message(),
            format!("'{value}' is not an IPv6 address")
        );
    }

    /// A value that merely holds colons is not an address, and the port defect
    /// is still the right answer for it. This is the arm the disjunction must
    /// not over-reach into: `looks_like_unbracketed_ipv6_with_port` requires
    /// the part before the last colon to parse as an IPv6 address,
    /// `Ipv6Addr::from_str` requires the whole value to, and
    /// `looks_like_unbracketed_ipv6` requires hexadecimal before the first
    /// colon.
    #[rstest::rstest]
    #[case("example.com:80:90")]
    #[case("example.com:ab")]
    fn a_value_that_is_not_an_address_keeps_its_port_defect(#[case] value: &str) {
        let defect = validate_host_and_optional_port(value).expect_err(value);
        assert_eq!(
            crate::violations::uri::host_and_port(defect).id,
            "uri_port_character_forbidden",
            "{value}"
        );
    }
    use super::*;
    use crate::helpers::scheme::scheme_authority_marker;

    /// § 3.2.1's sentence names the *first* colon and exempts an empty tail:
    /// only a nonempty secret is elided, and everything else comes back `None`
    /// so the caller shows the value as written.
    #[test]
    fn userinfo_password_withheld_elides_only_a_nonempty_secret() {
        use super::userinfo_password_withheld;
        assert_eq!(
            userinfo_password_withheld("user:s3cret@h:1"),
            Some("user:...@h:1".into())
        );
        // The first colon decides; later ones are part of the secret and go
        // with it.
        assert_eq!(
            userinfo_password_withheld("user:a:b@h"),
            Some("user:...@h".into())
        );
        assert_eq!(userinfo_password_withheld("user:@h"), None);
        assert_eq!(userinfo_password_withheld("user@h"), None);
        assert_eq!(userinfo_password_withheld("h:1"), None);
    }

    /// What `helpers::ipv6::parse_bracketed_ipv6` used to assert, asked of the
    /// pair that replaced it — and the case it could not answer, which is why it
    /// went: it handed the bracketed content back unexamined, so `[foo]` was a
    /// host to every caller that did not re-examine it, and no caller did.
    #[test]
    fn a_bracketed_host_is_split_and_then_measured() {
        assert_eq!(split_host_and_port("[::1]"), ("[::1]", None));
        assert_eq!(split_host_and_port("[::1]:443"), ("[::1]", Some("443")));
        assert_eq!(
            split_host_and_port("[fe80::1]:80"),
            ("[fe80::1]", Some("80"))
        );
        // The colon belongs to the address, not to a port, and the bracket is
        // what says so.
        assert_eq!(split_host_and_port("[::1]:"), ("[::1]", Some("")));

        assert!(validate_uri_host("[::1]").is_ok());
        assert!(validate_uri_host("[fe80::1]").is_ok());
        // `IPvFuture` is the other alternative of `IP-literal`, and it used to
        // pass here by accident rather than by the production.
        assert!(validate_uri_host("[v7.abc]").is_ok());

        // Four bracket defects that `is_err()` reported as one. The last is not
        // an IP literal that went wrong — it never opened one, and the bracket
        // it carries appears in no host form.
        assert_eq!(
            validate_uri_host("[foo]"),
            Err(UriHostDefect::NotAnIpLiteral("foo"))
        );
        assert_eq!(
            validate_uri_host("[]"),
            Err(UriHostDefect::NotAnIpLiteral(""))
        );
        assert_eq!(
            validate_uri_host("[::1"),
            Err(UriHostDefect::UnclosedBracket("[::1"))
        );
        // Closed before the host ends: both brackets are there, and what
        // follows the second is the defect.
        assert_eq!(
            validate_uri_host("[::1]extra"),
            Err(UriHostDefect::TrailingCharacter {
                character: 'e',
                host: "[::1]extra"
            })
        );
        // What the brackets hold comes first in the value.
        assert_eq!(
            validate_uri_host("[zz]x"),
            Err(UriHostDefect::NotAnIpLiteral("zz"))
        );
        assert_eq!(
            validate_uri_host("2001:db8::1]"),
            Err(UriHostDefect::Bracket("2001:db8::1]"))
        );
    }

    #[test]
    fn uri_host_accepts_what_reg_name_generates() {
        for host in [
            "example.com",
            "EXAMPLE.com",
            "a(b)c",
            "a,b;c=d",
            "%41%42",
            "192.0.2.1",
            // A dotted quad out of range is still a registered name.
            "999.999.999.999",
            "",
            "[2001:db8::1]",
            "[::ffff:192.0.2.1]",
            "[v7.host:name]",
        ] {
            assert!(validate_uri_host(host).is_ok(), "{host}");
        }
        // The rejections, each as the thing it is: an alphabet defect, a
        // malformed triplet, or one of the three bracket answers.
        for (host, want) in [
            (
                "exa mple",
                UriHostDefect::BadCharacter {
                    character: ' ',
                    host: "exa mple",
                },
            ),
            (
                "user@host",
                UriHostDefect::BadCharacter {
                    character: '@',
                    host: "user@host",
                },
            ),
            (
                "a^b",
                UriHostDefect::BadCharacter {
                    character: '^',
                    host: "a^b",
                },
            ),
            (
                "a|b",
                UriHostDefect::BadCharacter {
                    character: '|',
                    host: "a|b",
                },
            ),
            (
                "a\"b",
                UriHostDefect::BadCharacter {
                    character: '"',
                    host: "a\"b",
                },
            ),
            (
                "%4",
                UriHostDefect::PercentEncoding(PercentEncodingDefect::Incomplete),
            ),
            (
                "%zz",
                UriHostDefect::PercentEncoding(PercentEncodingDefect::NotHexDigits("%zz")),
            ),
            (
                "[2001:db8::1",
                UriHostDefect::UnclosedBracket("[2001:db8::1"),
            ),
            (
                "[not-an-address]",
                UriHostDefect::NotAnIpLiteral("not-an-address"),
            ),
            ("2001:db8::1]", UriHostDefect::Bracket("2001:db8::1]")),
        ] {
            assert_eq!(validate_uri_host(host), Err(want), "{host}");
        }
    }

    #[test]
    fn a_delimiter_with_nothing_after_it_is_not_the_same_as_no_delimiter() {
        // The distinction `validate_host_and_optional_port` discards, and the
        // reason this split is its own function: `Host = uri-host [ ":" port ]`
        // generates both, `authority-form = uri-host ":" port` only the first.
        assert_eq!(
            split_host_and_port("example.com:"),
            ("example.com", Some(""))
        );
        assert_eq!(split_host_and_port("example.com"), ("example.com", None));
        assert_eq!(split_host_and_port(":80"), ("", Some("80")));
        assert_eq!(split_host_and_port(":"), ("", Some("")));
        assert_eq!(split_host_and_port(""), ("", None));
        // Every colon inside the brackets belongs to the address; only one after
        // the closing bracket separates a port.
        assert_eq!(split_host_and_port("[::1]:443"), ("[::1]", Some("443")));
        assert_eq!(split_host_and_port("[::1]"), ("[::1]", None));
        assert_eq!(split_host_and_port("2001:db8::1"), ("2001", Some("db8::1")));
    }

    #[test]
    fn host_port_is_star_digit() {
        // `port = *DIGIT` bounds nothing: no minimum, so a colon with nothing
        // after it is a port, and no maximum, so a number no transport could
        // carry is not a syntax question.
        for value in [
            "example.com",
            "example.com:80",
            "example.com:",
            "example.com:0",
            "example.com:99999",
            "[2001:db8::1]:8080",
            "[2001:db8::1]",
        ] {
            assert!(validate_host_and_optional_port(value).is_ok(), "{value}");
        }
        for value in ["example.com:8o8", "exa mple:80", "2001:db8::1", "[::1]x:80"] {
            assert!(validate_host_and_optional_port(value).is_err(), "{value}");
        }
    }

    /// The three axes the four readers of this question used to disagree on:
    /// which characters terminate the component, whether an empty authority is
    /// an authority, and how close the `//` has to sit to the scheme's colon.
    #[test]
    fn authority_component_reads_section_3_2s_sentence_and_nothing_else() {
        // All three terminators, and the end of the value.
        assert_eq!(
            authority_component("http://example.com/p"),
            Some("example.com")
        );
        assert_eq!(
            authority_component("http://example.com?x=1"),
            Some("example.com")
        );
        assert_eq!(
            authority_component("http://example.com#f"),
            Some("example.com")
        );
        assert_eq!(
            authority_component("http://example.com"),
            Some("example.com")
        );
        // The `//` is what the search is for; a scheme in front of it is
        // optional, and a network-path reference carries one without any.
        assert_eq!(authority_component("//example.com/p"), Some("example.com"));
        // Every subcomponent stays in: this function answers where the
        // component ends and nothing about what is inside it.
        assert_eq!(
            authority_component("http://user:pass@[::1]:8080/p"),
            Some("user:pass@[::1]:8080")
        );
        // `Some("")` and `None` are different answers — `reg-name` is
        // `*( ... )`, so the first value carries an empty authority and the
        // second carries none.
        assert_eq!(authority_component("http://"), Some(""));
        assert_eq!(authority_component("http:///p"), Some(""));
        assert_eq!(authority_component("http:/p"), None);
        // No `//` at all, in each of the forms that reach this.
        for none in ["/p", "p", "", "mailto:a@b", "example.com:443", "*", "?x"] {
            assert_eq!(authority_component(none), None, "{none}");
        }
        // The `//` must follow the scheme's colon immediately. Here the scheme
        // is `a` and `b://c` is a `path-rootless`, so the value carries no
        // authority — which a bare search for `://` reads the other way.
        assert_eq!(authority_component("a:b://c"), None);
        assert!(scheme_authority_marker("a:b://c").is_some());
    }

    /// The axis the three copies of this predicate disagreed on was `0`, and
    /// the ones either side of the namespace are what it is not.
    #[test]
    fn port_number_holds_the_sixteen_bit_namespace_including_its_reserved_edge() {
        assert_eq!(port_number("0"), Some(0));
        assert_eq!(port_number("1"), Some(1));
        assert_eq!(port_number("443"), Some(443));
        assert_eq!(port_number("65535"), Some(65535));
        assert_eq!(port_number("65536"), None);
        // A `*DIGIT` has no length bound, so an overflow is an answer rather
        // than an early return.
        assert_eq!(port_number("999999999999999999999999"), None);
        // Leading zeros are digits: `port = *DIGIT` writes no canonical form,
        // and the number is what it is.
        assert_eq!(port_number("080"), Some(80));
        assert_eq!(port_number("00000"), Some(0));
        // Not a run of digits at all, which is a different reason for the same
        // answer — `u16::from_str` would have taken the sign.
        assert_eq!(port_number(""), None);
        assert_eq!(port_number("+80"), None);
        assert_eq!(port_number("-1"), None);
        assert_eq!(port_number("8o8"), None);
        assert_eq!(port_number(" 80"), None);
    }

    #[test]
    fn userinfo_is_split_at_the_last_at_sign() {
        assert_eq!(split_userinfo("example.com"), (None, "example.com"));
        assert_eq!(
            split_userinfo("user@example.com"),
            (Some("user"), "example.com")
        );
        assert_eq!(
            split_userinfo("user:pass@example.com:8080"),
            (Some("user:pass"), "example.com:8080")
        );
        // No `userinfo` and no `reg-name` holds an at-sign, so a second one
        // derives from nothing; the host half stays the short one.
        assert_eq!(
            split_userinfo("a@b@example.com"),
            (Some("a@b"), "example.com")
        );
        // The delimiter with nothing before it is a present-but-empty userinfo,
        // which `*( ... )` generates.
        assert_eq!(split_userinfo("@example.com"), (Some(""), "example.com"));
        assert_eq!(split_userinfo(""), (None, ""));
    }

    /// The host parser percent-decodes before it asks whether a host ends in
    /// a number, so a percent-encoded host is read as what it decodes to
    /// (WPT's urltestdata: `%30%78%63%30%2e%30%32%35%30.01` is 192.168.0.1).
    /// A decoded octet outside ASCII goes through IDNA, and nothing is said.
    #[rstest::rstest]
    #[case::decodes_to_an_address(
        "http://%30%78%63%30%2e%30%32%35%30.01",
        Some(UrlAuthorityReading::HostReadAs {
            host: "%30%78%63%30%2e%30%32%35%30.01",
            address: "192.168.0.1".into()
        })
    )]
    #[case::decodes_to_a_refused_number(
        "http://%32%35%36.1.1.1/",
        Some(UrlAuthorityReading::HostRefused("%32%35%36.1.1.1"))
    )]
    #[case::decodes_to_the_dotted_quad("http://%31.%32.%33.%34/", None)]
    #[case::decodes_to_a_name("http://%61.com/", None)]
    #[case::outside_ascii("http://%C2%B9.2/", None)]
    #[case::written_plainly("http://192.168.257/", Some(UrlAuthorityReading::HostReadAs {
        host: "192.168.257",
        address: "192.168.1.1".into()
    }))]
    #[case::refused_plainly(
        "http://10000000000",
        Some(UrlAuthorityReading::HostRefused("10000000000"))
    )]
    fn the_host_is_read_percent_decoded(
        #[case] reference: &str,
        #[case] expected: Option<UrlAuthorityReading<'_>>,
    ) {
        assert_eq!(url_standard_reading(reference), expected, "{reference}");
    }

    /// An authority with a second `@` is reported where the userinfo is read,
    /// naming the host after the last `@` (where a browser's URL parser begins
    /// it) and never the userinfo, which may hold a password. One `@`, or none,
    /// is the host's question as before.
    #[rstest::rstest]
    #[case::two("sc://a@b@c/", Some("reads the host 'c'"))]
    #[case::three("https://@test@test@example:800/", Some("reads the host 'example'"))]
    #[case::no_host("sc://te@s:secret@/", Some("finds no host after it"))]
    #[case::one("sc://a@c/", None)]
    #[case::none("sc://c/", None)]
    #[case::at_in_path("sc://c/a@b@d", None)]
    fn a_second_at_sign_is_the_userinfos_defect(
        #[case] reference: &str,
        #[case] expected: Option<&str>,
    ) {
        let defect = reference_host_defect(reference);
        match expected {
            Some(fragment) => {
                let defect = defect.expect("a defect");
                assert!(
                    matches!(defect, ReferenceAuthorityDefect::UserinfoAtSign { .. }),
                    "{defect:?}"
                );
                let message = defect.message();
                assert!(message.contains(fragment), "{message}");
                assert!(!message.contains("secret"), "{message}");
            }
            None => assert!(
                !matches!(
                    defect,
                    Some(ReferenceAuthorityDefect::UserinfoAtSign { .. })
                ),
                "{reference}: {defect:?}"
            ),
        }
    }

    /// A `%` not followed by two hex digits is kept as written, as the
    /// percent-decoding the host parser runs keeps it; `u8::from_str_radix`
    /// alone would take `%+1` for an encoded octet.
    #[rstest::rstest]
    #[case("%+1", Some("%+1"))]
    #[case("%4", Some("%4"))]
    #[case("%41%2E", Some("A."))]
    #[case("a%e9", None)]
    fn a_percent_without_two_hex_digits_is_kept(
        #[case] host: &str,
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(url_standard_domain(host).as_deref(), expected, "{host}");
    }
}
