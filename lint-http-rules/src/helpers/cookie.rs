// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Cookie-related helpers used by cookie-related rules.

use crate::helpers::authority::ip_address;
use crate::helpers::request_target::{
    target_uri_host, target_uri_trustworthiness, ConnectionSecurity,
};

/// The channel a request travelled, as a user agent's cookie store sees it.
///
/// RFC 6265 § 5.4 hands the definition of a "secure" protocol to the user
/// agent, and RFC 6265bis § 5.8.3 says what user agents do with it: a
/// connection is secure when it uses transport-layer security "or if the host
/// is trusted", and most consider "localhost" a trusted host. Chrome and
/// Firefox keep and send `Secure` cookies to it over `http`, and to the
/// loopback addresses that name the same machine. So a target saying `http` to
/// a loopback host is a secure channel here. Read off the scheme alone, every
/// local app setting a `Secure` cookie drew `cookie_secure_ignored` on every
/// later request, which is the request a developer behind this proxy makes
/// most. The hosts a user agent trusts are the ones it trusts for a secure
/// context, so the answer is [`target_uri_trustworthiness`]'s.
// cite(draft-ietf-httpbis-rfc6265bis § 5.8.3): "Typically, user agents consider a connection secure if the connection makes use of transport-layer security, such as SSL or TLS [TLS13], or if the host is trusted. For example, most user agents consider "https" to be a scheme that denotes a secure protocol and "localhost" to be trusted host."
pub fn retrieval_channel(request_target: &str, request_host: &str) -> ConnectionSecurity {
    target_uri_trustworthiness(request_target, request_host)
}

/// The ways a `Set-Cookie` `Path` attribute fails, named rather than described.
///
/// The two halves are not the same kind of finding, and the type is what makes
/// that legible. [`Empty`](Self::Empty) and [`NotAbsolute`](Self::NotAbsolute)
/// are not *syntax* errors at all — RFC 6265 § 5.2.4 has the user agent replace
/// such a value with the default-path, so the cookie still works and the server
/// has merely written something that does nothing. The remaining four are
/// grammar: § 4.1.1's `path-value` admits neither of them.
///
/// A caller that wants to report the two halves differently now can. Before
/// this was an enum, one of the tests below asked
/// `msg.contains("should start with '/'") || msg.contains("invalid")` — an `||`
/// that exists precisely because a `String` cannot say which defect it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookiePathDefect<'a> {
    /// No value after trimming. § 5.2.4 substitutes the default-path.
    Empty,
    /// Present but not rooted at `/`; § 5.2.4 substitutes the default-path.
    /// Carries the value **as written**, untrimmed, because that is what the
    /// server sent and the trim is this function's own tolerance.
    NotAbsolute(&'a str),
    /// A `%` that no two hex digits follow. Found by
    /// [`crate::helpers::percent_encoding::percent_encoding_defect`], which owns the
    /// production, and carried typed so the message can name the octets. The
    /// grammar derives it; what it costs is a cookie no URI path-matches.
    PercentEncoding(crate::helpers::percent_encoding::PercentEncodingDefect<'a>),
    /// An octet at or above %x80. `path-value` is built on `CHAR` = %x01-7F,
    /// so non-ASCII derives from nothing and has to be percent-encoded.
    ///
    /// Each character variant carries the path it stands in (trimmed, as the
    /// walk read it) and the octet itself, so the finding names both: an
    /// operator looks for a value in the response, and a byte offset into a
    /// value it was not shown is not one it can find.
    NonAscii(&'a str, char),
    /// A `CTL`, which `path-value` excludes by name. HTAB is one of these, not
    /// a [`Whitespace`](Self::Whitespace), and the only one a field value
    /// carries.
    ControlCharacter(&'a str, char),
    /// SP, which `CHAR` admits and this profile does not. Stricter than the
    /// grammar on purpose.
    Whitespace(&'a str),
}

impl CookiePathDefect<'_> {
    /// The finding fragment. Callers embed this in a sentence naming the
    /// attribute, which is why it does not name it itself.
    pub fn message(&self) -> String {
        match self {
            // What § 5.2.4 does with both: the default-path, as for no Path.
            // cite(RFC 6265 § 5.2.4): "If the attribute-value is empty or if the first character of the attribute-value is not %x2F ("/"): Let cookie-path be the default-path."
            Self::Empty => "Path attribute is empty, so a user agent gives the cookie the default path, as though Path were not written".to_string(),
            Self::NotAbsolute(written) => {
                format!("Path should start with '/': '{written}', and one that does not is replaced: a user agent gives the cookie the default path, as though Path were not written")
            }
            Self::PercentEncoding(defect) => {
                let what = match defect {
                    crate::helpers::percent_encoding::PercentEncodingDefect::Incomplete => {
                        "Path ends in a '%' that two hex digits do not follow".to_string()
                    }
                    crate::helpers::percent_encoding::PercentEncodingDefect::NotHexDigits(seq) => {
                        format!(
                            "Path holds '{}', a '%' that two hex digits do not follow",
                            crate::helpers::shown::shown_in_finding(seq)
                        )
                    }
                };
                format!(
                    "{what}; a request path that path-matches the cookie holds the same octets, \
                     and no URI does"
                )
            }
            Self::NonAscii(path, c) => format!(
                "Path '{}' holds {}, an octet outside US-ASCII, which `path-value` does not \
                 admit; percent-encode it",
                crate::helpers::shown::shown_in_finding(path),
                crate::helpers::shown::describe_char(*c)
            ),
            // The tab is named as a tab, with its cost: it is the one control
            // octet a field value carries, and the URL parser removes every
            // tab from a URL, so no request path ever holds the one written
            // here.
            // cite(URL § 4.4): "Remove all ASCII tab or newline from input."
            Self::ControlCharacter(path, '\t') => format!(
                "Path '{}' holds a tab (0x09), a control octet `path-value` excludes; a URL \
                 never carries one, so no request path-matches the cookie",
                crate::helpers::shown::shown_in_finding(path)
            ),
            Self::ControlCharacter(path, c) => format!(
                "Path '{}' holds {}, a control octet `path-value` excludes",
                crate::helpers::shown::shown_in_finding(path),
                crate::helpers::shown::describe_char(*c)
            ),
            Self::Whitespace(path) => format!(
                "Path '{}' holds an unencoded space, which `path-value` admits and this \
                 profile asks to be written '%20'",
                crate::helpers::shown::shown_in_finding(path)
            ),
        }
    }
}

/// Validate a `Path` attribute value from a `Set-Cookie` header.
///
/// Rules enforced:
/// - Must not be empty
/// - Must start with `/`
/// - Must not contain ASCII control characters (0x00-0x1F or 0x7F)
/// - Must not contain literal whitespace characters (space, tab)
/// - Percent-encodings ("%" followed by two hex digits) are accepted
///
/// The character defects carry the **trimmed** value, the one the walk read,
/// while [`CookiePathDefect::NotAbsolute`] carries the value as written. That
/// asymmetry was already here when the errors were strings; naming the variants
/// is what made it visible enough to write down.
pub fn validate_cookie_path(s: &str) -> Result<(), CookiePathDefect<'_>> {
    let v = crate::helpers::headers::trim_ows(s);
    // Empty and non-`/` values are not a *syntax* error: §5.2.4 has the user
    // agent replace them with the default-path. That semantics is cited at the
    // sole call site (`cookie_path_valid`); here we flag them as the
    // latent misconfiguration they are and go on to enforce the character
    // grammar below.
    if v.is_empty() {
        return Err(CookiePathDefect::Empty);
    }
    if !v.starts_with('/') {
        return Err(CookiePathDefect::NotAbsolute(s));
    }

    // The loop holds the server to §4.1.1's `path-value = <any CHAR except CTLs
    // or ";">`: CHAR is %x01-7F (so non-ASCII is rejected) and CTLs are excluded
    // (the `";"` is excluded structurally — the caller splits on it). Whitespace
    // is a stricter-than-grammar profile (space is a legal CHAR; see the RFC
    // 9110 §5.6.3 SpecRef), except tab, which is itself a CTL.
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    //
    // The space is remembered rather than returned: it is the profile, at
    // `info`, and returned where it stood it answered for a raw non-ASCII
    // octet after it, which the grammar does not derive.
    //
    // A `char` at a time, because the value arrives one `char` per octet: the
    // `char` is the octet a finding names.
    let mut space = false;
    for c in v.chars() {
        if !c.is_ascii() {
            return Err(CookiePathDefect::NonAscii(v, c));
        }
        // The CTLs and DEL. HTAB is among them, so the space below is SP alone.
        if c.is_ascii_control() {
            return Err(CookiePathDefect::ControlCharacter(v, c));
        }
        space |= c == ' ';
    }
    if space {
        return Err(CookiePathDefect::Whitespace(v));
    }

    // After the walk, because the grammar derives a `%` wherever it stands and
    // this is the rule's own profile at `info`: read first, it hid a raw
    // non-ASCII octet the grammar does not derive behind it.
    if let Some(defect) = crate::helpers::percent_encoding::percent_encoding_defect(v) {
        return Err(CookiePathDefect::PercentEncoding(defect));
    }

    Ok(())
}

/// Representation of a parsed `Set-Cookie` value and some derived metadata.
/// SameSite attribute values as defined in RFC 6265bis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SameSite {
    /// Explicit `SameSite=Strict`.
    Strict,
    /// Explicit `SameSite=Lax`.
    Lax,
    /// Explicit `SameSite=None`.
    None,
    /// Attribute not specified or unrecognized; browsers treat this as the
    /// default (which is effectively `Lax` in modern implementations).
    Unspecified,
}

pub struct Cookie {
    pub name: String,
    pub value: String,
    /// Effective cookie domain (lowercased, no leading dot)
    pub domain: String,
    /// True when the cookie was set with no `Domain` attribute.  Per RFC 6265
    /// §5.3 such a cookie is "host-only" and its domain is the request-host;
    /// §5.4 then permits sending it only to that exact host, never a subdomain.
    pub host_only: bool,
    /// Effective path attribute
    pub path: String,
    pub secure: bool,
    /// Expiration time, if known (computed from Max-Age or Expires).  A value
    /// less-or-equal to the transaction timestamp is treated as expired.
    pub expiration: Option<jiff::Timestamp>,
    /// Parsed SameSite directive (if any).
    pub same_site: SameSite,
}

/// § 5.1.3's domain-match, of a string against a domain string, both already
/// lowercased: identical, or the domain a dot-separated suffix of a string
/// that is a host name. What [`Cookie::domain_matches`] asks after the
/// host-only rule, and what § 5.7 asks of a `Domain` attribute and of two
/// stored cookies.
///
/// **The suffix arm is three conditions, and this answered two.** A request
/// to `10.1.2.3` domain-matched `Domain=1.2.3`, so the cookie that line wrote
/// was kept, where every user agent ignores it, and its `Set-Cookie` drew
/// nothing. An address matches only itself.
// cite(RFC 6265 § 5.1.3): "The domain string is a suffix of the string."
// cite(RFC 6265 § 5.1.3): "The last character of the string that is not included in the domain string is a %x2E (".") character."
// cite(RFC 6265 § 5.1.3): "The string is a host name (i.e., not an IP address)."
fn domain_match(string: &str, domain: &str) -> bool {
    string == domain
        || (string
            .strip_suffix(domain)
            .is_some_and(|head| head.ends_with('.'))
            && ip_address(string).is_none())
}

impl Cookie {
    /// Returns `true` if the cookie is considered expired at `when`.
    pub fn is_expired_at(&self, when: jiff::Timestamp) -> bool {
        if let Some(exp) = self.expiration {
            exp <= when
        } else {
            false
        }
    }

    /// Domain-match check following RFC 6265 §5.1.3, refined by the host-only
    /// inclusion rule of §5.4: a host-only cookie matches only its exact host.
    /// Only the host portion of the request URI should be supplied (no port).
    // cite(RFC 6265 § 5.1.3, label: cookie domain-match): "A string domain-matches a given domain string if at least one of the following conditions hold"
    pub fn domain_matches(&self, request_host: &str) -> bool {
        let req = request_host.to_ascii_lowercase();
        let dom = self.domain.as_str();
        if req == dom {
            return true;
        }
        // A host-only cookie (set without a Domain attribute) is bound to its
        // exact host; §5.4 lists request-host-*identical* as the only inclusion
        // condition for it, so it never matches a subdomain even though the
        // suffix test below would otherwise accept one.
        // cite(RFC 6265 § 5.4): "The cookie's host-only-flag is true and the canonicalized request-host is identical to the cookie's domain."
        if self.host_only {
            return false;
        }
        domain_match(&req, dom)
    }

    /// § 5.4's third requirement on the cookie-list: a `Secure` cookie belongs
    /// in it only when the request-uri's scheme denotes a secure protocol.
    ///
    /// **The third state of [`ConnectionSecurity`] is the reason this is a
    /// method and not `!secure || scheme == "https"` written out at each call
    /// site**, which is how all three of this crate's callers had it. A
    /// request-target in origin-form states no scheme, so it is not a scheme
    /// that fails to denote a secure protocol — it is no evidence either way,
    /// and the ordinary HTTP/1.1 request over TLS is exactly that shape. Read
    /// as insecure, such a request accuses a conforming user agent of putting
    /// a `Secure` cookie on the wire in the clear; read here, it leaves the
    /// requirement unjudged and the other two conjuncts to speak.
    ///
    /// The § 5.4 requirement names no scheme itself: the NOTE below hands the
    /// definition to the user agent, and what this crate takes from it is the
    /// example the NOTE gives and nothing wider.
    // cite(RFC 6265 § 5.4, label: the secure-only requirement): "If the cookie's secure-only-flag is true, then the request-uri's scheme must denote a "secure" protocol (as defined by the user agent)."
    // cite(RFC 6265 § 5.4, label: which schemes are secure): "The notion of a "secure" protocol is not defined by this document."
    pub fn channel_allows(&self, security: ConnectionSecurity) -> bool {
        !self.secure || !security.is_known_insecure()
    }

    /// Path-match per RFC 6265 §5.1.4.  `request_path` should be the path
    /// component extracted from the request-target (leading '/' or "/").
    // cite(RFC 6265 § 5.1.4, label: cookie path-match): "A request-path path-matches a given cookie-path if at least one of the following conditions holds"
    pub fn path_matches(&self, request_path: &str) -> bool {
        let cookie_path = self.path.as_str();
        // RFC 6265 §5.1.4:
        // 1. If the cookie-path and the request-path are identical, the
        //    path-matches.
        if request_path == cookie_path {
            return true;
        }
        // 2. If the cookie-path is a prefix of the request-path, and either
        //    the last character of the cookie-path is %x2F ("/") or the
        //    character following the cookie-path in the request-path is %x2F
        //    ("/"), then the path-matches.
        if !request_path.starts_with(cookie_path) {
            return false;
        }
        if cookie_path.ends_with('/') {
            return true;
        }
        matches!(request_path.as_bytes().get(cookie_path.len()), Some(b'/'))
    }
}

/// One `cookie-av`: an attribute name, and the value it carries if any.
///
/// `value` distinguishes "no `=` was written" (`None`) from "an `=` with
/// nothing after it" (`Some("")`), because the two are different defects for
/// the flag attributes: `Secure` takes no value at all, so `Secure=` is a
/// sender writing one.
// cite(RFC 6265 § 4.1.1): "cookie-av         = expires-av / max-age-av / domain-av / path-av / secure-av / httponly-av / extension-av"
pub struct Attribute<'a> {
    pub name: &'a str,
    pub value: Option<&'a str>,
}

impl Attribute<'_> {
    /// Whether this is the named attribute, compared case-insensitively.
    // cite(RFC 6265 § 5.2.1): "If the attribute-name case-insensitively matches the string "Expires", the user agent MUST process the cookie-av as follows."
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// Whether a value was written after the `=`.
    pub fn has_value(&self) -> bool {
        self.value.is_some_and(|v| !v.is_empty())
    }
}

/// The cookie one `Set-Cookie` field line is about, named as a finding names it.
///
/// A response is allowed to set many cookies and does — RFC 6265 § 3 tells an
/// origin server not to fold them onto one line ("Origin servers SHOULD NOT
/// fold multiple Set-Cookie header fields into a single header field"), so each
/// line is a separate cookie with its own name, value and attributes. A rule
/// reading the field therefore answers once per cookie, and two of its findings
/// carry the same sentence unless each says which cookie it is about.
///
/// The cookie-name is what tells them apart: § 4.1.1 puts it first on the line,
/// before the `=`. A line that wrote no `=` has no name to give, and the empty
/// string is how this says so — [`about_cookie`] then leaves the sentence
/// alone, because a finding naming `cookie ''` names nothing.
// cite(RFC 6265 § 4.1.1): "cookie-pair       = cookie-name "=" cookie-value cookie-name       = token"
pub fn set_cookie_name(line: &str) -> &str {
    set_cookie_pair(line).map_or("", |(name, _)| name)
}

/// The cookie-name and cookie-value one `Set-Cookie` line sets, split the way
/// § 5.2 stores them: at the first `=`, each side stripped of the whitespace
/// HTTP writes around it. `None` for a line with no `=`, which § 5.2 ignores
/// entirely.
// cite(RFC 6265 § 5.2): "If the name-value-pair string lacks a %x3D ("=") character, ignore the set-cookie-string entirely."
pub fn set_cookie_pair(line: &str) -> Option<(&str, &str)> {
    let (name, value) = split_set_cookie(line).0.split_once('=')?;
    Some((
        crate::helpers::headers::trim_ows(name),
        crate::helpers::headers::trim_ows(value),
    ))
}

/// What a finding claims, and then which cookie it claims it of.
///
/// The name goes after the sentence rather than into it: what is wrong is what
/// an operator reads first, and which of ten cookies it is wrong about is what
/// they read next to find the line. Written once here so that the rules reading
/// `Set-Cookie` cannot say it three different ways.
pub fn about_cookie(name: &str, sentence: impl std::fmt::Display) -> String {
    if name.is_empty() {
        sentence.to_string()
    } else {
        format!(
            "{sentence} (cookie '{}')",
            crate::helpers::shown::shown_in_finding(name)
        )
    }
}

/// `message` without the closing clause [`about_cookie`] names its cookie in,
/// or `message` whole when it names none.
///
/// A grouped report keys on what a finding says, and the cookie is *where* it
/// was met, not what is wrong: one `Domain=.example.com` on every cookie a
/// server sets is one defect, and keyed with the name it was a group per
/// cookie. The clause is this module's own spelling, so the key that reads
/// past it reads it here.
pub fn without_cookie_named(message: &str) -> &str {
    message
        .strip_suffix("')")
        .and_then(|rest| rest.rfind(" (cookie '").map(|at| &message[..at]))
        .unwrap_or(message)
}

/// Split one `Set-Cookie` field line into its cookie-pair and its attributes.
///
/// The parser below and the rule that reports attribute defects were each
/// splitting this line themselves, on the same two characters, and neither
/// could say what the other did with an empty segment. The pair comes back as
/// written — judging it is the caller's job — and the attributes come back with
/// the empty segments a stray `;` produces already dropped.
///
/// **Each segment loses its SP and HTAB and nothing else.** A line read as
/// written carries one `char` per octet, and `str::trim` takes U+00A0 and
/// U+0085 for whitespace — the octets %xA0 and %x85, which no `cookie-octet`,
/// `token` or `path-value` admits. Cut that way, `a=1` followed by %xA0 was
/// judged as `a=1` and drew nothing, where a user agent strips only WSP and
/// stores the octet.
// cite(RFC 6265 § 4.1.1): "set-cookie-string = cookie-pair *( ";" SP cookie-av )"
// cite(RFC 6265 § 5.2): "Remove any leading or trailing WSP characters from the name string and the value string."
pub fn split_set_cookie(line: &str) -> (&str, impl Iterator<Item = Attribute<'_>>) {
    let mut segments = line.split(';').map(crate::helpers::headers::trim_ows);
    // `split` always yields at least one segment, so the pair is whatever
    // stands before the first `;` — possibly empty, which is a defect the
    // caller names.
    let pair = segments.next().unwrap_or("");
    let attributes = segments
        .filter(|segment| !segment.is_empty())
        .map(|segment| match segment.split_once('=') {
            Some((name, value)) => Attribute {
                name: crate::helpers::headers::trim_ows(name),
                value: Some(crate::helpers::headers::trim_ows(value)),
            },
            None => Attribute {
                name: segment,
                value: None,
            },
        });
    (pair, attributes)
}

/// Every `cookie-av` segment of one `Set-Cookie` field line exactly as
/// written: whatever stands after each `;`, untrimmed and with the empty ones
/// kept.
///
/// [`split_set_cookie`] makes the same cut and trims each segment the way
/// § 5.2 has a user agent do, which is right for every question about what an
/// attribute says and wrong for the one about how it was separated: the `SP`
/// § 4.1.1 prints after each `;` is exactly what the trim removes.
// cite(RFC 6265 § 4.1.1): "set-cookie-string = cookie-pair *( ";" SP cookie-av )"
pub fn set_cookie_segments_as_written(line: &str) -> impl Iterator<Item = &str> {
    set_cookie_parts_as_written(line).skip(1)
}

/// [`set_cookie_segments_as_written`] with the `cookie-pair` in front: every
/// part of the line between its `;`s, untrimmed, for the question of what
/// stands beside each one, which the pair answers as well as an attribute.
pub fn set_cookie_parts_as_written(line: &str) -> impl Iterator<Item = &str> {
    line.split(';')
}

/// The host the request was sent to, which a cookie with no `Domain` is bound
/// to — `None` when nothing in the request names one.
///
/// **This asked the request-target for a `://` and took what followed**, which
/// is two readings wrong at once. A target in origin-form has no `://` and the
/// host is in `Host`, so the store bound every cookie of an ordinary HTTP/1.1
/// exchange to the empty string; the comment that stood here recorded that as
/// a property — "an empty domain matches no request later" — rather than as
/// the defect it is, and it held only because the request side read the host
/// the same wrong way and the two empties matched each other. And a `://`
/// further along a target is ordinary data: `/login?next=https://evil.example/`
/// bound a host-only cookie to `evil.example`, a host the message never
/// addressed, out of a value the sender does not control.
///
/// [`target_uri_host`] is § 3.3's reconstruction and refuses both.
// cite(RFC 6265 § 5.3): "Set the cookie's host-only-flag to true."
// cite(RFC 6265 § 5.3, label: the host-only domain): "Set the cookie's domain to the canonicalized request-host."
fn default_domain(request_uri: &str, request_headers: &hyper::HeaderMap) -> Option<String> {
    target_uri_host(request_uri, request_headers)
}

/// The default-path of a cookie set by a request to `request_uri`.
///
/// The branches are § 5.1.4's numbered steps, in its order.
// cite(RFC 6265 § 5.1.4): "The user agent MUST use an algorithm equivalent to the following algorithm to compute the default-path of a cookie:"
fn default_path(request_uri: &str) -> String {
    let Some(p) = crate::helpers::request_target::extract_path_from_request_target(request_uri)
    else {
        return "/".into();
    };
    // Step 2. Quoted here only as its tail: the step opens "If the uri-path is
    // empty or if the first character of the uri-" and the document's line
    // break lands inside `uri-path`, so the sentence cannot be quoted whole.
    // cite(RFC 6265 § 5.1.4): "output %x2F ("/") and skip the remaining steps."
    if !p.starts_with('/') {
        return "/".into();
    }
    // cite(RFC 6265 § 5.1.4): "If the uri-path contains no more than one %x2F ("/") character, output %x2F ("/") and skip the remaining step."
    if p.matches('/').count() <= 1 {
        return "/".into();
    }
    // cite(RFC 6265 § 5.1.4): "Output the characters of the uri-path from the first character up to, but not including, the right-most %x2F ("/")."
    match p.rfind('/') {
        Some(0) | None => "/".into(),
        Some(pos) => p[..pos].to_string(),
    }
}

/// What one `Set-Cookie` line writes, read the way § 5.6 has a user agent read
/// its attributes, before § 5.7 decides whether the cookie is stored.
struct Written {
    name: String,
    value: String,
    /// The last non-empty `Domain`, lowercased, its leading dot dropped. `Some("")`
    /// is a `Domain=.`, which § 5.7 reads as no domain at all.
    domain: Option<String>,
    /// The last `Path` attribute's cookie-path, or `None` where the line wrote
    /// none. One that is empty or does not start with `/` is the default-path,
    /// and is still a `Path` attribute the line wrote.
    path: Option<String>,
    secure: bool,
    max_age: Option<i64>,
    expires: Option<jiff::Timestamp>,
    same_site: SameSite,
    /// Whether the line wrote `Partitioned`, in any case.
    partitioned: bool,
}

/// Why a user agent ignores a `Set-Cookie` line entirely: the steps of RFC
/// 6265bis § 5.7 that abort the storage model for one cookie, in the order
/// the algorithm takes them.
///
/// **A store that kept these was a store of cookies no user agent holds.** A
/// browser that ignored a `__Host-` cookie carrying a `Domain`, and went on
/// sending the value it already had, was reported for sending a stale one --
/// the client blamed for the server's line, and the server's line reported by
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageRefusal {
    /// A name and value whose lengths sum past 4096 octets, which the parsing
    /// algorithm ignores before any attribute is read; `octets` is the sum.
    PairTooLong { octets: usize },
    /// A `Domain` that is a public suffix and not the request host itself: a
    /// single label, which the Public Suffix List's implicit `*` rule makes one.
    /// Longer suffixes (`co.uk`) need the list and are not read.
    DomainPublicSuffix { domain: String },
    /// A `Domain` the request host does not domain-match: the domain-attribute
    /// as § 5.7 reads it, and the host, both lowercased.
    DomainNotMatched { domain: String, host: String },
    /// `Secure`, set from a connection the target says was not secure.
    SecureOverInsecure,
    /// `SameSite=None` with no `Secure`.
    SameSiteNoneNotSecure,
    /// `Partitioned` with no `Secure`, which the document defining the
    /// attribute has a user agent ignore.
    PartitionedNotSecure,
    /// A name beginning `__Secure-` with no `Secure`.
    SecurePrefixUnmet,
    /// A name beginning `__Host-` without all three of `Secure`, a host-only
    /// scope and a `Path` attribute of `/`; each field says whether that one
    /// was met.
    HostPrefixUnmet {
        secure: bool,
        host_only: bool,
        path_slash: bool,
    },
}

fn read_set_cookie(header_value: &str, request_uri: &str) -> Option<Written> {
    // The name and value [`stored_pair`] reads, which is what the user agent
    // keeps: `abc` was read here as a cookie named `abc` with no value, which
    // neither document stores, and which replaced an `abc=1` the user agent
    // keeps beside the nameless cookie.
    let (name, value) = stored_pair(header_value)?;
    let mut written = Written {
        name: name.to_string(),
        value: value.to_string(),
        domain: None,
        path: None,
        secure: false,
        max_age: None,
        expires: None,
        same_site: SameSite::Unspecified,
        partitioned: false,
    };
    for attr in split_set_cookie(header_value).1 {
        let val_opt = attr.value;
        // An attribute whose value is longer than the parser keeps is not in
        // the cookie-attribute-list, so it decides nothing, and an earlier one
        // of the same name stands.
        if val_opt.is_some_and(attribute_value_too_long) {
            continue;
        }
        match attr.name.to_ascii_lowercase().as_str() {
            // Every `Domain` is appended, an empty one too, and the last one
            // decides: one with nothing in it, or nothing but the dot the
            // draft strips, leaves the cookie host-only. An empty value used
            // to become a domain of `""`, which no host matches, and the
            // cookie was stored for nowhere.
            // cite(draft-ietf-httpbis-rfc6265bis § 5.6.3): "If cookie-domain starts with %x2E ("."), let cookie-domain be cookie-domain without its leading %x2E (".")."
            "domain" => {
                let v = val_opt.unwrap_or("");
                written.domain = Some(v.strip_prefix('.').unwrap_or(v).to_ascii_lowercase());
            }
            // The last `Path` decides, whatever it holds: one that is empty or
            // does not start with `/` is the default-path, not an attribute
            // that leaves an earlier one standing. And it is still a `Path`
            // the line wrote, which is what a `__Host-` name asks for.
            // cite(RFC 6265 § 5.2.4, label: cookie Path attribute): "If the attribute-value is empty or if the first character of the attribute-value is not %x2F ("/"):"
            "path" => {
                written.path = Some(match val_opt {
                    Some(v) if v.starts_with('/') => v.to_string(),
                    _ => default_path(request_uri),
                });
            }
            "secure" => {
                written.secure = true;
            }
            "max-age" => {
                if let Some(n) = val_opt.and_then(max_age_seconds) {
                    written.max_age = Some(n);
                }
            }
            // § 5.2.1 sends a user agent to § 5.1.1 for this attribute and
            // nowhere else, so the store reads it with the algorithm the
            // recipient is obliged to use. It used to ask
            // `parse_http_date_to_datetime`, which is § 5.6.7's `HTTP-date` and
            // refuses everything § 5.1.1 tolerates: on the counted wire that
            // silently dropped the expiry of every hyphenated value, and the
            // shape it mattered for is the ordinary way a server deletes a
            // cookie -- `Expires=Thu, 01-Jan-1970 00:00:00 GMT`, which parsed
            // as nothing, left `expiration` at `None`, and made
            // `is_expired_at` answer `false` for a cookie the user agent had
            // just discarded.
            "expires" => {
                if let Some(v) = val_opt {
                    if let Some(dt) = cookie_date_instant(v) {
                        written.expires = Some(dt);
                    }
                }
            }
            "partitioned" => written.partitioned = true,
            "samesite" => {
                if let Some(v) = val_opt {
                    let norm = v.to_ascii_lowercase();
                    written.same_site = match norm.as_str() {
                        "strict" => SameSite::Strict,
                        "lax" => SameSite::Lax,
                        "none" => SameSite::None,
                        _ => SameSite::Unspecified,
                    };
                }
            }
            _ => {}
        }
    }
    Some(written)
}

/// The most octets the parsing algorithm keeps in one attribute's value.
pub const ATTRIBUTE_VALUE_OCTETS: usize = 1024;

/// The most octets a cookie's name and value may hold together.
pub const PAIR_OCTETS: usize = 4096;

/// Whether an attribute's value, as written (one `char` per octet), is longer
/// than the parsing algorithm keeps.
// cite(draft-ietf-httpbis-rfc6265bis § 5.6): "If the attribute-value is longer than 1024 octets, ignore the cookie-av string and return to Step 1 of this algorithm."
pub fn attribute_value_too_long(value: &str) -> bool {
    value.chars().count() > ATTRIBUTE_VALUE_OCTETS
}

/// Whether a name begins with a cookie name prefix, matched the way § 5.4 has
/// a user agent match it.
// cite(draft-ietf-httpbis-rfc6265bis § 5.4): "To prevent these issues, UAs MUST match cookie name prefixes case-insensitively."
fn has_prefix(name: &str, prefix: &str) -> bool {
    name.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

impl Written {
    /// Every § 5.7 step that ignores this cookie, in the algorithm's order.
    /// Empty when a user agent stores it.
    ///
    /// The steps that ask about the request read what the message states: a
    /// target that names no scheme is not a connection known to be insecure,
    /// and one that names no host is not a host a `Domain` fails to match.
    fn refusals(&self, request_uri: &str, request_host: Option<&str>) -> Vec<StorageRefusal> {
        let mut out = Vec::new();
        // Before § 5.7 at all: the parser ignores the line, so no later step
        // has a cookie to refuse. The name and value are read one `char` per
        // octet, so their counts are octets.
        // cite(draft-ietf-httpbis-rfc6265bis § 5.6): "If the sum of the lengths of the name string and the value string is more than 4096 octets, abort this algorithm and ignore the set-cookie-string entirely."
        let octets = self.name.chars().count() + self.value.chars().count();
        if octets > PAIR_OCTETS {
            out.push(StorageRefusal::PairTooLong { octets });
            return out;
        }
        let host_only = self.domain.as_deref().is_none_or(str::is_empty);
        // A public suffix comes first in § 5.7's order. A single label is one
        // without a list: the Public Suffix List's implicit `*` rule makes
        // every top-level label a suffix. One equal to the request host makes
        // the cookie host-only instead, and is not refused.
        // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the user agent is configured to reject "public suffixes" and the domain-attribute is a public suffix:"
        if let Some(domain) = self.domain.as_deref() {
            let identical_to_host =
                request_host.is_some_and(|host| host.eq_ignore_ascii_case(domain));
            if !domain.is_empty() && !domain.contains('.') && !identical_to_host {
                out.push(StorageRefusal::DomainPublicSuffix {
                    domain: domain.to_string(),
                });
                return out;
            }
        }
        // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If request-host-canonical does not domain-match (see Section 5.1.3) the domain-attribute:"
        if let (Some(domain), Some(host)) = (self.domain.as_deref(), request_host) {
            let host = host.to_ascii_lowercase();
            if !domain.is_empty() && !domain_match(&host, domain) {
                out.push(StorageRefusal::DomainNotMatched {
                    domain: domain.to_string(),
                    host,
                });
            }
        }
        // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the request-uri does not denote a "secure" connection (as defined by the user agent), and the cookie's secure-only-flag is true, then abort these steps and ignore the cookie entirely."
        if self.secure
            && retrieval_channel(request_uri, request_host.unwrap_or("")).is_known_insecure()
        {
            out.push(StorageRefusal::SecureOverInsecure);
        }
        // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the cookie's "same-site-flag" is "None", abort this algorithm and ignore the cookie entirely unless the cookie's secure-only-flag is true."
        if self.same_site == SameSite::None && !self.secure {
            out.push(StorageRefusal::SameSiteNoneNotSecure);
        }
        // The step CHIPS adds to the storage model, in the expired draft that is
        // the attribute's only definition and that user agents implement.
        // cite(draft-cutler-httpbis-partitioned-cookies-01 § 2.3): "If the cookie-attribute-list does contain an attribute with an attribute-name of "Partitioned" and the secure-only-flag is false, abort these steps and ignore the cookie entirely."
        if self.partitioned && !self.secure {
            out.push(StorageRefusal::PartitionedNotSecure);
        }
        // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the cookie-name begins with a case-insensitive match for the string "__Secure-", abort this algorithm and ignore the cookie entirely unless the cookie's secure-only-flag is true."
        if has_prefix(&self.name, "__Secure-") && !self.secure {
            out.push(StorageRefusal::SecurePrefixUnmet);
        }
        // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the cookie-name begins with a case-insensitive match for the string "__Host-", abort this algorithm and ignore the cookie entirely unless the cookie meets all the following criteria:"
        // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "The cookie-attribute-list contains an attribute with an attribute-name of "Path", and the cookie's path is /."
        if has_prefix(&self.name, "__Host-") {
            let path_slash = self.path.as_deref() == Some("/");
            if !(self.secure && host_only && path_slash) {
                out.push(StorageRefusal::HostPrefixUnmet {
                    secure: self.secure,
                    host_only,
                    path_slash,
                });
            }
        }
        out
    }
}

/// Every § 5.7 step that would have a user agent ignore this `Set-Cookie`
/// line, sent in answer to a request to `request_uri`. Empty when it is
/// stored, and when the line is not a cookie at all.
pub fn storage_refusals(
    header_value: &str,
    request_uri: &str,
    request_headers: &hyper::HeaderMap,
) -> Vec<StorageRefusal> {
    match read_set_cookie(header_value, request_uri) {
        Some(written) => written.refusals(
            request_uri,
            target_uri_host(request_uri, request_headers).as_deref(),
        ),
        None => Vec::new(),
    }
}

/// Parse a `Set-Cookie` header value into the `Cookie` a user agent stores,
/// using the request and timestamp to derive default domain/path and compute
/// expiration.
///
/// `None` when the value cannot be parsed at all, when the cookie carries no
/// `Domain` and the request names no host to bind it to, and when § 5.7 has the
/// user agent ignore it ([`StorageRefusal`]). The headers are needed because
/// § 3.3 puts the host of an origin-form request in `Host` and not in the
/// request-target, which is where the host-only default comes from.
pub fn parse_set_cookie(
    header_value: &str,
    request_uri: &str,
    request_headers: &hyper::HeaderMap,
    timestamp: jiff::Timestamp,
) -> Option<Cookie> {
    let written = read_set_cookie(header_value, request_uri)?;
    let request_host = default_domain(request_uri, request_headers);
    if !written
        .refusals(request_uri, request_host.as_deref())
        .is_empty()
    {
        return None;
    }

    // No Domain attribute, or one that is only a dot → host-only cookie bound
    // to the request-host.
    // cite(RFC 6265 § 5.3): "Set the cookie's host-only-flag to true."
    // cite(draft-ietf-httpbis-rfc6265bis § 5.7, label: domain-attribute): "Let the domain-attribute be the empty string."
    let host_only = written.domain.as_deref().is_none_or(str::is_empty);
    // A host-only cookie whose request named no host has no scope at all, and
    // the store cannot hold what it cannot key. `""` is not that scope: it is
    // a host name, and one every later question then compares against.
    let domain = match written.domain {
        Some(d) if !host_only => d,
        _ => request_host?,
    };

    let path = written.path.unwrap_or_else(|| default_path(request_uri));

    // compute expiration time from Max-Age or Expires
    let expiration = if let Some(n) = written.max_age {
        // treat non-positive as already expired
        if n <= 0 {
            Some(timestamp)
        } else {
            Some(expiry_after(timestamp, n))
        }
    } else {
        written.expires
    };

    Some(Cookie {
        name: written.name,
        value: written.value,
        domain,
        host_only,
        path,
        secure: written.secure,
        expiration,
        same_site: written.same_site,
    })
}

/// The seconds a user agent reads out of a `Max-Age` attribute-value, or
/// `None` where it ignores the attribute.
///
/// **Two gates and a conversion, which `str::parse` is not in either
/// direction.** It takes the `+` the first gate refuses, so `Max-Age=+60`
/// read as a minute where a user agent reads no `Max-Age` at all and the
/// cookie keeps only whatever `Expires` says. It refuses a numeral wider
/// than its type, and both gates pass one: twenty digits are a lifetime a
/// user agent keeps (capped at its own age limit) and one that outranks the
/// `Expires` beside it. So a numeral too wide for an `i64` saturates, which
/// every question asked of it here answers the same way.
///
/// A lone `-` passes RFC 6265's gates and converts to nothing. The revision
/// refuses it at the first gate, and so does this.
// cite(RFC 6265 § 5.2.2): "If the first character of the attribute-value is not a DIGIT or a "-" character, ignore the cookie-av."
// cite(RFC 6265 § 5.2.2): "If the remainder of attribute-value contains a non-DIGIT character, ignore the cookie-av."
// cite(RFC 6265 § 5.2.2): "Let delta-seconds be the attribute-value converted to an integer."
// cite(draft-ietf-httpbis-rfc6265bis § 5.6.2): "If the first character of the attribute-value is neither a DIGIT, nor a "-" character followed by a DIGIT, ignore the cookie-av."
// cite(draft-ietf-httpbis-rfc6265bis § 5.6.2): "Set delta-seconds to the smaller of its present value and cookie-age-limit."
pub fn max_age_seconds(value: &str) -> Option<i64> {
    let (negative, digits) = match value.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Every octet is a DIGIT, so the only refusal left is the width.
    Some(match (digits.parse::<i64>(), negative) {
        (Ok(n), false) => n,
        (Ok(n), true) => -n,
        (Err(_), false) => i64::MAX,
        (Err(_), true) => i64::MIN,
    })
}

/// The instant `seconds` after `from`, or the last one a timestamp holds.
///
/// **A lifetime is not bounded by the date type.** `1*DIGIT` has no width, and
/// twelve digits of seconds already reach past the last instant a timestamp
/// represents, in the year 9999; the `+` that computed this once panicked on
/// such a value. That took the whole
/// run down on a value the grammar admits, once a later request sent the
/// cookie back. The user agent keeps such a cookie past every instant any
/// capture is compared against, and the last representable one says exactly
/// that.
// cite(RFC 6265 § 5.2.2): "Otherwise, let the expiry-time be the current date and time plus delta-seconds seconds."
fn expiry_after(from: jiff::Timestamp, seconds: i64) -> jiff::Timestamp {
    from.checked_add(jiff::SignedDuration::from_secs(seconds))
        .unwrap_or(jiff::Timestamp::MAX)
}

/// The first character in a `cookie-value` that is not a `cookie-octet`.
///
/// `cookie-value = *cookie-octet / ( DQUOTE *cookie-octet DQUOTE )` — a value
/// wrapped in a matching pair of outer `DQUOTE`s is unwrapped first, so what
/// is scanned is always the bare `*cookie-octet` alternative. A single stray
/// `"` (length 1) does not match the wrapped form and is scanned as written,
/// which correctly reports it: `cookie-octet` excludes `"` in both forms.
// cite(RFC 6265 § 4.1.1): "cookie-value      = *cookie-octet / ( DQUOTE *cookie-octet DQUOTE ) cookie-octet      = %x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E"
pub fn find_invalid_cookie_octet(value: &str) -> Option<char> {
    let inner = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        &value[1..value.len() - 1]
    } else {
        value
    };
    fn is_cookie_octet(c: char) -> bool {
        matches!(c as u32, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
    }
    inner.chars().find(|&c| !is_cookie_octet(c))
}

/// Every name and value the `Cookie` lines of a request carry, in order.
///
/// **As written, because the store they are compared with is.** § 5.4 has the
/// user agent output each stored value as it was stored, so a value carrying
/// an octet above %x7F comes back carrying it, and it has to compare equal to
/// the `Set-Cookie` [`build_cookie_store`] read it from. One reader for the
/// three rules that ask, which each skipped a line `to_str` refused and so
/// every pair written beside such a value.
// cite(RFC 6265 § 5.4): "Output the cookie's name, the %x3D ("=") character, and the cookie's value."
pub fn pairs_sent(request_headers: &hyper::HeaderMap) -> Vec<(String, String)> {
    crate::helpers::headers::field_lines_as_written(request_headers, "cookie")
        .iter()
        .flat_map(|line| parse_cookie_header(line))
        .collect()
}

/// Parse a `Cookie` request header value into name/value pairs.
/// Does not attempt to enforce stronger syntax rules; caller should trim.
///
/// **A pair with no `=` is a nameless cookie**, the way [`pairs_handed`]
/// reads it: RFC 6265bis § 5.8.3 writes a cookie whose name is empty as its
/// value alone, so `abc` is the cookie [`stored_pair`] keeps for
/// `Set-Cookie: abc`, and not a cookie named `abc`. An empty segment, which a
/// stray `;` writes, is no pair at all.
// cite(draft-ietf-httpbis-rfc6265bis § 5.8.3): "If the cookies' value is not empty, output the cookie's value."
pub fn parse_cookie_header(s: &str) -> Vec<(String, String)> {
    s.split(';')
        .map(crate::helpers::headers::trim_ows)
        .filter(|piece| !piece.is_empty())
        .map(|piece| match piece.split_once('=') {
            Some((name, value)) => (
                crate::helpers::headers::trim_ows(name).to_string(),
                crate::helpers::headers::trim_ows(value).to_string(),
            ),
            None => (String::new(), piece.to_string()),
        })
        .collect()
}

/// How a finding names the cookie a `Cookie` pair sent: by its name, or, for a
/// cookie that has none, by the value that is all the field carries of it.
/// Starts with a capital, since every sentence that uses it starts with it.
pub fn sent_cookie(name: &str, value: &str) -> String {
    if name.is_empty() {
        format!("Nameless cookie '{value}'")
    } else {
        format!("Cookie '{name}'")
    }
}

/// The cookie-name and cookie-value a user agent stores for one `Set-Cookie`
/// line, or `None` for a line it ignores.
///
/// **A pair with no `=` is a cookie with no name.** RFC 6265 § 5.2 ignored
/// such a line; RFC 6265bis § 5.6 keeps it, with the whole pair as its value,
/// and so do browsers, so `Set-Cookie: abc` stores a cookie and `Cookie: abc`
/// is what comes back.
/// [`set_cookie_pair`] stays the grammar's reader, for which the missing `=`
/// is the finding. Two nameless values § 5.7 refuses to store are refused here:
/// an empty one, and one spelled as a cookie name prefix, which a nameless
/// cookie would otherwise smuggle past the prefix's requirements.
// cite(draft-ietf-httpbis-rfc6265bis § 5.6): "If the name-value-pair string lacks a %x3D ("=") character, then the name string is empty, and the value string is the value of name-value-pair."
// cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If cookie-name is empty and cookie-value is empty, abort this algorithm and ignore the cookie entirely."
// cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the cookie-name is empty and either of the following conditions are true, abort this algorithm and ignore the cookie entirely:"
pub fn stored_pair(line: &str) -> Option<(&str, &str)> {
    let pair = split_set_cookie(line).0;
    let (name, value) = match pair.split_once('=') {
        Some((name, value)) => (
            crate::helpers::headers::trim_ows(name),
            crate::helpers::headers::trim_ows(value),
        ),
        None => ("", pair),
    };
    let prefixed = |prefix: &str| {
        value
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    if name.is_empty() && (value.is_empty() || prefixed("__Secure-") || prefixed("__Host-")) {
        return None;
    }
    Some((name, value))
}

/// Every `cookie-pair` a user agent may send back for the `Set-Cookie` lines
/// in `history`, as it writes them.
///
/// **A `Cookie` pair carrying these octets is an echo, and an echo is not the
/// client's construction.** § 5.4 builds the field by outputting "the
/// cookie's name, the %x3D ("=") character, and the cookie's value" as stored,
/// so a value the server wrote outside `cookie-octet` comes back outside it
/// from every conforming user agent. The defect is reported on the
/// `Set-Cookie` that carried it; a request-side reading asks this first.
///
/// Stored the way [`stored_pair`] reads a line. **A nameless cookie comes back
/// in either of two spellings**: RFC 6265bis § 5.8.3 writes the value alone,
/// so `Set-Cookie: abc` is answered by `Cookie: abc`, and RFC 6265 § 5.4's
/// algorithm writes the `=` in front of it. The draft's own reason for
/// forbidding the cookie is that user agents do not agree, and whichever one
/// arrives is the consequence of the server's nameless cookie.
// cite(draft-ietf-httpbis-rfc6265bis § 4.1.1): "Per the grammar above, servers MUST NOT produce nameless cookies (i.e.: an empty cookie-name) as such cookies may be unpredictably serialized by UAs when sent back to the server."
// cite(draft-ietf-httpbis-rfc6265bis § 5.8.3): "If the cookies' name is not empty, output the cookie's name followed by the %x3D ("=") character."
// cite(RFC 6265 § 5.4): "Output the cookie's name, the %x3D ("=") character, and the cookie's value."
pub fn pairs_handed(history: &crate::transaction_history::TransactionHistory) -> Vec<String> {
    history
        .responses()
        .flat_map(|(_, resp)| {
            crate::helpers::headers::field_lines_as_written(&resp.headers, "set-cookie")
        })
        .flat_map(|line| match stored_pair(&line) {
            None => Vec::new(),
            Some(("", value)) => vec![value.to_string(), format!("={value}")],
            Some((name, value)) => vec![format!("{name}={value}")],
        })
        .collect()
}

/// Reconstruct a simple "live" cookie store from an origin-scoped history
/// and return cookies that would be considered applicable at the given time.
///
/// This mirrors the logic used by the stateful rules to avoid duplicating
/// heap allocations. `TransactionHistory::iter()` yields items in
/// newest-first order; this helper walks them in reverse so that cookies are
/// applied from oldest to newest.
///
/// **The store at `at` holds only what had arrived by `at`.** A history
/// holds every exchange recorded before the one being linted, and one that
/// completed while that request was on the wire is among them; its
/// `Set-Cookie` reached the store after the user agent had computed the
/// request's cookie-string from it. Built from the whole history, a cookie a
/// response rotated mid-flight read as a stale value in every request already
/// sent with the old one, and a cookie it deleted as one the client should
/// have evicted. A caller judging a request passes its
/// [`HttpTransaction::departed`](crate::http_transaction::HttpTransaction::departed).
///
/// **An answer to a request that left without the store is not stored from.**
/// A browser's `fetch` with credentials omitted, or a script loaded
/// `crossorigin="anonymous"`, goes out with no `Cookie` field, and its
/// answer's `Set-Cookie` is never processed, so the client goes on sending
/// what it held. Applied here, such an answer re-setting a cookie read every
/// later request carrying the held value as a stale one. Which requests left
/// that way is the private `left_without_the_store`'s question.
// cite(RFC 6265 § 5.4): "The user agent MUST use an algorithm equivalent to the following algorithm to compute the "cookie-string" from a cookie store and a request-uri:"
pub fn build_cookie_store(
    history: &crate::transaction_history::TransactionHistory,
    at: jiff::Timestamp,
) -> Vec<Cookie> {
    // filter out cookies expired by the evaluation timestamp
    walk_the_store(history, at)
        .0
        .into_iter()
        .map(|(c, _)| c)
        .filter(|c| !c.is_expired_at(at))
        .collect()
}

/// A cookie the store no longer holds, beside the instant its answer arrived
/// and the instant the answer replacing or deleting it did.
type Removed = (Cookie, jiff::Timestamp, jiff::Timestamp);

/// [`build_cookie_store`]'s walk: the store at `at`, each cookie beside the
/// instant its answer arrived, and the exchanges whose answers it did not
/// store from because their requests left without it.
fn walk_the_store(
    history: &crate::transaction_history::TransactionHistory,
    at: jiff::Timestamp,
) -> (Vec<(Cookie, jiff::Timestamp)>, Vec<uuid::Uuid>) {
    let history = history.complete_by(at);
    let history_items: Vec<_> = history.iter().collect();
    // Each cookie beside the instant its answer arrived, which is what
    // `left_without_the_store` asks of the store a request left with.
    let mut live_cookies: Vec<(Cookie, jiff::Timestamp)> = Vec::new();
    // Each cookie an answer replaced or deleted, beside the instant it arrived
    // and the instant that answer did. The walk reaches a request at its
    // stamp, and an answer stamped between its departure and its stamp has
    // already been applied: the cookie it removed was still held when the
    // request left, and is the store's evidence about that request.
    let mut removed: Vec<Removed> = Vec::new();
    let mut not_stored_from = Vec::new();

    for prev in history_items.iter().rev() {
        if left_without_the_store(prev, &live_cookies, &removed) {
            not_stored_from.push(prev.id);
            continue;
        }
        if let Some(resp) = &prev.response {
            // As written, for `pairs_handed`'s reason. The store stands in for
            // a user agent that keeps what it is sent, and that one parses
            // the line whatever its octets: § 5.2's algorithm reads no
            // `CHAR`, so `id=2; Path=/; X=caf<%xE9>` stores `id=2`. A line
            // `to_str` refused used to be skipped, and the store kept the
            // `id=1` it replaced and reported the client for sending `id=2`.
            // cite(RFC 6265 § 5.2): "If the user agent does not ignore the Set-Cookie header field in its entirety, the user agent MUST parse the field-value of the Set-Cookie header field as a set-cookie-string (defined below)."
            for s in crate::helpers::headers::field_lines_as_written(&resp.headers, "set-cookie") {
                if let Some(cookie) =
                    parse_set_cookie(&s, &prev.request.uri, &prev.request.headers, prev.timestamp)
                {
                    if overlays_a_secure_cookie(&cookie, &live_cookies, prev) {
                        continue;
                    }
                    // The host-only flag is part of the key: a cookie set with
                    // no `Domain` and one set with `Domain` naming the same
                    // host are two cookies, and § 5.4 sends both. Keyed on
                    // name, domain and path alone, the second replaced the
                    // first, and a client sending both was reported for one
                    // of them being stale.
                    // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the cookie store contains a cookie with the same name, domain, host-only-flag, and path as the newly-created cookie:"
                    let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut live_cookies)
                        .into_iter()
                        .partition(|(c, _)| {
                            c.name == cookie.name
                                && c.domain == cookie.domain
                                && c.host_only == cookie.host_only
                                && c.path == cookie.path
                        });
                    live_cookies = kept;
                    removed.extend(
                        gone.into_iter()
                            .map(|(c, arrived)| (c, arrived, prev.timestamp)),
                    );

                    if !cookie.is_expired_at(prev.timestamp) {
                        live_cookies.push((cookie, prev.timestamp));
                    }
                }
            }
        }
    }
    (live_cookies, not_stored_from)
}

/// Whether a user agent may hold `value` for the cookie `name` when `request`
/// leaves: an answer handed it, in a `Set-Cookie` of a cookie
/// `applies` says the request carries, and no answer is known to have
/// replaced it by then.
///
/// **A user agent stores a cookie when the header section carrying it
/// arrives, and a record does not say when that was.** It says the interval:
/// after the request [departed](crate::http_transaction::HttpTransaction::departed),
/// and by the stamp, which is the body's end. [`build_cookie_store`] orders
/// answers by their stamps and holds only those complete by `at`, and both
/// readings read the interval's far end as the instant. A page's subresources
/// leave together and come back together; where every answer re-sets a
/// cookie, the user agent holds whichever header section it read last, and
/// the client sent a value the store had ordered behind another, or one an
/// answer still streaming had already handed it, and was reported for a
/// stale value it was handed in the same instant.
///
/// So an answer may have handed its value before the request left if its own
/// request had left by then, whether or not its record is written yet
/// ([`TransactionHistory::handed_to`](crate::transaction_history::TransactionHistory::handed_to)),
/// and it was replaced for certain only by an
/// answer to a request that left after its stamp and completed before the
/// request did. Two answers whose intervals overlap are ordered by neither. A
/// value held this way is the exchange's, whatever [`build_cookie_store`]
/// holds. Each departure is itself a millisecond the record states, so
/// "left by" reads its latest instant and "left after" and "before" its
/// earliest ([`HttpTransaction::departed_earliest`](crate::http_transaction::HttpTransaction::departed_earliest)).
///
/// **A replacement is an answer the store took.** One to a request that left
/// without the store's cookies is one [`build_cookie_store`] does not store
/// from, and read as a replacement it withdrew this excuse from the value the
/// client went on holding.
// cite(draft-ietf-httpbis-rfc6265bis § 4.1.2): "When the user agent receives a Set-Cookie header field, the user agent stores the cookie together with its attributes."
// cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the cookie store contains a cookie with the same name, domain, host-only-flag, and path as the newly-created cookie:"
pub fn may_hold(
    history: &crate::transaction_history::TransactionHistory,
    request: &crate::http_transaction::HttpTransaction,
    name: &str,
    value: &str,
    applies: impl Fn(&Cookie) -> bool,
) -> bool {
    let at = request.departed_earliest();
    let not_stored_from = walk_the_store(history, at).1;
    // Each cookie set before the request may have left could have arrived,
    // beside the interval its header section arrived in.
    let history = history.handed_to(request);
    let set: Vec<_> = history
        .responses()
        .flat_map(|(past, resp)| {
            crate::helpers::headers::field_lines_as_written(&resp.headers, "set-cookie")
                .into_iter()
                .filter_map(move |line| {
                    parse_set_cookie(
                        &line,
                        &past.request.uri,
                        &past.request.headers,
                        past.timestamp,
                    )
                })
                .map(move |cookie| (cookie, past.id, past.departed_earliest(), past.timestamp))
        })
        .filter(|(cookie, _, _, _)| cookie.name == name && applies(cookie))
        .collect();
    set.iter().any(|(held, _, _, arrived_by)| {
        held.value == value
            && !held.is_expired_at(at)
            && !set.iter().any(|(later, by, left, stamped)| {
                later.domain == held.domain
                    && later.host_only == held.host_only
                    && later.path == held.path
                    && left >= arrived_by
                    && *stamped <= at
                    && !not_stored_from.contains(by)
            })
    })
}

/// Whether `tx`'s request left without the cookies its client's store held
/// for it: no `Cookie` field, where the store as the request departed held a
/// cookie that, had it been withheld by the user agent's same-site policy,
/// leaves the answer's cookies unstored too; or a CORS-preflight request with
/// no `Cookie` field, whatever the store held.
///
/// **Such a request's answer reaches no store.** Fetch processes `Set-Cookie`
/// only when the request includes credentials, and RFC 6265 § 5.3 lets a user
/// agent ignore the field whole; a request made without the store is the
/// request whose answer was not stored to. The field's absence is the only
/// trace a capture keeps of either, so it is read only where it is evidence.
///
/// * A `SameSite=None` cookie is sent cross-site as well as same-site, on a
///   channel known secure, since such a cookie is `Secure`; its absence is a
///   request made without credentials.
/// * A `Lax` cookie, or one whose `SameSite` names no enforcement (the draft's
///   "Default"), is withheld only from a cross-site request that is not a
///   top-level navigation with a safe method. The storage model ignores a
///   cookie whose same-site-flag is not "None" set in answer to exactly those
///   requests. So on a safe method its absence is a request made without
///   credentials, or a cross-site subresource request, and in neither case is
///   the answer's `Lax` or "Default" cookie stored. A `SameSite=None` cookie
///   in that answer is stored after the second and not after the first; it
///   is left out with the rest, and [`may_hold`] still reads its value as one
///   the client may have been handed. A page's web app manifest is fetched
///   this way, credentials omitted, from its own origin.
/// * A `Strict` cookie is withheld from a cross-site top-level navigation
///   whose answer is stored, as is a `Lax` cookie from one with an unsafe
///   method, so neither absence says anything, and the answer is stored as
///   before.
///
/// **A CORS-preflight request is one without credentials whatever the store
/// held.** Fetch never sends them on a preflight, and the request says what
/// it is: `OPTIONS` carrying `Access-Control-Request-Method`. Read through
/// the store alone, a preflight leaving before the cookie it would have
/// carried arrived, or while that cookie was `Strict`, was no evidence, and
/// its answer's `Set-Cookie` replaced the cookie the user agent went on
/// sending. A bot-management cookie re-set on every preflight did this to
/// each credentialed request after the first: the first preflight's value
/// displaced the held one, and every later preflight then left with nothing
/// held to show it was one.
///
/// **The store a request left with holds what an answer stamped after the
/// departure removed.** The walk reaches a request at its stamp, by which
/// time an answer that arrived while it was on the wire has been applied, so
/// `removed` keeps each cookie a replacement or deletion took out, and a
/// cookie removed after the departure is one the request left beside. Read
/// from the walked store alone, a request leaving without credentials after a
/// held cookie arrived, and before the answer replacing it did, looked like
/// one that left with nothing to carry, and its answer was stored.
// cite(Fetch § 4.7): "If includeCredentials is true, then the user agent should parse and store response `Set-Cookie` headers given request and response."
// cite(Fetch § 3.3.2): "A CORS-preflight request is a CORS request that checks to see if the CORS protocol is understood. It uses `OPTIONS` as method and includes the following header:"
// cite(Fetch § 3.3.5): "Note that even so, a CORS-preflight request never includes credentials."
// cite(RFC 6265 § 5.3): "A user agent MAY ignore a received cookie in its entirety."
// cite(RFC 6265 § 5.4): "The user agent MUST use an algorithm equivalent to the following algorithm to compute the "cookie-string" from a cookie store and a request-uri:"
// cite(draft-ietf-httpbis-rfc6265bis § 5.8.3): "If the cookie's same-site-flag is not "None" and the retrieval's same-site status is "cross-site", then exclude the cookie unless all of the following conditions are met:"
// cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the cookie was received from a request which is navigating a top-level traversable [HTML] (e.g. if the request's "reserved client" is either null or an environment whose "target browsing context"'s navigable is a top-level traversable), skip the remaining substeps and continue processing the cookie."
fn left_without_the_store(
    tx: &crate::http_transaction::HttpTransaction,
    store: &[(Cookie, jiff::Timestamp)],
    removed: &[Removed],
) -> bool {
    if tx.request.headers.contains_key("cookie") {
        return false;
    }
    if tx.request.method == "OPTIONS"
        && tx
            .request
            .headers
            .contains_key("access-control-request-method")
    {
        return true;
    }
    let Some(host) = target_uri_host(&tx.request.uri, &tx.request.headers) else {
        return false;
    };
    let secure = matches!(
        retrieval_channel(&tx.request.uri, &host),
        ConnectionSecurity::Secure
    );
    let path = crate::helpers::request_target::extract_path_from_request_target(&tx.request.uri)
        .unwrap_or_else(|| "/".into());
    // Held for certain as the request left: arrived by the earliest instant
    // the record allows for the departure, and removed after the latest.
    let (earliest, departed) = (tx.departed_earliest(), tx.departed());
    // cite(RFC 9110 § 9.2.1): "Of the request methods defined by this specification, the GET, HEAD, OPTIONS, and TRACE methods are defined to be safe."
    let safe = matches!(
        tx.request.method.as_str(),
        "GET" | "HEAD" | "OPTIONS" | "TRACE"
    );
    let mut held_then = store.iter().map(|(c, arrived)| (c, arrived)).chain(
        removed
            .iter()
            .filter(|(_, _, gone)| *gone > departed)
            .map(|(c, arrived, _)| (c, arrived)),
    );
    held_then.any(|(c, arrived)| {
        *arrived <= earliest
            && !c.is_expired_at(departed)
            && match c.same_site {
                SameSite::None => true,
                SameSite::Lax | SameSite::Unspecified => safe,
                SameSite::Strict => false,
            }
            && (secure || !c.secure)
            && c.domain_matches(&host)
            && c.path_matches(&path)
    })
}

/// Whether § 5.7 ignores `cookie` for overlaying a `Secure` one the store
/// already holds: a cookie without `Secure`, set from a connection the target
/// says was not secure, whose name a stored `Secure` cookie shares, whose
/// domain domain-matches that one's or the reverse, and whose path
/// path-matches that one's path.
///
/// The store is read as it stands when `cookie` arrives, which is what the
/// caller's oldest-first walk hands over. Before this step, a plain cookie set
/// over `http` replaced the secure one of its name, and the client that went on
/// sending the secure value over `https` was reported for a stale one.
// cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the cookie's secure-only-flag is false, and the request-uri does not denote a "secure" connection, then abort this algorithm and ignore the cookie entirely if the cookie store contains one or more cookies that meet all of the following criteria:"
fn overlays_a_secure_cookie(
    cookie: &Cookie,
    store: &[(Cookie, jiff::Timestamp)],
    set_by: &crate::http_transaction::HttpTransaction,
) -> bool {
    if cookie.secure {
        return false;
    }
    let host = target_uri_host(&set_by.request.uri, &set_by.request.headers).unwrap_or_default();
    if !retrieval_channel(&set_by.request.uri, &host).is_known_insecure() {
        return false;
    }
    store.iter().any(|(existing, _)| {
        existing.secure
            && existing.name == cookie.name
            && (domain_match(&existing.domain, &cookie.domain)
                || domain_match(&cookie.domain, &existing.domain))
            && existing.path_matches(&cookie.path)
    })
}

/// The instant RFC 6265 § 5.1.1's algorithm reads out of this value, if any.
///
/// **This is the recipient's parse, and it is not § 5.6.7's.** § 5.2.1 sends a
/// user agent here and nowhere else for an `Expires` attribute, so this — not
/// [`crate::http_date::is_valid_http_date`] — is what decides whether the
/// attribute names an instant. The two disagree constantly and in one
/// direction: § 5.1.1 tokenizes on delimiters and reads what the grammar in
/// § 4.1.1 will not.
///
/// Three consequences the callers care about, all of them ordinary traffic:
///
/// * `-` is a `delimiter` (%x2D falls in %x20-2F), so `30-Aug-2026` is the
///   three tokens `30`, `Aug`, `2026` and reads exactly as `30 Aug 2026` does.
/// * `year` is `2*4DIGIT`, and steps 3 and 4 map 70-99 onto 19xx and 0-69 onto
///   20xx, so `27` is 2027.
/// * The zone is never looked at. No production matches `GMT` or `UTC`, both
///   are skipped as unmatched tokens, and step 6 fixes the result as UTC
///   regardless of what was written.
///
/// So this returns `None` only for a value that names no instant to anybody —
/// which is the whole reason it is separate from a grammar check.
///
/// **It returns the instant rather than a `bool` because both of this module's
/// questions about an `Expires` are this algorithm's.** One caller asks whether
/// a user agent can read the value at all, and
/// [`cookie_date_is_readable`] is that question phrased over this answer. The
/// other is [`parse_set_cookie`], which needs *when* the cookie expires — and
/// which used to ask [`crate::http_date::parse_http_date_to_datetime`], the
/// function the paragraph above says is not the one that decides. A `bool` is
/// what let those two disagree.
///
// cite(RFC 6265 § 5.1.1): "The user agent MUST use an algorithm equivalent to
// the following algorithm to parse a cookie-date."
pub fn cookie_date_instant(s: &str) -> Option<jiff::Timestamp> {
    // cite(RFC 6265 § 5.1.1): "delimiter       = %x09 / %x20-2F / %x3B-40 / %x5B-60 / %x7B-7E"
    fn is_delimiter(b: u8) -> bool {
        b == 0x09
            || (0x20..=0x2F).contains(&b)
            || (0x3B..=0x40).contains(&b)
            || (0x5B..=0x60).contains(&b)
            || (0x7B..=0x7E).contains(&b)
    }

    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];

    // Every production below is digits followed by `non-digit *OCTET`: the
    // digits are read and whatever trails them is ignored rather than rejected,
    // which is why `2026;` and `08:49:37.5` parse. A run longer than the
    // production's maximum is not a match at all — that is what stops a
    // four-digit year being read as a day-of-month.
    fn leading_digits(token: &[u8], min: usize, max: usize) -> Option<(u64, &[u8])> {
        let len = token
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(token.len());
        if len < min || len > max {
            return None;
        }
        let n = std::str::from_utf8(&token[..len]).ok()?.parse().ok()?;
        Some((n, &token[len..]))
    }

    let (mut hour, mut minute, mut second) = (None, None, None);
    let (mut day_of_month, mut month, mut year) = (None, None, None);

    for token in s
        .as_bytes()
        .split(|&b| is_delimiter(b))
        .filter(|t| !t.is_empty())
    {
        // cite(RFC 6265 § 5.1.1): "hms-time        = time-field ":" time-field ":" time-field"
        if hour.is_none() {
            if let Some((h, m, sec)) = parse_hms(token) {
                (hour, minute, second) = (Some(h), Some(m), Some(sec));
                continue;
            }
        }
        // cite(RFC 6265 § 5.1.1): "day-of-month    = 1*2DIGIT ( non-digit *OCTET )"
        if day_of_month.is_none() {
            if let Some((n, _)) = leading_digits(token, 1, 2) {
                day_of_month = Some(n);
                continue;
            }
        }
        // cite(RFC 6265 § 5.1.1): "month           = ( "jan" / "feb" / "mar" / "apr" /"
        if month.is_none() && token.len() >= 3 {
            if let Some(index) = MONTHS
                .iter()
                .position(|m| token[..3].eq_ignore_ascii_case(m.as_bytes()))
            {
                month = Some(index as u64 + 1);
                continue;
            }
        }
        // cite(RFC 6265 § 5.1.1): "year            = 2*4DIGIT ( non-digit *OCTET )"
        if year.is_none() {
            if let Some((n, _)) = leading_digits(token, 2, 4) {
                year = Some(n);
                continue;
            }
        }
    }

    let (Some(hour), Some(minute), Some(second)) = (hour, minute, second) else {
        return None;
    };
    let (Some(day_of_month), Some(month), Some(year)) = (day_of_month, month, year) else {
        return None;
    };

    // cite(RFC 6265 § 5.1.1): "If the year-value is greater than or equal to 70 and less than or"
    let year = match year {
        70..=99 => year + 1900,
        0..=69 => year + 2000,
        _ => year,
    };

    // cite(RFC 6265 § 5.1.1): "the day-of-month-value is less than 1 or greater than 31,"
    if !((1..=31).contains(&day_of_month)
        && year >= 1601
        && hour <= 23
        && minute <= 59
        && second <= 59)
    {
        return None;
    }

    // Step 5's list bounds each field on its own, and `31` is in range for
    // every month. Step 6 is the second abort condition, and it is the one that
    // asks whether the six values name a day: `31-Feb` and `29-Feb` in a common
    // year pass every bound above and denote no instant, so a user agent
    // following this algorithm fails to parse them and ignores the attribute.
    //
    // cite(RFC 6265 § 5.1.1): "If no such date exists, abort these steps and fail to parse the cookie-date."
    let (Ok(year), Ok(month), Ok(day)) = (
        u32::try_from(year),
        u32::try_from(month),
        u32::try_from(day_of_month),
    ) else {
        return None;
    };
    // Step 6 builds the instant and is the step that refuses when there is
    // none, so constructing it *is* the last abort condition rather than a
    // check performed before one. The zone is the algorithm's own: it fixes the
    // result in UTC whatever the value wrote.
    let (Ok(hour), Ok(minute), Ok(second)) = (
        u32::try_from(hour),
        u32::try_from(minute),
        u32::try_from(second),
    ) else {
        return None;
    };
    let date = lint_http_core::time::civil_date(year, month, day)?;
    Some(lint_http_core::time::from_utc(
        lint_http_core::time::civil_date_time(date, (hour, minute, second))?,
    ))
}

/// Whether § 5.1.1's algorithm reads any instant at all out of this value.
///
/// The question [`cookie_attribute_consistent`](crate::rules) asks to choose
/// between an `Expires` a recipient reads and one nobody does. It is
/// [`cookie_date_instant`] with the instant thrown away, and it is written that
/// way round so the two callers cannot drift apart again.
pub fn cookie_date_is_readable(s: &str) -> bool {
    cookie_date_instant(s).is_some()
}

/// `hms-time`, split out only because three `time-field`s do not fit a
/// condition. Returns `None` unless all three are present and digit-led.
fn parse_hms(token: &[u8]) -> Option<(u64, u64, u64)> {
    fn field(rest: &[u8]) -> Option<(u64, &[u8])> {
        let len = rest
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(rest.len());
        if len == 0 || len > 2 {
            return None;
        }
        let n = std::str::from_utf8(&rest[..len]).ok()?.parse().ok()?;
        Some((n, &rest[len..]))
    }
    let (hour, rest) = field(token)?;
    let (minute, rest) = field(rest.strip_prefix(b":")?)?;
    let (second, _) = field(rest.strip_prefix(b":")?)?;
    Some((hour, minute, second))
}

#[cfg(test)]
mod tests {
    /// The clause [`about_cookie`] writes is what [`without_cookie_named`]
    /// reads past, and nothing else is: a sentence naming no cookie, or one
    /// quoting a value that merely looks like the clause mid-sentence, stays
    /// whole.
    #[test]
    fn the_cookie_clause_is_read_past_as_about_cookie_writes_it() {
        let said = "Set-Cookie Domain '.example.com' starts with a '.'";
        assert_eq!(without_cookie_named(&about_cookie("sid", said)), said);
        assert_eq!(without_cookie_named(&about_cookie("a'b", said)), said);
        assert_eq!(without_cookie_named(&about_cookie("", said)), said);
        assert_eq!(without_cookie_named(said), said);
        let inner = "value '(cookie 'x')' is odd, and more";
        assert_eq!(without_cookie_named(inner), inner);
    }

    /// The three of the four request-target forms that carry no host leave it
    /// to `Host`; a test whose target is absolute-form needs no field.
    fn no_headers() -> hyper::HeaderMap {
        hyper::HeaderMap::new()
    }

    use super::*;
    use rstest::rstest;

    #[test]
    fn valid_paths() {
        assert!(validate_cookie_path("/").is_ok());
        assert!(validate_cookie_path("/login").is_ok());
        assert!(validate_cookie_path("/foo/bar").is_ok());
        assert!(validate_cookie_path("/foo%20bar").is_ok());
        assert!(validate_cookie_path("/a%2Fb").is_ok());
    }

    #[test]
    fn invalid_paths() {
        assert!(validate_cookie_path("").is_err());
        assert!(validate_cookie_path("login").is_err());
        assert!(validate_cookie_path("/has space").is_err());
        assert!(validate_cookie_path("/has\tTab").is_err());
        assert!(validate_cookie_path("/%ZZ").is_err());
        assert!(validate_cookie_path("/%2").is_err());
        assert!(validate_cookie_path("/%2G").is_err());
        assert!(validate_cookie_path("/a\x00b").is_err());
        // Non-ASCII characters should be rejected (require percent-encoding)
        assert!(validate_cookie_path("/café").is_err());
        assert!(validate_cookie_path("/ünicode").is_err());
    }
    /// What a user agent stores for a line: § 5.6's split, with a pair that
    /// has no `=` kept as a nameless cookie, and § 5.7's two refusals of one.
    #[rstest]
    #[case::named(" a = 1 ; Path=/", Some(("a", "1")))]
    #[case::no_equals("abc; Path=/", Some(("", "abc")))]
    #[case::nothing_before_the_equals("=abc", Some(("", "abc")))]
    #[case::named_and_empty("abc=", Some(("abc", "")))]
    #[case::nothing_at_all("=; Path=/", None)]
    #[case::an_empty_pair("; Path=/", None)]
    #[case::a_secure_prefix("__Secure-x; Secure", None)]
    #[case::a_host_prefix_in_another_case("=__HOST-x; Secure; Path=/", None)]
    #[case::a_prefix_on_a_named_cookie("__Host-x=1; Secure; Path=/", Some(("__Host-x", "1")))]
    fn stored_pair_reads_what_a_user_agent_keeps(
        #[case] line: &str,
        #[case] expected: Option<(&str, &str)>,
    ) {
        assert_eq!(stored_pair(line), expected, "{line}");
    }

    #[test]
    fn a_cookie_pair_with_no_equals_is_a_nameless_cookie() {
        assert_eq!(
            parse_cookie_header("abc; a=1;; =def"),
            [
                (String::new(), "abc".to_string()),
                ("a".to_string(), "1".to_string()),
                (String::new(), "def".to_string()),
            ]
        );
    }

    #[test]
    fn parse_cookie_header_basic() {
        let vals = parse_cookie_header("a=1; b=two;empty=");
        assert_eq!(
            vals,
            vec![
                ("a".into(), "1".into()),
                ("b".into(), "two".into()),
                ("empty".into(), "".into()),
            ]
        );
    }

    /// The store reads the parser's lengths: a pair past 4096 octets stores
    /// nothing, and a `Path` past 1024 is not in the attribute list, so the
    /// earlier `Path` decides.
    #[test]
    fn the_store_keeps_what_the_parser_keeps() {
        let ts = jiff::Timestamp::now();
        let long_pair = format!("n={}", "v".repeat(4096));
        assert!(
            parse_set_cookie(&long_pair, "https://example.com/a/b", &no_headers(), ts).is_none()
        );
        let at_limit = format!("n={}", "v".repeat(4095));
        assert!(
            parse_set_cookie(&at_limit, "https://example.com/a/b", &no_headers(), ts).is_some()
        );
        let long_path = format!("n=1; Path=/kept; Path=/{}", "p".repeat(1024));
        let c = parse_set_cookie(&long_path, "https://example.com/a/b", &no_headers(), ts).unwrap();
        assert_eq!(c.path, "/kept");
    }

    #[test]
    fn parse_set_cookie_defaults_and_attributes() {
        // basic name/value and default domain/path from a multi-segment URI
        let ts = jiff::Timestamp::now();
        let c = parse_set_cookie(
            "SID=abc123",
            "https://example.com/foo/bar",
            &no_headers(),
            ts,
        )
        .unwrap();
        assert_eq!(c.name, "SID");
        assert_eq!(c.value, "abc123");
        assert_eq!(c.domain, "example.com");
        assert_eq!(c.path, "/foo".to_string());
        assert!(!c.secure);
        assert!(c.expiration.is_none());
        assert_eq!(c.same_site, SameSite::Unspecified);

        // default path when request path has only root
        let c0 = parse_set_cookie("x=1", "https://example.com/", &no_headers(), ts).unwrap();
        assert_eq!(c0.path, "/");
        assert_eq!(c0.same_site, SameSite::Unspecified);

        // explicit domain and path, secure, max-age
        let c2 = parse_set_cookie(
            "id=1; Domain=EXAMPLE.com; Path=/; Secure; Max-Age=10; SameSite=Strict",
            "https://example.com/anything",
            &no_headers(),
            ts,
        )
        .unwrap();
        assert_eq!(c2.domain, "example.com");
        assert_eq!(c2.path, "/");
        assert!(c2.secure);
        assert!(c2.expiration.is_some());
        assert!(c2.expiration.unwrap() > ts);
        assert_eq!(c2.same_site, SameSite::Strict);

        // path attribute that doesn't start with slash should be ignored and
        // default-path applied instead (RFC 6265 §5.2.4).
        let c3 = parse_set_cookie(
            "foo=bar; Path=not/a/slash",
            "https://example.com/some/path",
            &no_headers(),
            ts,
        )
        .unwrap();
        // default-path of /some
        assert_eq!(c3.path, "/some");
        assert_eq!(c3.same_site, SameSite::Unspecified);
    }

    #[test]
    fn cookie_domain_path_matching() {
        let ts = jiff::Timestamp::now();
        let base = parse_set_cookie(
            "a=1; Domain=example.com; Path=/sub",
            "https://example.com/",
            &no_headers(),
            ts,
        )
        .unwrap();
        // hostname equal
        assert!(base.domain_matches("example.com"));
        // subdomain suffix
        assert!(base.domain_matches("foo.example.com"));
        assert!(!base.domain_matches("other.com"));
        // a host that is an address matches only itself, even where its
        // dotted tail is the domain (§ 5.1.3's third condition)
        let tail =
            parse_set_cookie("a=1; Domain=2.3.4", "https://x.2.3.4/", &no_headers(), ts).unwrap();
        assert!(tail.domain_matches("x.2.3.4"));
        assert!(!tail.domain_matches("1.2.3.4"));
        // path prefix
        assert!(base.path_matches("/sub/page"));
        assert!(!base.path_matches("/other"));
    }

    #[test]
    fn cookie_expiration_checks() {
        let ts = jiff::Timestamp::now();
        let c =
            parse_set_cookie("x=1; Max-Age=1", "https://example.com/", &no_headers(), ts).unwrap();
        assert!(!c.is_expired_at(ts));
        assert!(c.is_expired_at(ts + jiff::SignedDuration::from_secs(2)));
        let c2 =
            parse_set_cookie("y=1; Max-Age=0", "https://example.com/", &no_headers(), ts).unwrap();
        assert!(c2.is_expired_at(ts));
        // expires attribute parsing using httpdate formatting
        let exp_str = httpdate::fmt_http_date(std::time::SystemTime::now());
        let header = format!("z=1; Expires={}", exp_str);
        let c3 = parse_set_cookie(&header, "https://example.com/", &no_headers(), ts).unwrap();
        assert!(c3.expiration.is_some());
    }

    /// § 5.2.2's gates, and not `str::parse`'s: a sign the first gate
    /// refuses, and a width no gate asks about.
    #[rstest]
    #[case("60", Some(60))]
    #[case("0060", Some(60))]
    #[case("0", Some(0))]
    #[case("-10", Some(-10))]
    #[case("99999999999999999999", Some(i64::MAX))]
    #[case("-99999999999999999999", Some(i64::MIN))]
    #[case("+60", None)]
    #[case("-", None)]
    #[case("", None)]
    #[case("--5", None)]
    #[case("6 0", None)]
    #[case("60.0", None)]
    #[case("soon", None)]
    fn max_age_is_read_with_the_user_agents_gates(#[case] value: &str, #[case] want: Option<i64>) {
        assert_eq!(max_age_seconds(value), want);
    }

    /// The `Max-Age` a user agent ignores leaves `Expires` as the lifetime,
    /// and the one it reads outranks it however wide it is.
    #[rstest]
    #[case("a=1; Max-Age=+60; Expires=Thu, 01 Jan 1970 00:00:00 GMT", true)]
    #[case(
        "a=1; Max-Age=99999999999999999999; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        false
    )]
    fn the_max_age_read_decides_whether_expires_counts(#[case] line: &str, #[case] expired: bool) {
        let ts = jiff::Timestamp::now();
        let c = parse_set_cookie(line, "https://example.com/", &no_headers(), ts).unwrap();
        assert_eq!(c.is_expired_at(ts), expired, "{line}");
    }

    /// A lifetime past the last instant the date type holds is the last
    /// instant, and not a panic. Twelve digits is the first width that
    /// crosses it, and the widest `i64` is read the same way.
    #[rstest]
    #[case("a=1; Max-Age=9999999999999")]
    #[case("a=1; Max-Age=9223372036854775807")]
    fn a_lifetime_past_the_date_type_is_the_last_instant(#[case] line: &str) {
        let ts = jiff::Timestamp::now();
        let c = parse_set_cookie(line, "https://example.com/", &no_headers(), ts).unwrap();
        assert_eq!(c.expiration, Some(jiff::Timestamp::MAX));
        assert!(!c.is_expired_at(ts + jiff::SignedDuration::from_hours(24 * 365 * 1000)));
    }

    /// The store reads `Expires` with § 5.1.1, so the spellings a user agent
    /// reads and `IMF-fixdate` refuses carry their instant into the model.
    ///
    /// The first case is the ordinary way a server deletes a cookie. It parsed
    /// as no date at all, which left `expiration` at `None` — and `None` means
    /// "no known expiry", so `is_expired_at` answered `false` and the store
    /// kept a cookie the user agent had just been told to drop.
    #[rstest]
    #[case("Thu, 01-Jan-1970 00:00:00 GMT", true)]
    #[case("Thu, 01 Jan 1970 00:00:00 GMT", true)]
    // A real corpus spelling, and its instant falls a day before the evaluation
    // timestamp below: `UTC` where `GMT` was meant is a token no production
    // matches, so the algorithm skips it and fixes the result in UTC anyway.
    #[case("Mon, 31 Aug 2026 01:32:44 UTC", true)]
    #[case("Wed, 27-Aug-2036 02:28:19 GMT", false)]
    #[case(
        "Wed Sep 29 2027 02:27:24 GMT+0000 (Coordinated Universal Time)",
        false
    )]
    fn the_store_reads_expires_with_the_recipients_algorithm(
        #[case] expires: &str,
        #[case] expired: bool,
    ) {
        let ts = "2026-09-01T00:00:00Z".parse::<jiff::Timestamp>().unwrap();
        let cookie = parse_set_cookie(
            &format!("sid=abc; Expires={expires}"),
            "https://example.com/",
            &no_headers(),
            ts,
        )
        .unwrap();
        assert!(
            cookie.expiration.is_some(),
            "§ 5.1.1 reads '{expires}' and the store dropped it"
        );
        assert_eq!(
            cookie.is_expired_at(ts),
            expired,
            "'{expires}' against 2026-09-01"
        );
    }

    /// And the other direction: a value § 5.1.1 cannot read names no instant,
    /// so the attribute is ignored and the cookie has no known expiry. `31-Feb`
    /// is the one that clears every bound in step 5.
    #[rstest]
    #[case("Sat, 31-Feb-2026 00:00:00 GMT")]
    #[case("NotADate")]
    fn an_unreadable_expires_leaves_the_cookie_without_one(#[case] expires: &str) {
        let ts = jiff::Timestamp::now();
        let cookie = parse_set_cookie(
            &format!("sid=abc; Expires={expires}"),
            "https://example.com/",
            &no_headers(),
            ts,
        )
        .unwrap();
        assert!(cookie.expiration.is_none(), "'{expires}' named an instant");
        assert!(!cookie.is_expired_at(ts));
    }

    #[test]
    fn build_store_override_keeps_new() {
        let ts = jiff::Timestamp::now();
        let t1 = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("set-cookie", "a=one")],
        );
        let mut t1 = t1;
        t1.timestamp = ts - jiff::SignedDuration::from_secs(20);
        let t2 = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("set-cookie", "a=two")],
        );
        let mut t2 = carrying(t2, "a=one");
        t2.timestamp = ts - jiff::SignedDuration::from_secs(10);
        // history newest first order is provided by constructor
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![t2, t1]);
        let store = build_cookie_store(&history, ts);
        assert_eq!(store.len(), 1);
        assert_eq!(store[0].value, "two");
    }

    #[test]
    fn build_store_domain_path_matching() {
        let ts = jiff::Timestamp::now();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("set-cookie", "b=1; Domain=example.com; Path=/foo")],
        );
        // A host the `Domain` covers: from the fixture's `http://example/`,
        // § 5.7 ignores the cookie, since `example` does not domain-match it.
        tx.request.uri = "http://www.example.com/foo".into();
        tx.timestamp = ts - jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![tx]);
        let store = build_cookie_store(&history, ts);
        assert_eq!(store.len(), 1);
        let c = &store[0];
        assert!(c.domain_matches("example.com"));
        assert!(c.domain_matches("sub.example.com"));
        assert!(c.path_matches("/foo/bar"));
        assert!(!c.path_matches("/bar"));
    }

    /// Where a host-only cookie's domain comes from, form by form.
    ///
    /// The case this replaces asserted that `not-a-uri` gave a domain of `""`
    /// and called it "falls back to empty string". `""` is a host name, and
    /// every later `domain_matches` compared against it: the fallback was the
    /// defect, not the tolerance. § 3.3 has three answers here and the third
    /// is that nothing named a host, which is `None` and not a cookie.
    #[test]
    fn a_host_only_cookies_domain_is_the_host_the_request_addressed() {
        let ts = jiff::Timestamp::now();
        let host = |h: &str| {
            let mut m = hyper::HeaderMap::new();
            m.insert("host", hyper::header::HeaderValue::from_str(h).unwrap());
            m
        };

        // Absolute-form: the target's own authority.
        let c = parse_set_cookie("n=1", "https://Example.COM/x", &no_headers(), ts).unwrap();
        assert_eq!(c.domain, "example.com");
        assert!(c.host_only);
        assert_eq!(c.same_site, SameSite::Unspecified);

        // Origin-form: `Host`, which is what that field is for. This was `""`.
        let c = parse_set_cookie("n=1", "/x", &host("example.com:8443"), ts).unwrap();
        assert_eq!(c.domain, "example.com");

        // Authority-form: § 3.3 makes the target the authority, so a target
        // that is only a host names that host.
        let c = parse_set_cookie("n=1", "not-a-uri", &no_headers(), ts).unwrap();
        assert_eq!(c.domain, "not-a-uri");

        // A `://` inside a query parameter is data. This bound a host-only
        // cookie to a host the message never addressed, out of a value the
        // sender does not control.
        let c = parse_set_cookie(
            "n=1",
            "/login?next=https://evil.example/",
            &host("example.com"),
            ts,
        )
        .unwrap();
        assert_eq!(c.domain, "example.com");

        // Nothing names a host: no scope, so no cookie for the store to hold.
        assert!(parse_set_cookie("n=1", "/login", &no_headers(), ts).is_none());
        // Unless the cookie names its own.
        let c = parse_set_cookie("n=1; Domain=example.com", "/login", &no_headers(), ts).unwrap();
        assert_eq!(c.domain, "example.com");
        assert!(!c.host_only);
    }

    /// § 5.4's third requirement, and the third state the request-target has.
    #[test]
    fn the_secure_only_requirement_needs_a_scheme_to_fail() {
        use crate::helpers::request_target::ConnectionSecurity::{Insecure, Secure, Unstated};
        let ts = jiff::Timestamp::now();
        let secure = parse_set_cookie("n=1; Secure", "https://a.example/", &no_headers(), ts)
            .expect("a cookie");
        let plain =
            parse_set_cookie("n=1", "https://a.example/", &no_headers(), ts).expect("a cookie");

        assert!(secure.channel_allows(Secure));
        assert!(!secure.channel_allows(Insecure));
        // The one that matters: no scheme is no evidence, not evidence of
        // clear text.
        assert!(secure.channel_allows(Unstated));

        // A cookie without the attribute has no requirement to fail.
        for s in [Secure, Insecure, Unstated] {
            assert!(plain.channel_allows(s));
        }
    }

    /// A user agent counts its own machine a trusted host (RFC 6265bis
    /// § 5.8.3), so `http` to it is a secure channel for the cookie store. A
    /// name that only contains the word is not one, and the scheme still
    /// decides everywhere else.
    #[rstest]
    #[case("http://localhost:3000/a", "localhost", ConnectionSecurity::Secure)]
    #[case("http://app.localhost/a", "app.localhost", ConnectionSecurity::Secure)]
    #[case("http://localhost./a", "localhost.", ConnectionSecurity::Secure)]
    #[case("http://127.0.0.1:8080/a", "127.0.0.1", ConnectionSecurity::Secure)]
    #[case("http://127.1.2.3/a", "127.1.2.3", ConnectionSecurity::Secure)]
    #[case("http://[::1]:8080/a", "[::1]", ConnectionSecurity::Secure)]
    #[case("http://mylocalhost/a", "mylocalhost", ConnectionSecurity::Insecure)]
    #[case(
        "http://localhost.example/a",
        "localhost.example",
        ConnectionSecurity::Insecure
    )]
    #[case("http://128.0.0.1/a", "128.0.0.1", ConnectionSecurity::Insecure)]
    #[case("https://example.com/a", "example.com", ConnectionSecurity::Secure)]
    #[case("/a", "localhost", ConnectionSecurity::Unstated)]
    fn a_loopback_host_is_a_secure_channel_for_cookies(
        #[case] target: &str,
        #[case] host: &str,
        #[case] expected: ConnectionSecurity,
    ) {
        assert_eq!(
            retrieval_channel(target, host),
            expected,
            "{target} ({host})"
        );
    }

    #[test]
    fn build_store_filters_expired_and_overrides() {
        let ts = jiff::Timestamp::now();
        // create history with two responses that set the same name
        let mut t1 = crate::test_helpers::make_test_transaction();
        t1.request.uri = "https://example.com/".into();
        t1.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[(
                "set-cookie",
                "a=1; Max-Age=3600",
            )]),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        t1.timestamp = ts - jiff::SignedDuration::from_secs(10);

        let mut t2 = crate::test_helpers::make_test_transaction();
        t2.request.uri = "https://example.com/".into();
        t2.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[(
                "set-cookie",
                "a=2; Max-Age=0",
            )]),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        t2.timestamp = ts - jiff::SignedDuration::from_secs(5);
        let t2 = carrying(t2, "a=1");

        // newest-first: t2 happened later than t1
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![t2, t1]);

        let store = build_cookie_store(&history, ts);
        // second cookie expired immediately, so no live cookies remain
        assert!(store.is_empty());
    }

    /// RFC 6265bis § 5.7's steps that have a user agent ignore a cookie
    /// entirely, each beside the same line a user agent stores. The prefix
    /// rows are the draft's own rejected and accepted examples.
    #[rstest]
    #[case::secure_over_http("a=1; Secure", "http://example.com/", false)]
    #[case::secure_over_https("a=1; Secure", "https://example.com/", true)]
    #[case::secure_over_loopback_http("a=1; Secure", "http://localhost:3000/", true)]
    #[case::secure_origin_form("a=1; Secure", "/p", true)]
    #[case::same_site_none_not_secure("a=1; SameSite=None", "https://example.com/", false)]
    #[case::same_site_none_secure("a=1; SameSite=None; Secure", "https://example.com/", true)]
    #[case::secure_prefix_no_secure(
        "__Secure-SID=12345; Domain=example.com",
        "https://example.com/",
        false
    )]
    #[case::secure_prefix_any_case("__SECURE-SID=12345", "https://example.com/", false)]
    #[case::secure_prefix_met(
        "__Secure-SID=12345; Domain=example.com; Secure",
        "https://example.com/",
        true
    )]
    #[case::host_prefix_bare("__Host-SID=12345", "https://example.com/", false)]
    #[case::host_prefix_secure_only("__Host-SID=12345; Secure", "https://example.com/", false)]
    #[case::host_prefix_domain(
        "__Host-SID=12345; Secure; Domain=example.com; Path=/",
        "https://example.com/",
        false
    )]
    #[case::host_prefix_other_path(
        "__Host-SID=12345; Secure; Path=/a",
        "https://example.com/",
        false
    )]
    #[case::host_prefix_met("__Host-SID=12345; Secure; Path=/", "https://example.com/", true)]
    #[case::host_prefix_met_any_case(
        "__host-SID=12345; Secure; Path=/",
        "https://example.com/",
        true
    )]
    #[case::host_prefix_dot_domain(
        "__Host-SID=12345; Secure; Domain=.; Path=/",
        "https://example.com/",
        true
    )]
    #[case::domain_not_matched("a=1; Domain=other.example", "https://example.com/", false)]
    #[case::domain_matched("a=1; Domain=example.com", "https://www.example.com/", true)]
    // An address domain-matches only itself (§ 5.1.3's third condition).
    #[case::domain_a_tail_of_an_ipv4_host("a=1; Domain=1.2.3", "http://10.1.2.3/", false)]
    #[case::domain_the_ipv4_host_itself("a=1; Domain=10.1.2.3", "http://10.1.2.3/", true)]
    #[case::domain_a_tail_of_a_digit_labelled_name(
        "a=1; Domain=2.3.example",
        "http://1.2.3.example/",
        true
    )]
    fn a_cookie_section_5_7_ignores_is_not_stored(
        #[case] line: &str,
        #[case] target: &str,
        #[case] stored: bool,
    ) {
        let mut headers = no_headers();
        if target.starts_with('/') {
            headers.insert(
                "host",
                hyper::header::HeaderValue::from_static("example.com"),
            );
        }
        let ts = jiff::Timestamp::now();
        assert_eq!(
            parse_set_cookie(line, target, &headers, ts).is_some(),
            stored,
            "{line} from {target}"
        );
    }

    /// A `Domain` with nothing in it, or nothing but a dot, names no domain,
    /// and as the last one written it leaves the cookie host-only. These used
    /// to be stored under the domain `""`, which no host matches.
    #[rstest]
    #[case("a=1; Domain=")]
    #[case("a=1; Domain=.")]
    #[case("a=1; Domain")]
    #[case("a=1; Domain=example.com; Domain=")]
    fn an_empty_domain_leaves_the_cookie_host_only(#[case] line: &str) {
        let c = parse_set_cookie(
            line,
            "https://example.com/",
            &no_headers(),
            jiff::Timestamp::now(),
        )
        .expect("a cookie");
        assert!(c.host_only);
        assert_eq!(c.domain, "example.com");
    }

    /// The last `Path` decides, and one that does not start with `/` is the
    /// default-path rather than an attribute that leaves an earlier one standing.
    #[test]
    fn the_last_path_attribute_decides() {
        let c = parse_set_cookie(
            "a=1; Path=/x; Path=y",
            "https://example.com/d/e",
            &no_headers(),
            jiff::Timestamp::now(),
        )
        .expect("a cookie");
        assert_eq!(c.path, "/d");
    }

    fn set_cookie_tx(
        uri: &str,
        line: &str,
        at: jiff::Timestamp,
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("set-cookie", line)]);
        tx.request.uri = uri.into();
        tx.timestamp = at;
        tx
    }

    /// `tx` with the `Cookie` field its client sent: the cookies it held for
    /// the target. A request that left without them is one whose answer the
    /// store does not take.
    fn carrying(
        mut tx: crate::http_transaction::HttpTransaction,
        cookie: &str,
    ) -> crate::http_transaction::HttpTransaction {
        tx.request.headers.insert(
            "cookie",
            hyper::header::HeaderValue::from_str(cookie).unwrap(),
        );
        tx
    }

    /// § 5.7: a cookie without `Secure`, set over a connection that is not
    /// secure, does not overlay a `Secure` cookie of its name whose path its
    /// own path-matches. One at a path the secure cookie does not cover is
    /// stored beside it.
    #[rstest]
    #[case::same_path("/", "/", false)]
    #[case::below_it("/login", "/login/en", false)]
    #[case::above_it("/login", "/", true)]
    #[case::beside_it("/login", "/foo", true)]
    fn a_plain_cookie_does_not_overlay_a_secure_one(
        #[case] secure_path: &str,
        #[case] plain_path: &str,
        #[case] plain_stored: bool,
    ) {
        let ts = jiff::Timestamp::now();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            set_cookie_tx(
                "http://example.com/",
                &format!("a=plain; Path={plain_path}"),
                ts - jiff::SignedDuration::from_secs(1),
            ),
            set_cookie_tx(
                "https://example.com/",
                &format!("a=sec; Secure; Path={secure_path}"),
                ts - jiff::SignedDuration::from_secs(2),
            ),
        ]);
        let store = build_cookie_store(&history, ts);
        assert!(store.iter().any(|c| c.value == "sec"));
        assert_eq!(store.iter().any(|c| c.value == "plain"), plain_stored);
    }

    /// The same plain cookie over `https` replaces the secure one: the step is
    /// about a connection that is not secure.
    #[test]
    fn a_plain_cookie_over_https_replaces_a_secure_one() {
        let ts = jiff::Timestamp::now();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            carrying(
                set_cookie_tx(
                    "https://example.com/",
                    "a=plain; Path=/",
                    ts - jiff::SignedDuration::from_secs(1),
                ),
                "a=sec",
            ),
            set_cookie_tx(
                "https://example.com/",
                "a=sec; Secure; Path=/",
                ts - jiff::SignedDuration::from_secs(2),
            ),
        ]);
        let store = build_cookie_store(&history, ts);
        assert_eq!(
            store.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(),
            ["plain"]
        );
    }

    /// A host-only cookie and a `Domain` cookie naming the same host are two
    /// cookies, and the second does not replace the first.
    #[test]
    fn the_host_only_flag_is_part_of_the_key() {
        let ts = jiff::Timestamp::now();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            carrying(
                set_cookie_tx(
                    "https://example.com/",
                    "a=2; Domain=example.com; Path=/",
                    ts - jiff::SignedDuration::from_secs(1),
                ),
                "a=1",
            ),
            set_cookie_tx(
                "https://example.com/",
                "a=1; Path=/",
                ts - jiff::SignedDuration::from_secs(2),
            ),
        ]);
        let mut values: Vec<_> = build_cookie_store(&history, ts)
            .into_iter()
            .map(|c| c.value)
            .collect();
        values.sort();
        assert_eq!(values, ["1", "2"]);
    }

    /// **An answer to a request that left without the store is not stored
    /// from.** A `SameSite=None` cookie for `example.com` is held, and a
    /// request to `b.example.com` goes out carrying no `Cookie` field: it was
    /// made without credentials, so the `k=2` its answer sets is never stored,
    /// and `k=1` is what the client holds. A held `Lax` or "Default" cookie
    /// absent from a safe request is the same evidence: that request was made
    /// without credentials, or was a cross-site subresource request, whose
    /// answer's `Lax` cookie the storage model ignores. Each other row takes
    /// away one part of that evidence, and the answer replaces the cookie as
    /// before: the request carried a `Cookie` field, the held cookie is
    /// `Strict` (withheld from a cross-site top-level navigation, whose answer
    /// is stored) or `Lax` on an unsafe method (likewise), it had not arrived
    /// when the request left, or its path does not cover the request.
    #[rstest]
    #[case::left_without_it("GET", None, "SameSite=None", 0, "/", "1")]
    #[case::carried_a_cookie("GET", Some("k=1"), "SameSite=None", 0, "/", "2")]
    #[case::lax_on_a_safe_method("GET", None, "SameSite=Lax", 0, "/", "1")]
    #[case::default_on_a_safe_method("HEAD", None, "HttpOnly", 0, "/", "1")]
    #[case::lax_on_an_unsafe_method("POST", None, "SameSite=Lax", 0, "/", "2")]
    #[case::strict_is_withheld_from_a_navigation("GET", None, "SameSite=Strict", 0, "/", "2")]
    #[case::held_cookie_arrived_in_flight("GET", None, "SameSite=None", 5, "/", "2")]
    #[case::held_cookie_at_another_path("GET", None, "SameSite=None", 0, "/y", "2")]
    fn an_answer_to_a_request_that_left_without_the_store(
        #[case] method: &str,
        #[case] cookie_field: Option<&str>,
        #[case] same_site: &str,
        #[case] in_flight_s: u64,
        #[case] held_path: &str,
        #[case] held_value: &str,
    ) {
        let ts = jiff::Timestamp::now();
        let held = set_cookie_tx(
            "https://a.example.com/",
            &format!("k=1; Domain=example.com; Path={held_path}; Secure; {same_site}"),
            ts - jiff::SignedDuration::from_secs(2),
        );
        let mut answer = set_cookie_tx(
            "https://b.example.com/x",
            "k=2; Domain=example.com; Path=/; Secure; SameSite=None",
            ts - jiff::SignedDuration::from_secs(1),
        );
        answer.request.method = method.to_string();
        answer.timing.duration_ms = in_flight_s * 1000;
        if let Some(value) = cookie_field {
            answer.request.headers.insert(
                "cookie",
                hyper::header::HeaderValue::from_str(value).unwrap(),
            );
        }
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![answer, held]);
        let values: Vec<_> = build_cookie_store(&history, ts)
            .into_iter()
            .filter(|c| c.path == "/")
            .map(|c| c.value)
            .collect();
        assert_eq!(values, [held_value]);
    }

    /// **A replacement is an answer the store took.** Two overlapping answers
    /// hand `r=1` and `r=2`, so the client may hold either; a third, to a
    /// request that left without the held cookie, sets `r=3`, which the store
    /// does not take, and `r=1` is still a value the client may hold. With
    /// the third request carrying the cookie, its answer replaces both.
    #[rstest]
    #[case::the_third_left_without_the_store(None, true)]
    #[case::the_third_carried_the_cookie(Some("r=2"), false)]
    fn a_replacement_is_an_answer_the_store_took(
        #[case] third_cookie: Option<&str>,
        #[case] held: bool,
    ) {
        let ts = jiff::Timestamp::now();
        let at = |ms: i64| ts + jiff::SignedDuration::from_millis(ms);
        let mut first = set_cookie_tx("http://example.com/a", "r=1; Path=/", at(0));
        first.timing.duration_ms = 3;
        let mut second = set_cookie_tx("http://example.com/b", "r=2; Path=/", at(1));
        second.timing.duration_ms = 3;
        let mut third = set_cookie_tx("http://example.com/c", "r=3; Path=/", at(2));
        third.timing.duration_ms = 0;
        if let Some(value) = third_cookie {
            third.request.headers.insert(
                "cookie",
                hyper::header::HeaderValue::from_str(value).unwrap(),
            );
        }
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            third, second, first,
        ]);
        let mut asked = crate::test_helpers::make_test_transaction();
        asked.timestamp = at(3);
        asked.timing.duration_ms = 0;
        assert_eq!(may_hold(&history, &asked, "r", "1", |_| true), held);
    }

    /// **A CORS-preflight request leaves without credentials whatever the
    /// store held.** A `Strict` cookie held for a same-site preflight, or a
    /// `SameSite=None` one that had not arrived when it left, is no evidence
    /// the store could read, and the preflight's `k=2` is still never stored.
    /// An `OPTIONS` with no `Access-Control-Request-Method` is no preflight,
    /// and one carrying a `Cookie` field was sent with the store; both answers
    /// replace the cookie.
    #[rstest]
    #[case::preflight_beside_a_strict_cookie(true, None, "SameSite=Strict", 0, "1")]
    #[case::preflight_before_the_cookie_arrived(true, None, "SameSite=None", 5, "1")]
    #[case::options_that_is_no_preflight(false, None, "SameSite=Strict", 0, "2")]
    #[case::preflight_carrying_a_cookie(true, Some("k=1"), "SameSite=Strict", 0, "2")]
    fn an_answer_to_a_preflight_is_not_stored(
        #[case] preflight: bool,
        #[case] cookie_field: Option<&str>,
        #[case] same_site: &str,
        #[case] in_flight_s: u64,
        #[case] held_value: &str,
    ) {
        let ts = jiff::Timestamp::now();
        let held = set_cookie_tx(
            "https://api.example.com/",
            &format!("k=1; Domain=example.com; Path=/; Secure; {same_site}"),
            ts - jiff::SignedDuration::from_secs(2),
        );
        let mut answer = set_cookie_tx(
            "https://api.example.com/x",
            &format!("k=2; Domain=example.com; Path=/; Secure; {same_site}"),
            ts - jiff::SignedDuration::from_secs(1),
        );
        answer.request.method = "OPTIONS".to_string();
        answer.timing.duration_ms = in_flight_s * 1000;
        answer.request.headers.insert(
            "origin",
            hyper::header::HeaderValue::from_static("https://www.example.com"),
        );
        if preflight {
            answer.request.headers.insert(
                "access-control-request-method",
                hyper::header::HeaderValue::from_static("PUT"),
            );
        }
        if let Some(value) = cookie_field {
            answer.request.headers.insert(
                "cookie",
                hyper::header::HeaderValue::from_str(value).unwrap(),
            );
        }
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![answer, held]);
        let values: Vec<_> = build_cookie_store(&history, ts)
            .into_iter()
            .map(|c| c.value)
            .collect();
        assert_eq!(values, [held_value]);
    }

    /// **The store a request left with holds what a later answer removed.**
    /// `k=1` (`SameSite=None`) arrives at 0 ms; a request without credentials
    /// that left at -3 ms sets `k=2` at 2 ms, and with nothing held when it
    /// left it is stored; a second leaves at 1 ms with no `Cookie` field, when
    /// `k=1` was held and `k=2` had not arrived, and its `k=3` is not stored.
    /// Carrying the cookie, or leaving after `k=2` arrived and `k=2` being
    /// `Strict` and same-site, its answer replaces `k=2`.
    #[rstest]
    #[case::left_beside_the_removed_cookie(None, 2, "SameSite=None", "2")]
    #[case::carried_the_cookie(Some("k=1"), 2, "SameSite=None", "3")]
    #[case::left_after_a_strict_replacement(None, 0, "SameSite=Strict", "3")]
    fn the_store_a_request_left_with_holds_what_a_later_answer_removed(
        #[case] cookie_field: Option<&str>,
        #[case] second_ms: u64,
        #[case] replacement_same_site: &str,
        #[case] stored: &str,
    ) {
        let ts = jiff::Timestamp::now();
        let at = |ms: i64| ts + jiff::SignedDuration::from_millis(ms);
        let held = set_cookie_tx(
            "https://a.example.com/",
            "k=1; Domain=example.com; Path=/; Secure; SameSite=None",
            at(0),
        );
        let mut first = set_cookie_tx(
            "https://b.example.com/x",
            &format!("k=2; Domain=example.com; Path=/; Secure; {replacement_same_site}"),
            at(2),
        );
        first.timing.duration_ms = 5;
        let mut second = set_cookie_tx(
            "https://b.example.com/y",
            "k=3; Domain=example.com; Path=/; Secure; SameSite=None",
            at(3),
        );
        second.timing.duration_ms = second_ms;
        if let Some(value) = cookie_field {
            second.request.headers.insert(
                "cookie",
                hyper::header::HeaderValue::from_str(value).unwrap(),
            );
        }
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            second, first, held,
        ]);
        let values: Vec<_> = build_cookie_store(&history, at(4))
            .into_iter()
            .map(|c| c.value)
            .collect();
        assert_eq!(values, [stored]);
    }

    /// A `Secure` cookie is not sent over `http`, so a request there carrying
    /// no `Cookie` field left with every cookie it could have had, and the
    /// plain cookie its answer sets is stored.
    #[test]
    fn a_secure_cookie_withheld_over_http_is_no_evidence() {
        let ts = jiff::Timestamp::now();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            set_cookie_tx(
                "http://b.example.com/x",
                "m=1; Path=/",
                ts - jiff::SignedDuration::from_secs(1),
            ),
            set_cookie_tx(
                "https://a.example.com/",
                "k=1; Domain=example.com; Path=/; Secure; SameSite=None",
                ts - jiff::SignedDuration::from_secs(2),
            ),
        ]);
        let mut names: Vec<_> = build_cookie_store(&history, ts)
            .into_iter()
            .map(|c| c.name)
            .collect();
        names.sort();
        assert_eq!(names, ["k", "m"]);
    }

    #[test]
    fn samesite_values_parsed() {
        let ts = jiff::Timestamp::now();
        let c_strict =
            parse_set_cookie("x=1; SameSite=Strict", "https://a/", &no_headers(), ts).unwrap();
        assert_eq!(c_strict.same_site, SameSite::Strict);
        let c_lax = parse_set_cookie("x=1; SameSite=Lax", "https://a/", &no_headers(), ts).unwrap();
        assert_eq!(c_lax.same_site, SameSite::Lax);
        let c_none = parse_set_cookie(
            "x=1; SameSite=None; Secure",
            "https://a/",
            &no_headers(),
            ts,
        )
        .unwrap();
        assert_eq!(c_none.same_site, SameSite::None);
        let c_weird =
            parse_set_cookie("x=1; SameSite=Weird", "https://a/", &no_headers(), ts).unwrap();
        assert_eq!(c_weird.same_site, SameSite::Unspecified);
    }

    /// § 5.1.1 against the forms § 5.6.7 refuses. The first group is what a
    /// user agent reads happily and `rfc1123-date` does not admit; the second
    /// is what nobody reads.
    #[rstest]
    #[case("Wed, 21 Oct 2015 07:28:00 GMT", true)]
    #[case("Sun, 30-Aug-2026 02:23:34 GMT", true)]
    #[case("Mon, 30-Aug-27 01:13:44 GMT", true)]
    #[case("Mon, 31 Aug 2026 00:16:39 UTC", true)]
    #[case("Sunday, 06-Nov-94 08:49:37 GMT", true)]
    // Delimiters are structural, not decorative: the tokens are all that matter.
    #[case("21;Oct;2015;07:28:00", true)]
    // Two-digit years split at 69: both of these are in range once mapped.
    #[case("Wed, 21 Oct 70 07:28:00 GMT", true)]
    #[case("Wed, 21 Oct 69 07:28:00 GMT", true)]
    #[case("NotADate", false)]
    // A time and a month and no year.
    #[case("Wed, 21 Oct 07:28:00 GMT", false)]
    // A year and a month and no time.
    #[case("Wed, 21 Oct 2015 GMT", false)]
    // Step 5's bounds, one at a time.
    #[case("Wed, 32 Oct 2015 07:28:00 GMT", false)]
    #[case("Wed, 21 Oct 1500 07:28:00 GMT", false)]
    #[case("Wed, 21 Oct 2015 24:28:00 GMT", false)]
    #[case("Wed, 21 Oct 2015 07:60:00 GMT", false)]
    #[case("Wed, 21 Oct 2015 07:28:60 GMT", false)]
    // `year` is at most 4DIGIT, so a five-digit run matches no production.
    #[case("Wed, 21 Oct 20155 07:28:00 GMT", false)]
    #[case("", false)]
    // Step 6: a field-wise legal date naming no instant.
    #[case("Sat, 31-Feb-2026 00:00:00 GMT", false)]
    #[case("Thu, 30-Feb-2026 00:00:00 GMT", false)]
    #[case("Fri, 31-Apr-2026 00:00:00 GMT", false)]
    #[case("Sun, 29-Feb-2027 00:00:00 GMT", false)]
    #[case("Thu, 29-Feb-2024 00:00:00 GMT", true)]
    fn cookie_date_readability(#[case] value: &str, #[case] readable: bool) {
        assert_eq!(
            cookie_date_is_readable(value),
            readable,
            "§ 5.1.1 disagrees about '{value}'"
        );
    }

    /// A `Partitioned` cookie that is not `Secure` is one no user agent
    /// implementing CHIPS stores, so the store does not hold it either.
    #[test]
    fn a_partitioned_cookie_without_secure_is_not_stored() {
        let headers = hyper::HeaderMap::new();
        assert_eq!(
            storage_refusals("a=1; Path=/; Partitioned", "https://example.com/", &headers),
            vec![StorageRefusal::PartitionedNotSecure]
        );
        assert!(storage_refusals(
            "a=1; Path=/; Partitioned; Secure",
            "https://example.com/",
            &headers
        )
        .is_empty());
    }
}
