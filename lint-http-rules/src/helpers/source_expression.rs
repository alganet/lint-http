// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! A CSP source expression's two unquoted alternatives, `scheme-source` and
//! `host-source`.
//!
//! **Two fields ask it.** A Content-Security-Policy source list matches
//! nothing against an unquoted word neither alternative derives, and a
//! Permissions-Policy allowlist String must hold a
//! `permissions-source-expression`, which is "a scheme-source or a
//! host-source": an Inner List item that is neither is dropped. The
//! predicate lived in the CSP rule while that rule was its one reader.
// cite(Permissions Policy § 4.7): "A permissions-source-expression is a scheme-source or a host-source."

/// Whether `source` derives as a `host-source` or a `scheme-source`, the two
/// alternatives an unquoted source can be.
///
/// Asked of every unquoted source in a source list, so the `host-part`'s
/// `"*"` and `"*."` openings are read as well as its labels, and a path is
/// read for the characters `path-absolute` admits.
// cite(CSP3 § 2.3.1): "scheme-source = scheme-part ":""
// cite(CSP3 § 2.3.1): "host-source = [ scheme-part "://" ] host-part [ ":" port-part ] [ path-part ]"
// cite(CSP3 § 2.3.1): "host-part   = "*" / [ "*." ] 1*host-char *( "." 1*host-char ) [ "." ]"
// cite(CSP3 § 2.3.1): "port-part   = 1*DIGIT / "*""
// cite(CSP3 § 2.3.1): "path-part   = path-absolute (but not including ";" or ",")"
pub fn is_host_or_scheme_source(source: &str) -> bool {
    // The scheme production has one home, and `scheme-part` is RFC 3986's.
    let is_scheme = |s: &str| crate::helpers::scheme::validate_scheme_name(s).is_ok();
    if source.strip_suffix(':').is_some_and(is_scheme) {
        return true;
    }
    let rest = match source.split_once("://") {
        Some((scheme, rest)) if is_scheme(scheme) => rest,
        _ => source,
    };
    let end = rest.find([':', '/']).unwrap_or(rest.len());
    let (host, mut rest) = rest.split_at(end);
    // `"*"` alone, or labels after an optional `"*."`.
    // Not `helpers::domain`: RFC 1035's labels refuse an edge hyphen and a
    // length past 63, and `host-char` asks neither, so `nonce-` is a label.
    // The bare `"*"` is asked of the host as written: asked after the `"*."`
    // was taken off, `*.*` was the wildcard alone and passed, though the
    // label after the `"*."` is `1*host-char` and `*` is none.
    // cite(CSP3 § 2.3.1): "host-part = "*" / [ "*." ] 1*host-char *( "." 1*host-char ) [ "." ]"
    let bare_wildcard = host == "*";
    let host = host.strip_prefix("*.").unwrap_or(host);
    let labels = host.strip_suffix('.').unwrap_or(host);
    if !bare_wildcard
        && labels.split('.').any(|label| {
            label.is_empty() || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        return false;
    }
    if let Some(after) = rest.strip_prefix(':') {
        let end = after.find('/').unwrap_or(after.len());
        let port = &after[..end];
        if port != "*" && (port.is_empty() || !port.chars().all(|c| c.is_ascii_digit())) {
            return false;
        }
        rest = &after[end..];
    }
    // cite(RFC 3986 § 3.3): "path-absolute = "/" [ segment-nz *( "/" segment ) ]"
    // cite(RFC 3986 § 3.3): "pchar         = unreserved / pct-encoded / sub-delims / ":" / "@""
    rest.is_empty()
        || (rest.starts_with('/')
            && !rest.starts_with("//")
            && crate::helpers::percent_encoding::percent_encoding_defect(rest).is_none()
            && rest.chars().all(|c| {
                c != ';'
                    && c != ','
                    && (crate::helpers::uri::is_unreserved(c)
                        || crate::helpers::uri::is_sub_delim(c)
                        || matches!(c, ':' | '@' | '/' | '%'))
            }))
}
