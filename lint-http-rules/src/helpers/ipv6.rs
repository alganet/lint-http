// SPDX-FileCopyrightText: 2026 GitHub Copilot <copilot@example.com>
//
// SPDX-License-Identifier: ISC

//! One heuristic about an IPv6 literal written without its brackets.
//!
//! **What is left here is not a shelf, it is a remainder.** The module held three
//! functions and two have gone to `helpers::uri`, each because the question it
//! answered was about a URI component and not about an address family: a port's
//! namespace (`parse_port_str` -> `port_number`) and where a bracketed host ends
//! (`parse_bracketed_ipv6` -> `split_host_and_port` + `validate_uri_host`). The
//! one below stays because its question really is about the brackets --
//! *what does a value that has none but looks like it wants them mean* -- which
//! no component rule asks, because no component rule generates such a value.

// `parse_bracketed_ipv6` was here, and its own doc comment is what condemned it:
// *"the inner text is handed back unexamined, so quoting a production that
// constrains it would claim a check that happens -- when it happens at all -- in
// the caller."* It happened in no caller. Its last one,
// `helpers::headers::is_valid_serialized_origin`, therefore read `https://[foo]`
// as an origin, and the two halves it answered are `helpers::uri`'s:
// `split_host_and_port` finds the port past the `]`, and `validate_uri_host`
// quotes `IP-literal = "[" ( IPv6address / IPvFuture ) "]"` and measures the
// inner text against it.
//
// Second function to leave this module for `helpers::uri`, after `parse_port_str`
// below, and for the same reason both times: **the shelf is keyed by a construct
// of the document rather than by a question**, so a function about *where a host
// ends* and a function about *what a port is* were filed under the address family
// that happens to need brackets.

// `parse_port_str` was here. It answered "is this a port in the sixteen-bit
// namespace", which is a question about a URI component and not about an IPv6
// literal, and it answered it a third time and differently: `1..=65535` where
// the two rules that had audited the bound both admit `0`. It is
// `crate::helpers::authority::port_number` now, with the sentences on it.

/// Detects an unbracketed IPv6-ish string that contains a port-like suffix,
/// e.g., `fe80::1:80` — callers should treat these as violations for headers
/// where IPv6+port must be bracketed.
///
/// This is the same sentence as `parse_bracketed_ipv6`'s, read the other way
/// round: the brackets are what distinguish an IPv6 literal host, so a bare
/// `fe80::1:80` cannot be one, and the trailing `:80` is unreachable as a port
/// because nothing marks where the address stopped. The second sentence is why
/// the answer is knowable at all -- brackets appear nowhere else in the syntax,
/// so their absence is not ambiguous.
///
// cite(RFC 3986 § 3.2.2): "A host identified by an Internet Protocol literal address, version 6 [RFC3513] or later, is distinguished by enclosing the IP literal within square brackets ("[" and "]")."
// cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
pub fn looks_like_unbracketed_ipv6_with_port(s: &str) -> bool {
    // Conservative check: ensure trailing ':<digits>' exists and the part before the last ':'
    // parses as an IPv6 address. This avoids misclassifying strings like "::1" as having a
    // port.
    let colons = s.chars().filter(|&c| c == ':').count();
    if colons < 2 {
        return false;
    }
    if let Some(pos) = s.rfind(':') {
        let port = &s[pos + 1..];
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        let maybe_host = &s[..pos];
        if let Ok(ip) = maybe_host.parse::<std::net::IpAddr>() {
            return matches!(ip, std::net::IpAddr::V6(_));
        }
    }
    false
}

/// Whether a value with no brackets is *written as* an IPv6 address, whatever
/// the parser makes of it: two or more colons, the first after one to four
/// hexadecimal digits or none.
///
/// **The question the two tests above do not ask.** They ask whether the value
/// is an address, so `2001:db8::zz`, `fe80::1%eth0` and `1:2:3:4:5:6:7:8:9`
/// fall past both, and the next thing a reader does with them is split at the
/// first colon -- reporting the group before it as a host or a nodename and the
/// rest as a port holding hex digits. Nothing the sender wrote is either. A
/// second colon has no other reading: a `reg-name` and a `port` hold none,
/// and neither does any form a node identifier, an alt-authority or a
/// received-by takes without brackets. So the value is an address that is not
/// one, and that is the finding.
///
/// The group before the first colon is asked too, so a name or a dotted IPv4
/// address followed by two colons stays a host whose port is not one, which is
/// what that value says it was trying to be.
// cite(RFC 3986 § 3.2.2, label: h16 grammar): "h16         = 1*4HEXDIG                   ; 16 bits of address represented in hexadecimal"
// cite(RFC 3986 § 3.2.2): "reg-name    = *( unreserved / pct-encoded / sub-delims )"
pub fn looks_like_unbracketed_ipv6(s: &str) -> bool {
    let Some((first, rest)) = s.split_once(':') else {
        return false;
    };
    rest.contains(':') && first.len() <= 4 && first.chars().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_like_unbracketed_ipv6_with_port_cases() {
        assert!(looks_like_unbracketed_ipv6_with_port("fe80::1:80"));
        assert!(!looks_like_unbracketed_ipv6_with_port("example.com:80"));
        assert!(!looks_like_unbracketed_ipv6_with_port("::1"));
    }

    #[test]
    fn an_address_is_recognised_by_its_shape_and_not_by_its_parse() {
        for written in [
            "2001:db8::zz",
            "fe80::1%eth0",
            "1:2:3:4:5:6:7:8:9",
            "::1x",
            "2001:db8::1",
        ] {
            assert!(looks_like_unbracketed_ipv6(written), "{written}");
        }
        for written in [
            "example.com:80",
            "example.com:80:90",
            "192.0.2.1:80:90",
            "abcde:1:2",
            "[::1]:80",
            ":80",
        ] {
            assert!(!looks_like_unbracketed_ipv6(written), "{written}");
        }
    }
}
