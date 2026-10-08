// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! RFC 7239 §6's node identifier, and the two field families that carry one.
//!
//! `Forwarded`'s `for=` and `by=` values are node identifiers by §5.1 and §5.2.
//! The `X-Forwarded-*` family carries the same vocabulary by a different route:
//! §7.4 converts an `X-Forwarded-For` element into a `for=` value *by prepending
//! `for=`*, and names the one difference between the two spellings — the
//! brackets and quotes an IPv6 address wears inside `Forwarded` and does not wear
//! in the legacy field. Everything else about the identifier is one production,
//! which is why it is written here once rather than in each rule.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Which of the two spellings of a node identifier is being read.
///
/// The variant decides two things and both come from the same pair of sentences:
/// whether an IPv6 address must wear square brackets, and — since RFC 7239 §6.1's
/// textual-representation SHOULD is written about the `IPv6address` of a
/// `Forwarded` node — whether that recommendation is asked at all.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NodeForm {
    /// A `Forwarded` `for=` / `by=` value, after quoted-string unescaping.
    Forwarded,
    /// An `X-Forwarded-For` / `X-Forwarded-By` element.
    // cite(RFC 7239 § 7.4): "Note that IPv6 addresses may not be quoted in X-Forwarded-For and may not be enclosed by square brackets, but they are quoted and enclosed in square brackets in "Forwarded"."
    XForwarded,
}

/// `obfnode` and `obfport` are one production under two names, and both of the
/// sentences below say the same two things about it: the leading underscore is
/// what distinguishes it, and the characters after it are not `tchar`'s.
///
/// Reading it as a `token` — which is what the `Forwarded` rule once did —
/// accepts `x-foo` as an obfuscated identifier. It is not one: nothing in §6
/// generates a nodename that is neither an address, nor `unknown`, nor
/// underscore-led, so `for=x-foo` has no parse at all.
///
// cite(RFC 7239 § 6, label: obfnode grammar): "obfnode = "_" 1*( ALPHA / DIGIT / "." / "_" / "-")"
// cite(RFC 7239 § 6.3): "To distinguish the obfuscated identifier from other identifiers, it MUST have a leading underscore "_". Furthermore, it MUST also consist of only "ALPHA", "DIGIT", and the characters ".", "_", and "-"."
// cite(RFC 7239 § 6): "To distinguish an "obfport" from a port, the "obfport" MUST have a leading underscore. Further, it MUST also consist of only "ALPHA", "DIGIT", and the characters ".", "_", and "-"."
pub fn is_obfuscated(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('_') else {
        return false;
    };
    !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Where the nodename ends and `":" node-port` begins.
///
/// The first colon settles it, not the last: no `nodename` alternative holds a
/// colon except the bracketed IPv6 literal, whose colons are all inside the
/// brackets, and no `node-port` alternative holds one at all. Splitting at the
/// last colon instead reads `2001:db8::1` as the nodename `2001:db8:` with a
/// port, hiding an address that had to be bracketed behind a port complaint.
///
// cite(RFC 7239 § 6, label: node grammar): "node     = nodename [ ":" node-port ]"
pub fn split_node(value: &str) -> (&str, Option<&str>) {
    let from = match value.starts_with('[') {
        true => value.find(']').map(|i| i + 1).unwrap_or(value.len()),
        false => 0,
    };
    match value[from..].find(':') {
        Some(offset) => (&value[..from + offset], Some(&value[from + offset + 1..])),
        None => (value, None),
    }
}

/// What a node identifier fails to be.
///
/// Every message is the *predicate* of a finding — "is not an IPv4 address"
/// rather than "invalid IPv4 address" — because both callers put a subject in
/// front of it: `Forwarded 'for'`, or the legacy field's name. That shape is
/// the module's convention and the reason it survives the conversion unchanged.
///
/// The variants sort into three groups the `String` could not mark. The first
/// four are the `nodename` failing to be one of its four alternatives. The
/// fifth is the value having no parse at all.
/// [`TextualRepresentation`](Self::TextualRepresentation) is the odd one and is
/// worth telling apart from every other variant: the address *is* an
/// `IPv6address`, and what is wrong is only how it was spelled — a SHOULD from
/// § 6.1, not a grammar failure. And [`NodePort`](Self::NodePort) is about the
/// half of the production after the colon, which every alternative above shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeDefect<'a> {
    /// An IPv6 address written without its brackets, in the spelling that
    /// requires them. Asked of the whole value before it is split, because
    /// every colon in such an address looks like the one before a `node-port`.
    UnbracketedIpv6(&'a str),
    /// A `[`-led nodename with no closing `]` **anywhere in it**. A value whose
    /// literal closes and then goes on is [`NotANode`](Self::NotANode): the
    /// bracket is not what is wrong with it.
    UnclosedBrackets(&'a str),
    /// Something the IPv6 alternative was chosen for that is not an
    /// `IPv6address`: what brackets enclosed, or an unbracketed value with a
    /// second colon, which no other alternative can hold.
    NotIpv6(&'a str),
    /// Digits and dots that are not an `IPv4address` — `010.1.2.3`, `1.2.3`,
    /// `256.0.0.1`. Named apart from the catch-all because the value said what
    /// it was trying to be.
    NotIpv4(&'a str),
    /// A nodename no alternative of the production generates. Carries the form,
    /// because which IPv6 spelling the message offers depends on which field
    /// was being read.
    NotANode {
        /// The nodename as written, or the whole value when the nodename is
        /// empty, so the finding names something the operator can find.
        nodename: &'a str,
        /// The field family it was read under.
        form: NodeForm,
    },
    /// A well-formed `IPv6address` written against § 6.1's recommendation.
    /// Carries the address as written and the same address in the form RFC
    /// 5952 recommends for it, which [`Representation`] renders.
    TextualRepresentation {
        /// The address as the sender wrote it.
        written: &'a str,
        /// The same address, in the recommended representation.
        recommended: Representation,
    },
    /// Something after the `:` that is neither `1*5DIGIT` nor an `obfport`.
    NodePort(&'a str),
}

impl NodeDefect<'_> {
    /// The finding's predicate, for a caller that has already written its
    /// subject.
    pub fn message(self) -> String {
        match self {
            Self::UnbracketedIpv6(value) => {
                format!("holds an unbracketed IPv6 address: '{}'", value)
            }
            Self::UnclosedBrackets(nodename) => {
                format!("is not a bracketed IPv6 address: '{}'", nodename)
            }
            Self::NotIpv6(inner) => format!("is not an IPv6 address: '{}'", inner),
            Self::NotIpv4(nodename) => format!("is not an IPv4 address: '{}'", nodename),
            Self::NotANode { nodename, form } => {
                let ipv6 = match form {
                    NodeForm::Forwarded => "a bracketed IPv6 address",
                    NodeForm::XForwarded => "an IPv6 address",
                };
                format!(
                    "is not a node identifier: '{}' is neither an IPv4 address, {}, `unknown`, nor an obfuscated identifier (which must begin with `_` and hold only letters, digits, `.`, `_` and `-`)",
                    nodename, ipv6
                )
            }
            Self::TextualRepresentation {
                written,
                recommended,
            } => format!(
                "writes the IPv6 address as '{}' where the recommended textual representation is '{}'",
                written, recommended
            ),
            Self::NodePort(port) => format!(
                "has '{}' where a node-port is expected: one to five digits, or an obfuscated port beginning with `_`",
                port
            ),
        }
    }
}

/// An IPv6 address in the textual representation RFC 5952 recommends for it.
///
/// **Two forms, and § 5 decides between them, not § 4.** § 4 is the hexadecimal
/// form: lowercase, leading zeroes dropped, the longest run of two or more zero
/// fields compressed (the first, on a tie). § 5 lets the last 32 bits of an
/// address that embeds an IPv4 address be written in dotted decimal, makes
/// that RECOMMENDED when a well-known prefix says the address embeds one, and
/// leaves it permitted where only the deployment knows. The prefixes of its
/// day are the two below, `::ffff:0:0/96` and `::ffff:0:0:0/96`. A linter is not
/// the deployment, so a sender who wrote the dotted form is taken to know its
/// prefix: RFC 6052 § 2.4 writes the NAT64 prefix that way, and a /96
/// network-specific one, in its own tables. Either way the hexadecimal part
/// before the IPv4 address follows § 4.
///
/// The standard library's rendering was the recommended form here, and it
/// writes dotted decimal for the mapped prefix alone: `::ffff:0:192.0.2.1`
/// drew a recommendation of `::ffff:0:c000:201`, the opposite of § 5's.
///
// cite(RFC 5952 § 5): "For these addresses, mixed notation is RECOMMENDED if the following condition is met: the address can be distinguished as having IPv4 addresses embedded in the lower 32 bits solely from the address field through the use of a well-known prefix."
// cite(RFC 5952 § 5): "Such prefixes are defined in [RFC4291] and [RFC2765] at the time of this writing."
// cite(RFC 5952 § 5): "If it is known by some external method that a given prefix is used to embed IPv4, it MAY be represented as mixed notation."
// cite(RFC 5952 § 5): "The text representation method noted in Section 4 should be applied for the leading hexadecimal part (i.e., ::ffff:192.0.2.1 instead of 0:0:0:0:0:ffff:192.0.2.1)."
// cite(RFC 6052 § 2.4): "IPv4-embedded IPv6 addresses constructed using the Well-Known Prefix or a /96 Network-Specific Prefix may be represented using the alternative form presented in Section 2.2 of [RFC4291], with the embedded IPv4 address represented in dotted decimal notation."
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Representation {
    address: Ipv6Addr,
    mixed: bool,
}

impl Representation {
    /// The form recommended for `address`, which the sender wrote as
    /// `written`: dotted decimal at the end when a well-known prefix asks for it
    /// or the sender chose it, hexadecimal otherwise.
    pub fn recommended(address: Ipv6Addr, written: &str) -> Self {
        Self {
            address,
            mixed: embeds_ipv4_by_well_known_prefix(address) || written.contains('.'),
        }
    }
}

impl std::fmt::Display for Representation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let segments = self.address.segments();
        if !self.mixed {
            return f.write_str(&compressed(&segments));
        }
        let head = compressed(&segments[..6]);
        let o = self.address.octets();
        let ipv4 = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
        let separator = if head.ends_with("::") { "" } else { ":" };
        write!(f, "{head}{separator}{ipv4}")
    }
}

/// Whether one of § 5's two well-known prefixes marks `address` as embedding
/// an IPv4 address in its last 32 bits: RFC 2765's mapped form
/// (`0::ffff:a.b.c.d`) or its translated one (`0::ffff:0:a.b.c.d`).
// cite(RFC 2765 § 2.1): "An address of the form 0::ffff:a.b.c.d which refers to a node that is not IPv6-capable."
// cite(RFC 2765 § 2.1): "An address of the form 0::ffff:0:a.b.c.d which refers to an IPv6-enabled node."
fn embeds_ipv4_by_well_known_prefix(address: Ipv6Addr) -> bool {
    matches!(
        address.segments(),
        [0, 0, 0, 0, 0, 0xffff, _, _] | [0, 0, 0, 0, 0xffff, 0, _, _]
    )
}

/// 16-bit fields in RFC 5952 § 4's hexadecimal form. `{:x}` is the first three
/// sentences: no leading zeroes, a zero field written `0`, and lowercase.
// cite(RFC 5952 § 4.1): "Leading zeros MUST be suppressed."
// cite(RFC 5952 § 4.1): "A single 16-bit 0000 field MUST be represented as 0."
// cite(RFC 5952 § 4.3): "The characters "a", "b", "c", "d", "e", and "f" in an IPv6 address MUST be represented in lowercase."
// cite(RFC 5952 § 4.2.1): "The use of the symbol "::" MUST be used to its maximum capability."
// cite(RFC 5952 § 4.2.2): "The symbol "::" MUST NOT be used to shorten just one 16-bit 0 field."
// cite(RFC 5952 § 4.2.3): "When there is an alternative choice in the placement of a "::", the longest run of consecutive 16-bit 0 fields MUST be shortened (i.e., the sequence with three consecutive zero fields is shortened in 2001: 0:0:1:0:0:0:1)."
// cite(RFC 5952 § 4.2.3): "When the length of the consecutive 16-bit 0 fields are equal (i.e., 2001:db8:0:0:1:0:0:1), the first sequence of zero bits MUST be shortened."
fn compressed(fields: &[u16]) -> String {
    // The longest run of zero fields, the first on a tie: `(start, length)`.
    let mut longest = (0, 0);
    let mut i = 0;
    while i < fields.len() {
        let run = fields[i..].iter().take_while(|&&f| f == 0).count();
        if run > longest.1 {
            longest = (i, run);
        }
        i += run.max(1);
    }
    let hex = |fields: &[u16]| {
        fields
            .iter()
            .map(|f| format!("{f:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    match longest {
        (start, length) if length >= 2 => format!(
            "{}::{}",
            hex(&fields[..start]),
            hex(&fields[start + length..])
        ),
        _ => hex(fields),
    }
}

/// A node identifier: RFC 7239 §6's `node`.
///
/// The defect is the tail of a finding — what is wrong with the value, with no
/// field or parameter named — so each caller writes the subject its own message
/// needs in front of it.
// cite(RFC 7239 § 6, label: node grammar): "node     = nodename [ ":" node-port ]"
pub fn validate_node(value: &str, form: NodeForm) -> Result<(), NodeDefect<'_>> {
    // Asked of the whole value, before it is split: an address written without
    // its brackets has colons in it, and every one of them looks like the
    // separator before a `node-port`. Reported here, the finding names what is
    // wrong with the value; reported by the checks below, it is a complaint
    // about `2001` not being an IPv4 address.
    //
    // In the legacy fields the same shape is the *conforming* one, which is the
    // whole of what §7.4 records about how they are written, so the address is
    // accepted rather than reported — and having consumed the colons, it leaves
    // no room for a port, which is a property of the spelling and not a rule.
    //
    // cite(RFC 7239 § 6.1): "Also, note that an IPv6 address is always enclosed in square brackets."
    if value.parse::<Ipv6Addr>().is_ok() {
        return match form {
            NodeForm::XForwarded => Ok(()),
            NodeForm::Forwarded => Err(NodeDefect::UnbracketedIpv6(value)),
        };
    }

    // **A second colon outside brackets makes the value an address, whatever
    // else is wrong with it.** No `nodename` alternative holds a colon except
    // inside the IPv6 literal's brackets, and no `node-port` holds one, so a
    // value with two has no reading as a nodename and a port. Split at the
    // first, `2001:db8::zz` was judged as the IPv4 address `2001` and
    // `fe80::1%eth0` as the identifier `fe80`, neither of which the operator
    // wrote. The group before the first colon is asked as well, because after
    // an IPv4 address or an obfuscated identifier the second colon is inside a
    // port that is not one, which is what those values say they were trying
    // to be.
    //
    // cite(RFC 7239 § 6, label: nodename grammar): "nodename = IPv4address / "[" IPv6address "]" / "unknown" / obfnode"
    if !value.starts_with('[') && is_ipv6_attempt(value) {
        return Err(NodeDefect::NotIpv6(value));
    }

    let (nodename, port) = split_node(value);

    // Nothing before the colon. Every alternative below would judge the empty
    // string, and the digits-and-dots test is true of it, so `:80` was called
    // the malformed IPv4 address `''`. No alternative generates an empty
    // nodename, and the finding names the value, the one thing it can point at.
    if nodename.is_empty() {
        return Err(NodeDefect::NotANode {
            nodename: value,
            form,
        });
    }

    // The four alternatives, in the production's order. Which one a value is
    // trying to be is decided by its first character in every case: a bracket
    // opens the IPv6 literal, an underscore the obfuscated identifier, and the
    // two remaining forms are exact.
    //
    // cite(RFC 7239 § 6, label: nodename grammar): "nodename = IPv4address / "[" IPv6address "]" / "unknown" / obfnode"
    if let Some(rest) = nodename.strip_prefix('[') {
        let Some(inner) = rest.strip_suffix(']') else {
            // **The `]` is often still there**, and the split above is why:
            // it looks for the `node-port` colon *past* the closing bracket, so
            // a `[`-led value with anything but a colon after its `]` comes back
            // as one nodename with the bracket twelve characters in. Calling
            // that a literal that never closes says something the value
            // contradicts, under an entry titled exactly that -- so the absence
            // is asked for before it is reported, and a literal that did close
            // is a nodename deriving from no alternative of the production.
            return Err(if rest.contains(']') {
                NodeDefect::NotANode { nodename, form }
            } else {
                NodeDefect::UnclosedBrackets(nodename)
            });
        };
        let Ok(address) = inner.parse::<Ipv6Addr>() else {
            return Err(NodeDefect::NotIpv6(inner));
        };
        // A SHOULD about how the address is written, not about which address it
        // is, so it is asked only once the octets are known to parse. Once they
        // are, the recommended form is a rendering of them, so it can be shown
        // rather than described.
        //
        // The sentence is written about a `Forwarded` node, so it is not asked of
        // the legacy spelling: §7.4 records what those fields do differently and
        // says nothing that would carry a recommendation over to them.
        //
        // cite(RFC 7239 § 6.1): "The "IPv6address" SHOULD comply with textual representation recommendations [RFC5952] (for example, lowercase, compression of zeros)."
        let recommended = Representation::recommended(address, inner);
        if form == NodeForm::Forwarded && inner != recommended.to_string() {
            return Err(NodeDefect::TextualRepresentation {
                written: inner,
                recommended,
            });
        }
        return validate_node_port(port);
    }

    // An ABNF string literal matches either case, so the fold here is the
    // production's and not a tolerance this code chose. `unknown` is the one
    // place in this field where that is true: everything else compared below is
    // a character class or an address.
    //
    // cite(RFC 5234 § 2.3): "ABNF strings are case insensitive and the character set for these strings is US-ASCII."
    // cite(RFC 7239 § 6.2): "The "unknown" identifier is used when the identity of the preceding entity is not known, but the proxy server still wants to signal that a forwarding of the request was made."
    if nodename.eq_ignore_ascii_case("unknown") {
        return validate_node_port(port);
    }

    if is_obfuscated(nodename) {
        return validate_node_port(port);
    }

    // Both address productions are RFC 3986's, named as such by §6's ABNF, and
    // both are the standard library's parsers here — including the part of
    // `dec-octet` that is easy to write by hand and wrong: `010` is generated by
    // no alternative of it, and `Ipv4Addr` refuses it too.
    //
    // cite(RFC 3986 § 3.2.2, label: IPv4address grammar): "IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet"
    // cite(RFC 3986 § 3.2.2, label: dec-octet grammar): "dec-octet   = DIGIT                 ; 0-9 / %x31-39 DIGIT         ; 10-99"
    if nodename.parse::<Ipv4Addr>().is_ok() {
        return validate_node_port(port);
    }

    // Nothing generates this nodename. The message names the alternative the
    // value was closest to, because the everyday defect is an identifier that
    // was obfuscated without the underscore that says so.
    if nodename.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Err(NodeDefect::NotIpv4(nodename));
    }
    Err(NodeDefect::NotANode { nodename, form })
}

/// Two or more colons, the first after one to four hexadecimal digits or none:
/// the shape of an IPv6 address, whether or not the parser accepted it.
// cite(RFC 3986 § 3.2.2, label: h16 grammar): "h16         = 1*4HEXDIG                   ; 16 bits of address represented in hexadecimal"
fn is_ipv6_attempt(value: &str) -> bool {
    let Some((first, rest)) = value.split_once(':') else {
        return false;
    };
    rest.contains(':') && first.len() <= 4 && first.chars().all(|c| c.is_ascii_hexdigit())
}

/// The optional `":" node-port` of a node identifier.
///
/// `1*5DIGIT` is the whole of what a numeric port may be here: five digits, no
/// range. The `Forwarded` rule used to measure it with the shared TCP-port
/// reader, which reported `for="192.0.2.1:99999"` — a value the production
/// generates — while the obfuscated form it has no idea about was rejected
/// outright. It also rejected `for=192.0.2.1:0` at the time, which
/// `helpers::authority::port_number` no longer does; the ceiling is still not this
/// production's, so the two answers stay apart for the reason above rather than
/// by how far they happen to differ.
///
// cite(RFC 7239 § 6, label: node-port grammar): "node-port     = port / obfport port          = 1*5DIGIT obfport       = "_" 1*(ALPHA / DIGIT / "." / "_" / "-")"
fn validate_node_port(port: Option<&str>) -> Result<(), NodeDefect<'_>> {
    let Some(port) = port else {
        return Ok(());
    };
    if is_obfuscated(port) {
        return Ok(());
    }
    if !port.is_empty() && port.len() <= 5 && port.chars().all(|c| c.is_ascii_digit()) {
        return Ok(());
    }
    Err(NodeDefect::NodePort(port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_spellings_disagree_about_brackets_and_about_nothing_else() {
        // The one difference §7.4 names, in both directions.
        assert!(validate_node("2001:db8:cafe::17", NodeForm::XForwarded).is_ok());
        assert_eq!(
            validate_node("2001:db8:cafe::17", NodeForm::Forwarded),
            Err(NodeDefect::UnbracketedIpv6("2001:db8:cafe::17"))
        );

        // Everything else is one production, so the two forms agree.
        for form in [NodeForm::Forwarded, NodeForm::XForwarded] {
            assert!(validate_node("192.0.2.43", form).is_ok());
            assert!(validate_node("192.0.2.43:47011", form).is_ok());
            assert!(validate_node("unknown", form).is_ok());
            assert!(validate_node("_gazonk", form).is_ok());
            assert!(validate_node("_gazonk:_hidden", form).is_ok());
            assert!(validate_node("[2001:db8::1]", form).is_ok());
            assert_eq!(
                validate_node("x-foo", form),
                Err(NodeDefect::NotANode {
                    nodename: "x-foo",
                    form
                })
            );
            assert_eq!(
                validate_node("192.0.2.43:999999", form),
                Err(NodeDefect::NodePort("999999"))
            );
        }
    }

    #[test]
    fn the_textual_representation_should_is_asked_of_one_spelling() {
        // Both parse; only the `Forwarded` node is measured against §6.1.
        assert_eq!(
            validate_node("[2001:DB8::1]", NodeForm::Forwarded),
            Err(NodeDefect::TextualRepresentation {
                written: "2001:DB8::1",
                recommended: Representation::recommended(
                    "2001:db8::1".parse().unwrap(),
                    "2001:DB8::1"
                ),
            })
        );
        assert!(validate_node("[2001:DB8::1]", NodeForm::XForwarded).is_ok());
    }

    /// RFC 5952 § 5's mixed notation: recommended where a well-known prefix
    /// says the address embeds an IPv4 address, taken as the sender's choice
    /// wherever it is written, and the hexadecimal part before it still held to
    /// § 4. The NAT64 and /96 rows are RFC 6052 § 2.4's own examples.
    #[rstest::rstest]
    #[case::mapped_mixed("::ffff:192.0.2.1", None)]
    #[case::mapped_hex("::ffff:c000:201", Some("::ffff:192.0.2.1"))]
    #[case::translated_mixed("::ffff:0:192.0.2.1", None)]
    #[case::translated_hex("::ffff:0:c000:201", Some("::ffff:0:192.0.2.1"))]
    #[case::nat64_mixed("64:ff9b::192.0.2.33", None)]
    #[case::nat64_hex("64:ff9b::c000:221", None)]
    #[case::network_specific_mixed("2001:db8:122:344::192.0.2.33", None)]
    #[case::head_uncompressed("0:0:0:0:0:ffff:192.0.2.1", Some("::ffff:192.0.2.1"))]
    #[case::head_uppercase("64:FF9B::192.0.2.33", Some("64:ff9b::192.0.2.33"))]
    #[case::head_without_a_run("1:2:3:4:5:6:192.0.2.1", None)]
    #[case::hex("2001:db8::1", None)]
    #[case::first_run_on_a_tie("2001:db8:0:0:1:0:0:1", Some("2001:db8::1:0:0:1"))]
    #[case::one_zero_field("2001:db8::1:1:1:1:1", Some("2001:db8:0:1:1:1:1:1"))]
    fn mixed_notation_is_recommended_by_a_prefix_or_chosen_by_the_sender(
        #[case] written: &str,
        #[case] recommended: Option<&str>,
    ) {
        let value = format!("[{written}]");
        let found = validate_node(&value, NodeForm::Forwarded);
        match recommended {
            None => assert_eq!(found, Ok(()), "{written}"),
            Some(form) => match found {
                Err(NodeDefect::TextualRepresentation {
                    written: w,
                    recommended: r,
                }) => {
                    assert_eq!((w, r.to_string().as_str()), (written, form));
                }
                other => panic!("{written}: {other:?}"),
            },
        }
    }

    /// One variant, two messages: the catch-all carries the form because the
    /// IPv6 spelling it offers is the one the caller's field accepts.
    #[test]
    fn the_catch_all_names_the_ipv6_form_the_caller_accepts() {
        assert!(validate_node("x-foo", NodeForm::Forwarded)
            .unwrap_err()
            .message()
            .contains("a bracketed IPv6 address"));
        assert!(validate_node("x-foo", NodeForm::XForwarded)
            .unwrap_err()
            .message()
            .contains("neither an IPv4 address, an IPv6 address,"));
    }

    /// The four `nodename` alternatives failing separately, plus the two
    /// defects that are not one of them. `[::1` and `[nope]` were the pair
    /// `is_err()` could not tell apart from each other or from `x-foo`: the
    /// first has no closing bracket, the second has brackets around something
    /// that is not an address, and the third is not trying to be one.
    #[test]
    fn each_alternative_fails_as_itself() {
        for form in [NodeForm::Forwarded, NodeForm::XForwarded] {
            assert_eq!(
                validate_node("[::1", form),
                Err(NodeDefect::UnclosedBrackets("[::1"))
            );
            // The bracket closes and the value goes on. The split looks for the
            // port past the `]` and finds none, which used to read as a literal
            // that never closed -- said of a value carrying its bracket.
            assert_eq!(
                validate_node("[::1]x", form),
                Err(NodeDefect::NotANode {
                    nodename: "[::1]x",
                    form
                })
            );
            assert_eq!(
                validate_node("[nope]", form),
                Err(NodeDefect::NotIpv6("nope"))
            );
            assert_eq!(
                validate_node("010.1.2.3", form),
                Err(NodeDefect::NotIpv4("010.1.2.3"))
            );
            assert_eq!(
                validate_node("192.0.2.43:_", form),
                Err(NodeDefect::NodePort("_"))
            );
        }
    }

    #[test]
    fn a_nodename_ends_at_its_first_colon_outside_brackets() {
        assert_eq!(split_node("192.0.2.43:8080"), ("192.0.2.43", Some("8080")));
        assert_eq!(split_node("[::1]:8080"), ("[::1]", Some("8080")));
        assert_eq!(split_node("[::1]"), ("[::1]", None));
        assert_eq!(split_node("2001:db8::1"), ("2001", Some("db8::1")));
    }

    /// A value no address parse accepted is judged by what it is trying to be
    /// and named whole. Split at the first colon, each of the first four was
    /// judged by the group before it: `''` and `2001` as IPv4 addresses, `1`
    /// likewise, `fe80` as an identifier.
    #[test]
    fn a_value_is_judged_by_what_it_is_trying_to_be() {
        for form in [NodeForm::Forwarded, NodeForm::XForwarded] {
            assert_eq!(
                validate_node(":80", form),
                Err(NodeDefect::NotANode {
                    nodename: ":80",
                    form
                })
            );
            for address in ["2001:db8::zz", "1:2:3:4:5:6:7:8:9", "fe80::1%eth0", "::1x"] {
                assert_eq!(
                    validate_node(address, form),
                    Err(NodeDefect::NotIpv6(address)),
                    "{address}"
                );
            }
            // After an IPv4 address, `unknown` or an obfuscated identifier, the
            // second colon is inside a port that is not one.
            assert_eq!(
                validate_node("192.0.2.1:80:90", form),
                Err(NodeDefect::NodePort("80:90"))
            );
            assert_eq!(
                validate_node("unknown:1:2", form),
                Err(NodeDefect::NodePort("1:2"))
            );
            assert_eq!(
                validate_node("_hidden:_p:x", form),
                Err(NodeDefect::NodePort("_p:x"))
            );
        }
    }

    #[test]
    fn an_obfuscated_identifier_must_begin_with_an_underscore() {
        assert!(is_obfuscated("_gazonk"));
        assert!(!is_obfuscated("gazonk"));
        assert!(!is_obfuscated("_"));
        assert!(!is_obfuscated("_a b"));
    }
}
