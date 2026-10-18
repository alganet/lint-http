// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Host` defects — the HTTP/1.1 half of a requirement written twice.
//!
//! What a `Host` value is made of belongs to [`uri`](crate::violations::uri):
//! `Host = uri-host [ ":" port ]` imports both halves from RFC 3986, so a
//! bracket, a host character and a port digit report the ids an `:authority`
//! reports for the same octets. A second field line is
//! [`field`](crate::violations::field)'s, since `Host` is not a list and § 5.3
//! forbids repeating any field that is not one.
//!
//! **What is here is the pair of requirements HTTP/1.1 states about the field
//! itself, and the reason they are not
//! [`authority`](crate::violations::authority)'s is worth writing down.** A
//! request that names no authority anywhere and one that carries a userinfo
//! subcomponent are the same two mistakes over `Host` and over `:authority`,
//! with the same repairs — and each version states them in its own document:
//! RFC 9110 § 7.2 and RFC 9112 § 3.2 here, RFC 9113 § 8.3.1 and RFC 9114
//! § 4.3.1 there. No sentence is common to all of them.
//!
//! A shared entry could therefore cite nothing, because
//! `every_violation_spec_is_declared_by_its_rule` compares a def's references
//! against *each* declaring rule's and no rule here states another version's
//! section. **So this catalogue pays one id per document to keep every finding
//! its reference** — which is the limit of the `spec` slice rather than a
//! revival of the retired "a def carries one quote" argument: the slice answers
//! a def whose sections one rule states, and these are stated one per rule.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// Host and :authority: the MUST, and the `unless` that lets a pseudo-header
/// satisfy it.
pub const RFC_9110_7_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("7.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-7.2",
    note: "Host and :authority — `Host = uri-host [ \":\" port ]`, the MUST to generate the field, and the `:authority` pseudo-header the MUST excepts",
};

/// Request Target: what an HTTP/1.1 `Host` must carry and what it must leave
/// out.
pub const RFC_9112_3_2: SpecRef = SpecRef {
    spec: "RFC 9112",
    section: Some("3.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2",
    note: "Request Target — a `Host` in every HTTP/1.1 request, a value identical to the target URI's authority *excluding* the userinfo and its `@`, an empty value where the target has no authority, and the 400 a server owes a request with none or with two",
};

defects! {
    /// A request that carries neither a `Host` field nor an `:authority`
    /// pseudo-header.
    ///
    /// **The `unless` is half the sentence and the finding respects it.** § 7.2
    /// requires the field *unless* the request sends that information as an
    /// `:authority`, so a request that used the pseudo-header has done what the
    /// requirement asks — reporting it would measure every HTTP/2 and HTTP/3
    /// request against the half of the sentence that excludes it.
    ///
    /// **And it stands aside where the version's own entry answers.** RFC 9114
    /// § 4.3.1 states the requirement for every HTTP/3 request, and RFC 9113
    /// § 8.5 states an HTTP/2 CONNECT's destination; each has its entry, and
    /// § 7.2 is written for every version. A request drawing one of those drew
    /// this beside it for the same field left out, so on HTTP/3 and on an
    /// HTTP/2 CONNECT the version's entry is the one finding. On HTTP/3 the
    /// same section forbids both fields for a scheme with no mandatory
    /// authority — `file:///etc/hosts` — so asking there was also untrue.
    ///
    /// Separate from
    /// [`AUTHORITY_MISSING`](crate::violations::authority::AUTHORITY_MISSING),
    /// which is the same absence stated by RFC 9114 § 4.3.1 for the version
    /// that has pseudo-headers. The module doc above is the argument.
    ///
    /// `error`: no later part of the exchange supplies the origin, and a
    /// recipient that guesses one is choosing a server the sender never named.
    ///
    // cite(RFC 9110 § 7.2): "A user agent MUST generate a Host header field in a request unless it sends that information as an ":authority" pseudo-header field."
    HOST_MISSING = {
        id: "host_missing",
        title: "A request names its authority in neither Host nor :authority",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_7_2],
        strength: Strength::Must,
    }

    /// A request whose `Host` is not the first field of its header section:
    /// `Accept-Encoding: identity` written ahead of it, as Python's
    /// `http.client` does beneath `urllib`.
    ///
    /// § 7.2 states it beside the requirement to send the field at all, and
    /// gives no reason: the field is what a recipient routes on, and the
    /// convention is that it arrives before anything that depends on it.
    /// Nothing breaks when it does not.
    ///
    /// `_invalid`, for want of a closer ending: the value is fine and its
    /// place is not the one the sentence names. `warn`, from the `SHOULD`,
    /// which binds the user agent that wrote the request.
    ///
    // cite(RFC 9110 § 7.2): "A user agent that sends Host SHOULD send it as the first field in the header section of a request."
    HOST_POSITION_INVALID = {
        id: "host_position_invalid",
        title: "A request sends Host after another field, where it should be the first",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_7_2],
        strength: Strength::Should,
    }

    /// A `Host` field value carrying a userinfo subcomponent and its `@`.
    ///
    /// § 3.2 says the value is the target URI's authority component *excluding*
    /// the userinfo and its delimiter, which makes the `@` the tell: a value
    /// carrying one was copied from a URI without the exclusion being applied.
    ///
    /// **The sentence that names it is this one and not RFC 9110 § 4.2.4's**,
    /// whose MUST NOT is about an `http` or `https` URI reference generated as
    /// a target URI or a field value — and a `Host` value is neither, being a
    /// `uri-host` and a port.
    ///
    /// `error`, with
    /// [`AUTHORITY_USERINFO_FORBIDDEN`](crate::violations::authority::AUTHORITY_USERINFO_FORBIDDEN)
    /// which reports the same octet on the other version's field: the
    /// credential is out and no later message takes it back.
    ///
    // cite(RFC 9112 § 3.2): "If the target URI includes an authority component, then a client MUST send a field value for Host that is identical to that authority component, excluding any userinfo subcomponent and its "@" delimiter (Section 4.2 of [HTTP])."
    HOST_USERINFO_FORBIDDEN = {
        id: "host_userinfo_forbidden",
        title: "A Host field value carries the userinfo subcomponent",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9112_3_2],
        strength: Strength::Must,
    }

    /// An HTTP/1.1 request whose absolute-form target names one authority and
    /// whose `Host` names another.
    ///
    /// **The HTTP/1.1 half of the routing disagreement**, and the pair of
    /// [`AUTHORITY_CONFLICTING`](crate::violations::authority::AUTHORITY_CONFLICTING):
    /// that one is `Host` against `:authority`, which only the later versions
    /// have, and this one is `Host` against the authority an absolute-form
    /// target carries, which is the target URI's (§ 3.3). § 3.2 asks for the two
    /// to be *identical*, excluding the target's userinfo. § 3.2.2 has every
    /// recipient take the target's and ignore the field -- which is why a
    /// recipient that does otherwise, or a component further along that reads
    /// only `Host`, serves the request from a site the client did not name.
    ///
    /// A value that scheme-based normalization makes the target's (a default
    /// port, a case difference) is not reported under this id: nothing is
    /// misrouted by a spelling, and it is
    /// [`HOST_VALUE_CONFLICTING`]'s, at the `warn` the HTTP/3 pair has.
    ///
    /// `error`, the level of its pair and of the MUST it breaks.
    ///
    // cite(RFC 9112 § 3.2): "If the target URI includes an authority component, then a client MUST send a field value for Host that is identical to that authority component, excluding any userinfo subcomponent and its "@" delimiter (Section 4.2 of [HTTP])."
    HOST_CONFLICTING = {
        id: "host_conflicting",
        title: "A Host names another authority than the absolute-form target beside it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9112_3_2],
        strength: Strength::Must,
    }

    /// An absolute-form target and a `Host` that are one authority written two
    /// ways, on an HTTP/1.1 request: `http://example.com:80/` beside
    /// `Host: example.com`, or a case difference in the host.
    ///
    /// **§ 3.2 says "identical", and names no normalization.** The HTTP/3
    /// sentence asks for "the same value" and gets
    /// [`AUTHORITY_VALUE_CONFLICTING`](crate::violations::authority::AUTHORITY_VALUE_CONFLICTING)
    /// for this pair; HTTP/2's is defined over normalized values and gets
    /// nothing. This version's word is the stricter of the two, so the pair is
    /// reported here as it is there.
    ///
    /// **Separate from [`HOST_CONFLICTING`] because nothing is misrouted.**
    /// The two name one origin; only a recipient comparing them as strings, or
    /// a component reading `Host` alone and keying on its spelling, tells them
    /// apart, and an operator who accepts that silences this id and keeps the
    /// other.
    ///
    /// `warn` where its sibling is `error`, and `Unstated`, for the HTTP/3
    /// pair's reasons: the `MUST` is the sibling's, and what is left is a
    /// spelling no recipient is sent elsewhere by.
    ///
    // cite(RFC 9112 § 3.2): "If the target URI includes an authority component, then a client MUST send a field value for Host that is identical to that authority component, excluding any userinfo subcomponent and its "@" delimiter (Section 4.2 of [HTTP])."
    HOST_VALUE_CONFLICTING = {
        id: "host_value_conflicting",
        title: "An absolute-form target and Host are one authority in two spellings",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9112_3_2],
        strength: Strength::Unstated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::violations::authority::{
        AUTHORITY_CONFLICTING, AUTHORITY_MISSING, AUTHORITY_USERINFO_FORBIDDEN,
    };

    /// The three pairs, and the assertion that keeps the split honest: each
    /// version's entry names its own document, which is the whole reason there
    /// are two of each. If a sentence is ever found that states either
    /// requirement for both versions at once, this is the test to revisit.
    #[test]
    fn each_version_names_its_own_document() {
        for (mine, theirs) in [
            (&HOST_MISSING, &AUTHORITY_MISSING),
            (&HOST_USERINFO_FORBIDDEN, &AUTHORITY_USERINFO_FORBIDDEN),
            (&HOST_CONFLICTING, &AUTHORITY_CONFLICTING),
        ] {
            for ours in mine.spec {
                assert!(
                    !theirs.spec.contains(ours),
                    "{} and {} share {}",
                    mine.id,
                    theirs.id,
                    ours.spec
                );
            }
            assert_eq!(mine.default_severity, theirs.default_severity);
        }
    }
}
