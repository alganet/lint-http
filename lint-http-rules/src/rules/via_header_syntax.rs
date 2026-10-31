// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::comment::scan_comment;
use crate::helpers::headers::combined_field_value_octets;
use crate::helpers::shown::describe_octet;
use crate::helpers::token::is_tchar_byte;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::comment::{
    comment_defect, COMMENT_CHARACTER_FORBIDDEN, COMMENT_DELIMITER_MISSING, RFC_9110_5_6_5,
};
use crate::violations::list::{LIST_MEMBER_EMPTY, RFC_9110_5_6_1_1};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::RFC_9110_5_6_4;
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::uri::{RFC_3986_3_2_3, URI_PORT_CHARACTER_FORBIDDEN};
use crate::violations::via::{
    RFC_9110_7_6_3, RFC_9110_B_2, VIA_COMMENT_DUPLICATED, VIA_MEMBER_MALFORMED,
    VIA_RECEIVED_BY_MISSING, VIA_RECEIVED_BY_OBSOLETE,
};
use crate::violations::ViolationDef;

pub struct ViaHeaderSyntax;

/// Every production this field is assembled from, and its assembly beside them.
///
/// `Via = #( received-protocol RWS received-by [ RWS comment ] )` names four
/// things and defines none of them: the `#` list, the two `token`s a
/// `received-protocol` is, the `token` a `pseudonym` is, the `port` RFC 3986
/// writes, and § 5.6.5's comment with the escape inside it. So a `Via` member
/// holding a bad octet answers with the same id an `Upgrade`, a `Server` or a
/// `Content-Type` parameter would.
///
/// What the *member* says about its parts is the four entries after them: a
/// `received-by` that is missing, a second comment where the production permits
/// one, content after a member that has ended, and the bracketed IPv6 literal
/// § B.2 took out of this production when it removed `uri-host` from it. Every
/// one of those is a statement about assembly, no borrowed production has a
/// defect for any of them, and they are the [`via`](crate::violations::via)
/// subject — this rule being their only reader does not make them the rule's,
/// since what an operator configures is a defect in the traffic.
static DECLARED: &[&ViolationDef] = &[
    &LIST_MEMBER_EMPTY,
    &TOKEN_EMPTY,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &URI_PORT_CHARACTER_FORBIDDEN,
    &COMMENT_DELIMITER_MISSING,
    &COMMENT_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &VIA_RECEIVED_BY_MISSING,
    &VIA_MEMBER_MALFORMED,
    &VIA_COMMENT_DUPLICATED,
    &VIA_RECEIVED_BY_OBSOLETE,
];

/// One finding from the reading, and the defect the catalogue names it.
///
/// The shape `expect_header_valid` settled — a judge that is half converted
/// carries an `Option` here — is not this rule's any more: the member's
/// assembly became a subject of its own, so every arm names an entry and the
/// def is a reference.
struct Defect {
    def: &'static ViolationDef,
    message: String,
}

impl Defect {
    /// A defect the catalogue names.
    fn named(def: &'static ViolationDef, message: String) -> Self {
        Self { def, message }
    }

    /// The same defect with its message read from further out — the direction
    /// the field travelled in.
    fn in_context(self, context: impl FnOnce(String) -> String) -> Self {
        Self {
            def: self.def,
            message: context(self.message),
        }
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
///
/// Two of them are not written here: the field's own section and the appendix
/// that retired `uri-host` from `received-by` are what the
/// [`via`](crate::violations::via) entries enforce, so they live beside those
/// entries and are imported back for `specifications()`.
const RFC_9110_7_8: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("7.8"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-7.8",
    note: "`received-protocol` points here for its two halves: `protocol-name = token` \
           and `protocol-version = token`",
};
const RFC_9110_5_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.2",
    note: "Several `Via` lines in one section are one field value, which is why the \
           members are counted after they are joined",
};

impl RuleMeta for ViaHeaderSyntax {
    fn id(&self) -> &'static str {
        "via_header_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Parses the `Via` field of a request and of a response — every field line of one section \
         joined into the single list they are — against RFC 9110 §7.6.3's grammar: \
         `Via = #( received-protocol RWS received-by [ RWS comment ] )`, where `received-protocol` is \
         a `protocol-version` optionally preceded by a `protocol-name` and a slash (§7.8 makes both \
         tokens), `received-by = pseudonym [ \":\" port ]`, and `pseudonym = token`. \
         \n\n\
         Three consequences of that grammar are worth stating before the rule is enabled. \
         **`received-by` is a token, not a host.** RFC 9110 removed `uri-host` from the production \
         (Appendix B.2) on the grounds that a pseudonym encompasses it, so a bracketed IPv6 literal — \
         `Via: 1.1 [2001:db8::1]:8080`, which RFC 7230's grammar admitted — has no spelling here and \
         is reported. **A port is `*DIGIT`** (RFC 3986 §3.2.3): it carries no range, so `:0` and \
         `:99999` are syntax-conforming, and so is a colon with no digits after it. **An empty field \
         value is a list of no members** and is not reported, while an empty member — including one \
         a line writes at its end, since the lines of one section are one list — is RFC 9110 \
         §5.6.1.1's sender MUST NOT. A line holding nothing beside a full one is a list of no \
         members, and the comma §5.2 puts between them is the recipient's. \
         \n\n\
         A member's optional comment is parsed as §5.6.5's `comment`: nested parentheses and \
         backslash escapes are honoured, `obs-text` inside it is permitted, and it must be the last \
         thing in the member and separated from the `received-by` by whitespace. \
         \n\n\
         What the rule does not judge: whether a proxy sent a `Via` at all. §7.6.3's MUST is about \
         each message a proxy *forwards*, and a capture does not record whether the message arrived \
         through an intermediary, so an absent field is not evidence of anything. Neither are the \
         section's requirements about combining members (a sender MUST NOT combine members with \
         different received-protocols, and SHOULD NOT combine members outside one organization) or \
         the firewall SHOULD NOT: a combined member and a member that was always one are the same \
         octets, and no field records the topology the other sentences are about."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_7_6_3,
            RFC_9110_7_8,
            RFC_9110_B_2,
            RFC_9110_5_6_5,
            RFC_9110_5_6_1_1,
            RFC_9110_5_2,
            RFC_3986_3_2_3,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **`Via` is written by the intermediaries on one leg**, and this rule
    /// reads the field as it arrived in each half — so a malformed
    /// `received-by` in the request's `Via` came in with the request and one in
    /// the response's came back with the response.
    ///
    /// A `Via` travels in both directions, and the field's first sentence is
    /// what says so: the chain it records runs toward the server on a request
    /// and back toward the client on a response.
    /// cite(RFC 9110 § 7.6.3): "The "Via" header field indicates the presence of intermediate protocols and recipients between the user agent and the server (on requests) or between the origin server and the client (on responses)"
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("The chain §7.6.3 prints, and the collapsed form it prints beside it"),
                snippet: "GET /index.html HTTP/1.1\nVia: 1.0 fred, 1.1 p.example.net\nVia: 1.0 ricky, 1.1 mertz, 1.0 lucy",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("A named protocol, a port, and a comment naming the software"),
                snippet: "GET /index.html HTTP/1.1\nVia: HTTP/1.1 proxy.example.com:8080 (squid/5.7)",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A member with a received-protocol and no received-by; the slash is what says the token is the protocol"),
                snippet: "GET /index.html HTTP/1.1\nVia: HTTP/1.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "One bare token, which spells a protocol-version and a pseudonym alike, so the grammar cannot say which half is absent",
                ),
                snippet: "GET /index.html HTTP/1.1\nVia: varnish",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("`@` is not a tchar, and both halves of a received-protocol are tokens"),
                snippet: "GET /index.html HTTP/1.1\nVia: HT@P/1.1 proxy.example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A port is digits, however few"),
                snippet: "GET /index.html HTTP/1.1\nVia: 1.1 example.com:port",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("An empty list member, which a sender must not generate"),
                snippet: "GET /index.html HTTP/1.1\nVia: 1.1 example.com, , 1.0 proxy",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "`received-by` is a pseudonym, and RFC 9110 removed the host that admitted brackets",
                ),
                snippet: "GET /index.html HTTP/1.1\nVia: 1.1 [2001:db8::1]:8080",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("`:` is in no `token`, so an IPv6 address is not a pseudonym without its brackets either"),
                snippet: "GET /index.html HTTP/1.1\nVia: 1.1 2001:db8::1",
            },
        ]
    }
}

impl Rule for ViaHeaderSyntax {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One finding per section. Each section carries its own `Via`, written
        // by a different hop, and a defect in one says nothing about the other.
        let report = |party: crate::lint::Party, defect: Defect| {
            ctx.by(party).report_with(defect.def, defect.message)
        };
        let mut out = Vec::new();

        // cite(RFC 9110 § 7.6.3): "A proxy MUST send an appropriate Via header field, as described below, in each message that it forwards."
        out.extend(
            judge(&tx.request.headers, "Request")
                .into_iter()
                .map(|defect| report(crate::lint::Party::Client, defect)),
        );

        // cite(RFC 9110 § 7.6.3): "An HTTP-to-HTTP gateway MUST send an appropriate Via header field in each inbound request message and MAY send a Via header field in forwarded response messages."
        if let Some(resp) = &tx.response {
            out.extend(
                judge(&resp.headers, "Response")
                    .into_iter()
                    .map(|defect| report(crate::lint::Party::Server, defect)),
            );
        }

        out
    }
}

/// Judge one field section's `Via` lines, naming the direction the finding is in.
///
/// The lines are joined before anything is counted, because the members of a
/// list-based field do not belong to the line that happens to carry them — a
/// member written empty at a line boundary is an empty member.
fn judge(headers: &hyper::HeaderMap, side: &str) -> Vec<Defect> {
    let Some(value) = combined_field_value_octets(headers, "via") else {
        return Vec::new();
    };
    once_per_entry(validate_via(&value))
        .into_iter()
        .map(|defect| defect.in_context(|message| format!("{side} Via header: {message}")))
        .collect()
}

/// Each entry once per section: its first member's finding, saying how many
/// later members draw it too. A hop that writes commas inside its own
/// brackets, `cdn5[0,200-0,M]`, splits one entry into a dozen members, and a
/// finding per fragment ('0]', 'M]', '200-0') was fifteen lines about one
/// value, none of them naming the value the fragments came from. The members
/// are still all read; what the section reports is one sentence per defect.
fn once_per_entry(defects: Vec<Defect>) -> Vec<Defect> {
    let mut out: Vec<(Defect, usize)> = Vec::new();
    for defect in defects {
        match out
            .iter_mut()
            .find(|(first, _)| first.def.id == defect.def.id)
        {
            Some((_, later)) => *later += 1,
            None => out.push((defect, 0)),
        }
    }
    out.into_iter()
        .map(|(first, later)| match later {
            0 => first,
            1 => first
                .in_context(|m| format!("{m}, and 1 later member of this field draws the same")),
            n => first
                .in_context(|m| format!("{m}, and {n} later members of this field draw the same")),
        })
        .collect()
}

/// Skip `OWS` -- the optional whitespace a list permits around its commas.
// cite(RFC 9110 § 5.6.3): "OWS = *( SP / HTAB )"
fn skip_ws(v: &[u8], mut i: usize) -> usize {
    while i < v.len() && (v[i] == b' ' || v[i] == b'\t') {
        i += 1;
    }
    i
}

/// Consume the run of `tchar`s starting at `start`, which may be empty; the
/// caller decides whether an empty one is an error, because `token = 1*tchar`
/// appears in this grammar three times and the error differs each time.
fn scan_token(v: &[u8], start: usize) -> usize {
    // cite(RFC 9110 § 5.6.2): "token = 1*tchar tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA"
    let mut i = start;
    while i < v.len() && is_tchar_byte(v[i]) {
        i += 1;
    }
    i
}

/// Whether `b` can end a member: the list's separator, or whitespace that may
/// precede it.
fn ends_a_member(b: u8) -> bool {
    b == b',' || b == b' ' || b == b'\t'
}

/// Where the member starting at `from` ends: just past the comma that closes
/// it, or `None` if it runs to the end of the value.
///
/// Comment-aware, because a comment is the one place in this grammar where a
/// comma is data — `1.1 host (proxy, v2)` is one member, and a resumption that
/// cut at the first comma would read `v2)` as a second one and report a member
/// the sender never wrote. Only reached after a defect, where the parse is
/// already lost; an unterminated comment ends the reading rather than guessing
/// past it.
fn next_member(v: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i < v.len() {
        match v[i] {
            b',' => return Some(i + 1),
            b'(' => i = scan_comment(v, i).ok()?,
            _ => i += 1,
        }
    }
    None
}

/// Validate a whole `Via` field value, naming everything wrong with it.
///
/// **One finding per member.** `Via = #( received-protocol RWS received-by
/// [ RWS comment ] )` is a list whose every element is a hop that wrote itself,
/// and each is malformed on its own terms — so a value naming four proxies of
/// which three are defective is three things for an operator to chase, not one.
/// The reading returned at the first defective member, so a `Via` chain was
/// answered about its first bad hop and the operator met the second only after
/// fixing the first and re-running.
///
/// **The empty member is the exception, and it is the list's defect rather than
/// a member's.** RFC 9110 § 5.6.1.1 forbids a sender to *generate* an empty
/// element, so a value written with gaps in it is one list with gaps; it is
/// stated once however many there are.
///
/// Takes octets rather than a `&str` for the same reason the `product` grammar
/// does: `ctext` admits `obs-text`, so a member may legally carry a comment that
/// is not visible US-ASCII, while the same octet in a `pseudonym` is not a
/// `tchar` and has to be reported *there* -- at the production that excludes it,
/// rather than as a claim about the whole field's encoding.
fn validate_via(value: &[u8]) -> Vec<Defect> {
    // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace."
    let mut v = value;
    while let [b' ' | b'\t', rest @ ..] = v {
        v = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }

    // `Via` is a `#` list with no lower bound, and the expansion of that
    // construct is what says a value carrying no member at all conforms. The
    // sentence below governs the *members*, and a list with none of them
    // violates nothing.
    // cite(RFC 9110 § 7.6.3): "Via = #( received-protocol RWS received-by [ RWS comment ] )"
    // cite(RFC 9110 § 5.6.1.1): "#element => [ 1#element ]"
    let mut out = Vec::new();
    if v.is_empty() {
        return out;
    }

    // Stated once for the whole value, however many gaps it has: the emptiness
    // is the list's, and § 5.6.1.1 is one sentence about how the sender wrote it.
    let mut said_empty = false;
    let mut i = 0usize;
    let mut n = 0usize;
    loop {
        n += 1;
        i = skip_ws(v, i);

        // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
        if i == v.len() || v[i] == b',' {
            if !said_empty {
                said_empty = true;
                out.push(Defect::named(
                    &LIST_MEMBER_EMPTY,
                    format!(
                        "member {n} is empty, and a sender must not generate empty list elements"
                    ),
                ));
            }
            if i == v.len() {
                return out;
            }
            i += 1;
            continue;
        }

        let start = i;
        let commented = match validate_member(v, i, n) {
            Ok((next, commented)) => {
                i = next;
                commented
            }
            Err(defect) => {
                out.push(defect);
                match next_member(v, start) {
                    Some(next) => {
                        i = next;
                        continue;
                    }
                    None => return out,
                }
            }
        };
        i = skip_ws(v, i);

        if i == v.len() {
            return out;
        }
        if v[i] != b',' {
            // `validate_member` stops at the first octet that cannot continue a
            // member, so whatever is here followed a complete one. A `(` can only
            // be a second comment: an unspaced one is not a comment at all and
            // has already been reported against the `received-by` it ran into.
            // That is the one shape here with an entry of its own — a repeated
            // optional group is not the same sender as trailing content, even
            // though the parser is stopped in the same place by both.
            out.push(if v[i] == b'(' {
                Defect::named(
                    &VIA_COMMENT_DUPLICATED,
                    format!(
                        "member {n} '{}' carries more than one comment, and the production permits one",
                        member_as_written(v, start)
                    ),
                )
            } else {
                Defect::named(
                    &VIA_MEMBER_MALFORMED,
                    match commented {
                        // The member and what follows its end, where the
                        // sentence named a position and one octet.
                        true => format!(
                            "member {n} '{}' has '{}' after its comment, where the member ends",
                            member_as_written(v, start),
                            member_as_written(v, i)
                        ),
                        false => format!(
                            "member {n} '{}' has '{}' after its received-by, where the member ends{}",
                            member_as_written(v, start),
                            member_as_written(v, i),
                            trailing_repair(v, start, i)
                        ),
                    },
                )
            });
            match next_member(v, i) {
                Some(next) => {
                    i = next;
                    continue;
                }
                None => return out,
            }
        }
        i += 1;
    }
}

/// The member as the sender wrote it, for the findings that have to name it.
///
/// `n` counts members and a count is not a value: a `Via` naming four proxies
/// draws its finding against one of them, and an operator matching that finding
/// back to a hop needs the hop rather than its ordinal. The member ends at the
/// separator or at the end of the value, which is as much as a member that
/// stopped early has.
/// The repairs for text after a member's `received-by`, by the readings the
/// value allows: a comment written without its parentheses, which RFC 9110
/// § 7.6.3 has a sender use to name the recipient's software, where every
/// character is one a comment holds unescaped; and, where the text holds
/// whitespace and so could be a `received-protocol RWS received-by` of its
/// own, the next member with its comma missing. Empty when neither reading
/// derives.
// cite(RFC 9110 § 7.6.3): "A sender MAY generate comments to identify the software of each recipient, analogous to the User-Agent and Server header fields."
// cite(RFC 9110 § 5.6.5): "ctext          = HTAB / SP / %x21-27 / %x2A-5B / %x5D-7E / obs-text"
fn trailing_repair(v: &[u8], start: usize, rest: usize) -> String {
    let end = v[rest..]
        .iter()
        .position(|&b| b == b',')
        .map_or(v.len(), |p| rest + p);
    let text = &v[rest..end];
    let text = &text[..text.len()
        - text
            .iter()
            .rev()
            .take_while(|b| **b == b' ' || **b == b'\t')
            .count()];
    let ctext =
        |b: u8| matches!(b, b'\t' | b' ' | 0x21..=0x27 | 0x2A..=0x5B | 0x5D..=0x7E | 0x80..);
    let mut out = String::new();
    if text.iter().all(|&b| ctext(b)) {
        let head = String::from_utf8_lossy(&v[start..rest]);
        out.push_str(&format!(
            "; if it identifies the software of that recipient, it is a comment, which goes in \
             parentheses: '{} ({})'",
            crate::helpers::shown::shown_in_finding(crate::helpers::headers::trim_ows(&head)),
            crate::helpers::shown::shown_in_finding(&String::from_utf8_lossy(text))
        ));
    }
    if text.iter().any(|&b| b == b' ' || b == b'\t') {
        out.push_str(if out.is_empty() { "; " } else { ", and " });
        out.push_str("if it opens the next member, a comma goes before it");
    }
    out
}

fn member_as_written(v: &[u8], start: usize) -> String {
    let end = v[start..]
        .iter()
        .position(|&b| b == b',')
        .map_or(v.len(), |p| start + p);
    crate::helpers::shown::shown_in_finding(String::from_utf8_lossy(&v[start..end]).trim())
}

/// The sentence for a member that is one bare token where the production
/// writes two.
///
/// **A `protocol-version` and a `pseudonym` are the same production**, so when
/// the slash that would have proved the first half has not arrived, the member
/// `varnish` derives equally from a `received-protocol` whose `received-by`
/// never came and from a `received-by` whose `received-protocol` never did. A
/// recipient cannot tell them apart and neither can this reader, and the
/// sentence it used to write picked one of the two and stated it: eleven
/// responses spelling `Via: varnish` were told to add a name after the name
/// they had already written, when what they had dropped was the `1.1` before
/// it. What both readings share is that one of the two required halves is
/// absent, and that is all the finding claims now.
///
/// **The slash settles it, and then the older sentence is the true one.** `/`
/// is not a `tchar`, so a token holding one spells a `received-protocol` and
/// nothing else -- `HTTP/1.1` cannot be read as a pseudonym, and the half that
/// is missing after it is named rather than guessed.
// cite(RFC 9110 § 7.8): "protocol-version = token"
// cite(RFC 9110 § 7.6.3): "received-by = pseudonym [ ":" port ] pseudonym = token"
fn one_token_member(v: &[u8], start: usize, n: usize, protocol_is_certain: bool) -> String {
    let written = member_as_written(v, start);
    if protocol_is_certain {
        return format!("member {n} '{written}' has a received-protocol and no received-by");
    }
    format!(
        "member {n} is the single token '{written}', where `received-protocol RWS received-by` \
         requires two, and a bare token spells either of them: so either the received-by after \
         it is missing, or '{written}' is the received-by and the received-protocol before it is"
    )
}

/// The sentence for a member that is one token and a comment, where the
/// production writes two tokens before the comment. The same two readings as
/// [`one_token_member`], for the same reason: `Via: varnish (Varnish/6.0)` has
/// dropped its `1.1`, and `Via: 1.1 (squid)` its recipient.
fn token_and_comment_member(
    v: &[u8],
    start: usize,
    token_end: usize,
    n: usize,
    protocol_is_certain: bool,
) -> String {
    let written = member_as_written(v, start);
    let token =
        crate::helpers::shown::shown_in_finding(&String::from_utf8_lossy(&v[start..token_end]));
    if protocol_is_certain {
        return format!(
            "member {n} '{written}' has a received-protocol and a comment, and no received-by \
             between them"
        );
    }
    format!(
        "member {n} '{written}' is the token '{token}' and a comment, where \
         `received-protocol RWS received-by` writes two tokens before the comment, and a bare \
         token spells either of them: so either the received-by after it is missing, or \
         '{token}' is the received-by and the received-protocol before it is"
    )
}

/// Validate one list member, returning the offset just past it and whether the
/// optional comment was there.
///
/// The three parts are consumed in the order the production writes them, so the
/// octet that stops each one is reported against the part it interrupted rather
/// than against the member as a whole -- including the caller's report of what
/// follows the member, which is why it is told whether a comment was taken.
// cite(RFC 9110 § 7.6.3): "Via = #( received-protocol RWS received-by [ RWS comment ] )"
fn validate_member(v: &[u8], start: usize, n: usize) -> Result<(usize, bool), Defect> {
    // Quoted in every sentence about the member's own parts, so a finding
    // names the value it is about and not only a position and an octet.
    let member = member_as_written(v, start);
    // A `received-protocol` is a `protocol-version` that a `protocol-name` and a
    // slash may precede, so the first token is the version until a slash proves
    // it was the name. Both halves are tokens; §7.8 is where the field's own
    // section sends the reader for them.
    // cite(RFC 9110 § 7.6.3): "received-protocol = [ protocol-name "/" ] protocol-version"
    // cite(RFC 9110 § 7.8): "protocol-name = token"
    // cite(RFC 9110 § 7.8): "protocol-version = token"
    // cite(RFC 9110 § 7.6.3): "For brevity, the protocol-name is omitted when the received protocol is HTTP."
    //
    // **What stops a token before its first octet decides whether one was
    // written.** A comment's `(` and the protocol's `/` are the member's own
    // structure, so with nothing before them the token is absent. Any other
    // octet no `tchar` admits is the first the sender wrote of the token, and
    // one position later the same octet is read as the token's character --
    // so it is that at the first position too. The three token starts below
    // ask the same question with their own structure.
    let mut i = scan_token(v, start);
    if i == start {
        let b = v[start];
        if b != b'(' && b != b'/' {
            return Err(Defect::named(
                token_character(b as char),
                format!(
                    "member {n} '{member}' has a received-protocol containing {}",
                    describe_octet(b)
                ),
            ));
        }
        return Err(Defect::named(
            &TOKEN_EMPTY,
            format!(
                "member {n} '{member}' does not begin with a received-protocol, but with {}",
                describe_octet(b)
            ),
        ));
    }
    let mut half = "received-protocol";
    // Whether the slash has proved which half this token is. Without it a
    // `protocol-version` and a `pseudonym` are the same production, so a member
    // that is one bare token does not say which of the two the sender wrote.
    let mut protocol_is_certain = false;
    if i < v.len() && v[i] == b'/' {
        let version = scan_token(v, i + 1);
        if version == i + 1 {
            // After the slash the member's structure is the `RWS` before the
            // received-by, the list's comma and a comment; any other octet is
            // the version's own.
            return Err(match v.get(version) {
                Some(&b) if !matches!(b, b' ' | b'\t' | b',' | b'(') => Defect::named(
                    token_character(b as char),
                    format!(
                        "member {n} '{member}' has a protocol version containing {}",
                        describe_octet(b)
                    ),
                ),
                None => Defect::named(
                    &TOKEN_EMPTY,
                    format!("member {n} '{member}' ends with the slash of its received-protocol"),
                ),
                Some(&b) => Defect::named(
                    &TOKEN_EMPTY,
                    format!(
                        "member {n} '{member}' has an empty protocol version, with {} after the slash",
                        describe_octet(b)
                    ),
                ),
            });
        }
        i = version;
        half = "protocol version";
        protocol_is_certain = true;
    }

    // The whitespace between the two halves is required, so the octet sitting
    // here is either a missing `received-by` or the character that stopped the
    // protocol version.
    // cite(RFC 9110 § 5.6.3): "The RWS rule is used when at least one linear whitespace octet is required to separate field tokens."
    // cite(RFC 9110 § 5.6.3): "RWS = 1*( SP / HTAB )"
    match v.get(i) {
        None | Some(&b',') => {
            return Err(Defect::named(
                &VIA_RECEIVED_BY_MISSING,
                one_token_member(v, start, n, protocol_is_certain),
            ))
        }
        Some(&b) if b != b' ' && b != b'\t' => {
            return Err(Defect::named(
                token_character(b as char),
                format!(
                    "member {n} '{member}' has a {half} containing {}",
                    describe_octet(b)
                ),
            ))
        }
        _ => {}
    }
    let protocol_end = i;
    i = skip_ws(v, i);

    // `received-by = pseudonym [ ":" port ]`, and the pseudonym is a bare token:
    // RFC 9110 took `uri-host` back out of this production, so the host forms it
    // used to admit are here only inasmuch as a token spells them. A dotted name
    // and an IPv4 literal do; a bracketed IPv6 literal does not, and the
    // brackets are the octets that say so.
    // cite(RFC 9110 § 7.6.3): "received-by = pseudonym [ ":" port ] pseudonym = token"
    // cite(RFC 9110 § B.2): "For simplicity, we have removed uri-host from the received-by production because it can be encompassed by the existing grammar for pseudonym."
    // cite(RFC 9110 § 7.6.3): "The received-by portion is normally the host and optional port number of a recipient server or client that subsequently forwarded the message."
    // cite(RFC 9110 § 7.6.3): "However, if the real host is considered to be sensitive information, a sender MAY replace it with a pseudonym."
    //
    // **An IPv6 address is asked for before the token is scanned**, because
    // the scan stops at its first colon and leaves the rest to the port:
    // `2001:db8::1` reads as a pseudonym `2001` and a port holding 'd'. With
    // no brackets nothing marks where an address ends, and with them it is
    // the `uri-host` this production no longer admits, so an IPv6 address
    // is in neither form a pseudonym -- what the sender writes is a name.
    // cite(RFC 3986 § 3.2.2): "A host identified by an Internet Protocol literal address, version 6 [RFC3513] or later, is distinguished by enclosing the IP literal within square brackets ("[" and "]")."
    let run_end = v[i..]
        .iter()
        .position(|&b| ends_a_member(b))
        .map_or(v.len(), |p| i + p);
    let run = String::from_utf8_lossy(&v[i..run_end]);
    //
    // One written as an address and not parsing as one is the same finding:
    // what is wrong for the pseudonym is the colon, and the split would read
    // `2001:db8::zz` as the pseudonym `2001` and a port holding a 'd'.
    if run.parse::<std::net::Ipv6Addr>().is_ok()
        || crate::helpers::ipv6::looks_like_unbracketed_ipv6_with_port(&run)
        || crate::helpers::ipv6::looks_like_unbracketed_ipv6(&run)
    {
        return Err(Defect::named(
            &TOKEN_CHARACTER_FORBIDDEN,
            format!(
                "member {n} '{member}' has a received-by '{}' written as an IPv6 address; a pseudonym is a \
                 token and ':' is in no token, and the bracketed form is the uri-host RFC 9110 \
                 removed from this production, so the address is written here as a name",
                crate::helpers::shown::shown_in_finding(&run)
            ),
        ));
    }
    let pseudonym = scan_token(v, i);
    if pseudonym == i {
        return Err(match v.get(i) {
            // The whitespace just skipped was not the production's `RWS` after
            // all: nothing follows it but the list's comma, so it is the `OWS`
            // § 5.6.1.1 puts before a separator and the member is the one token
            // before it -- the same case the protocol arm above answers.
            // cite(RFC 9110 § 5.6.1.1): "1#element => element *( OWS "," OWS element )"
            None | Some(&b',') => Defect::named(
                &VIA_RECEIVED_BY_MISSING,
                one_token_member(v, start, n, protocol_is_certain),
            ),
            // The brackets are § B.2's statement rather than the token's: the
            // production used to admit a `uri-host` and does not, so what is
            // wrong is which production the sender wrote, not which octet.
            // A comment straight after the first token. The comment's own
            // delimiter says what it is, so this is not a token that came out
            // empty: the member is one token and a comment, and one of the two
            // required tokens is absent -- which one, the slash says or nothing
            // does, as for a member that is one bare token.
            // cite(RFC 9110 § 7.6.3): "Via = #( received-protocol RWS received-by [ RWS comment ] )"
            Some(&b'(') => Defect::named(
                &VIA_RECEIVED_BY_MISSING,
                token_and_comment_member(v, start, protocol_end, n, protocol_is_certain),
            ),
            Some(&b'[') => Defect::named(
                &VIA_RECEIVED_BY_OBSOLETE,
                format!(
                    "member {n} '{member}' spells its received-by as a bracketed IPv6 literal, which is not \
                     a pseudonym; RFC 9110 removed uri-host from this production, so \"[\" cannot \
                     appear in a received-by"
                ),
            ),
            // The port's colon with no pseudonym before it: the pseudonym was
            // never written.
            Some(&b':') => Defect::named(
                &TOKEN_EMPTY,
                format!("member {n} '{member}' has a received-by beginning with ':'"),
            ),
            // Any other octet is the pseudonym's first, as it would be its
            // second.
            Some(&b) => Defect::named(
                token_character(b as char),
                format!(
                    "member {n} '{member}' has a received-by containing {}",
                    describe_octet(b)
                ),
            ),
        });
    }
    i = pseudonym;

    // The port is whatever digits follow the colon, including none of them: the
    // production it resolves to has no lower bound and no range, so a rule that
    // reads it as a TCP port number invents both.
    // cite(RFC 9110 § 4.1): "port = <port, see [URI], Section 3.2.3>"
    // cite(RFC 3986 § 3.2.3): "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (":") character."
    if i < v.len() && v[i] == b':' {
        i += 1;
        while i < v.len() && v[i].is_ascii_digit() {
            i += 1;
        }
        if let Some(&b) = v.get(i) {
            if !ends_a_member(b) {
                return Err(Defect::named(
                    &URI_PORT_CHARACTER_FORBIDDEN,
                    format!(
                        "member {n} '{member}' has a port containing {}",
                        describe_octet(b)
                    ),
                ));
            }
        }
    } else if let Some(&b) = v.get(i) {
        if !ends_a_member(b) {
            return Err(Defect::named(
                token_character(b as char),
                format!(
                    "member {n} '{member}' has a received-by containing {}",
                    describe_octet(b)
                ),
            ));
        }
    }

    // The comment is optional and, when present, is separated from the
    // `received-by` by whitespace -- so `fred(squid)` is not a member with a
    // comment, it is a pseudonym holding two octets no token admits, which the
    // check above has already reported.
    // cite(RFC 9110 § 7.6.3): "A sender MAY generate comments to identify the software of each recipient, analogous to the User-Agent and Server header fields."
    // cite(RFC 9110 § 7.6.3): "However, comments in Via are optional, and a recipient MAY remove them prior to forwarding the message."
    let after_ws = skip_ws(v, i);
    if after_ws > i && v.get(after_ws) == Some(&b'(') {
        return Ok((
            scan_comment(v, after_ws).map_err(|e| {
                Defect::named(
                    comment_defect(e),
                    format!("member {n} '{member}': {}", e.message()),
                )
            })?,
            true,
        ));
    }

    Ok((i, false))
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ViaHeaderSyntax;

#[cfg(test)]
mod tests {
    use super::*;

    /// Two `Via` defects driven through the rule rather than `validate_via`:
    /// text after a member's received-by, and a second comment.
    #[rstest::rstest]
    #[case(b"1.1 exa mple", "via_member_malformed")]
    #[case(b"1.1 fred (a) (b)", "via_comment_duplicated")]
    fn each_via_defect_is_reported_by_the_rule(#[case] value: &[u8], #[case] id: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("via", value)]);
        let found = crate::test_helpers::run_rule_all(
            &ViaHeaderSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["via_header_syntax"]),
        );
        let drawn: Vec<&str> = found.iter().map(|v| v.violation.as_ref()).collect();
        assert!(
            drawn.contains(&id),
            "{:?} drew {drawn:?}, not {id}",
            String::from_utf8_lossy(value)
        );
    }

    /// The old shape of [`validate_via`], for the cases below that each state
    /// one defect or none. A value with several defective members is not one of
    /// them, and is asserted against the vector by
    /// `a_chain_of_defective_hops_is_answered_about_each_of_them`.
    /// **A chain of four proxies, three of them defective, is three findings.**
    /// The reading returned at the first bad hop, so an operator fixing it and
    /// re-running met the second — and the report said nothing about hops the
    /// value named in plain sight. 44% of the `Via` field lines in a sample of
    /// real traffic carry more than one member, so a chain is the ordinary case
    /// rather than the corner.
    #[test]
    fn a_chain_of_defective_hops_is_answered_about_each_of_them() {
        let found = validate_via(b"1.1, HT@P/1.1 b, 1.1 [2001:db8::1], 1.1 good");
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec![
                "via_received_by_missing",
                "token_character_forbidden",
                "via_received_by_obsolete"
            ],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    /// A comma inside a comment is data, and the resumption after a defective
    /// member has to know it: cutting at the first comma would invent a member
    /// out of the comment's tail and report the sender for it.
    #[test]
    fn a_comma_inside_a_defective_members_comment_does_not_start_a_member() {
        let found = validate_via(b"1.1 fred (a, b) trailing, HT@P/1.1 lucy");
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec!["via_member_malformed", "token_character_forbidden"],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    /// The empty member is the list's defect and not a member's, so a value
    /// written with three gaps states it once — while the members' own defects
    /// beside them are still counted per member.
    #[test]
    fn a_list_written_with_gaps_states_its_emptiness_once() {
        let found = validate_via(b"1.1 a, , , HT@P/1.1 b");
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec!["list_member_empty", "token_character_forbidden"],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    fn one_judged(headers: &hyper::HeaderMap, side: &str) -> Option<Defect> {
        let mut found = judge(headers, side);
        assert!(found.len() <= 1, "{} findings", found.len());
        found.pop()
    }

    fn one_defect(value: &[u8]) -> Result<(), Defect> {
        let mut found = validate_via(value);
        assert!(
            found.len() <= 1,
            "this reader is for values stating one defect; got {:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
        match found.pop() {
            Some(defect) => Err(defect),
            None => Ok(()),
        }
    }
    use rstest::rstest;

    fn headers(pairs: &[(&str, &str)]) -> hyper::HeaderMap {
        crate::test_helpers::make_headers_from_pairs(pairs)
    }

    #[rstest]
    // The three field values RFC 9110 §7.6.3 prints.
    #[case("1.0 fred, 1.1 p.example.net")]
    #[case("1.0 ricky, 1.1 ethel, 1.1 fred, 1.0 lucy")]
    #[case("1.0 ricky, 1.1 mertz, 1.0 lucy")]
    #[case("1.1 example.com")]
    #[case("HTTP/1.1 example.com")]
    #[case("HTTP/1.1 example.com, 1.0 proxy.example.com:8080")]
    #[case("1.1 example.com (cached)")]
    #[case("1.1 example.com\t(cached)")]
    // A comment is `comment`, so it nests and it escapes.
    #[case("1.1 fred (outer (inner) still-outer)")]
    #[case("1.1 fred (escaped \\) paren)")]
    // `port = *DIGIT`: no range, and no digits is a port.
    #[case("1.1 example.com:0")]
    #[case("1.1 example.com:99999")]
    #[case("1.1 example.com:")]
    // `#element => [ 1#element ]` -- a value with no member is a list of none.
    #[case("")]
    #[case("   ")]
    // OWS is permitted on both sides of the separator.
    #[case("1.1 a ,\t1.0 b")]
    fn accepts_conforming_values(#[case] v: &str) {
        assert!(one_defect(v.as_bytes()).is_ok(), "{v}");
    }

    #[rstest]
    // A bare `1.1` reads to a person as a version and to the grammar as either
    // half, so the sentence stops short of the reading a person would take;
    // `HTTP/1.1` carries the slash that settles it and keeps the older one.
    #[case("1.1", "member 1 is the single token '1.1'")]
    #[case("1.1 ", "member 1 is the single token '1.1'")]
    #[case("1.1, 1.0 fred", "member 1 is the single token '1.1'")]
    #[case("1.1 , 1.0 fred", "member 1 is the single token '1.1'")]
    #[case(
        "HTTP/1.1",
        "member 1 'HTTP/1.1' has a received-protocol and no received-by"
    )]
    #[case(
        "HTTP/1.1 , 1.0 fred",
        "member 1 'HTTP/1.1' has a received-protocol and no received-by"
    )]
    #[case(",", "member 1 is empty")]
    #[case("1.1 a, , 1.0 b", "member 2 is empty")]
    #[case("1.1 a,", "member 2 is empty")]
    #[case(", 1.1 a", "member 1 is empty")]
    #[case(
        "HT@P/1.1 example.com",
        "member 1 'HT@P/1.1 example.com' has a received-protocol containing '@'"
    )]
    #[case(
        "HTTP/1@1 example.com",
        "member 1 'HTTP/1@1 example.com' has a protocol version containing '@'"
    )]
    #[case(
        "HTTP/ example.com",
        "member 1 'HTTP/ example.com' has an empty protocol version, with ' ' after the slash"
    )]
    #[case(
        "HTTP/",
        "member 1 'HTTP/' ends with the slash of its received-protocol"
    )]
    #[case(
        "1.1 example.com:port",
        "member 1 '1.1 example.com:port' has a port containing 'p'"
    )]
    #[case(
        "1.1 example.com:80:90",
        "member 1 '1.1 example.com:80:90' has a port containing ':'"
    )]
    #[case(
        "1.1 ex@mple",
        "member 1 '1.1 ex@mple' has a received-by containing '@'"
    )]
    #[case(
        "1.1 2001:db8::1",
        "member 1 '1.1 2001:db8::1' has a received-by '2001:db8::1' written as an IPv6 address"
    )]
    #[case(
        "1.1 2001:db8::1:8080 (squid)",
        "member 1 '1.1 2001:db8::1:8080 (squid)' has a received-by '2001:db8::1:8080' written as an IPv6 address"
    )]
    // Written as an address and not one: it was a pseudonym `2001` with a
    // port holding a 'd'.
    #[case(
        "1.1 2001:db8::zz:80",
        "member 1 '1.1 2001:db8::zz:80' has a received-by '2001:db8::zz:80' written as an IPv6 address"
    )]
    #[case(
        "1.1 exa mple",
        "member 1 '1.1 exa mple' has 'mple' after its received-by, where the member ends; if it \
         identifies the software of that recipient, it is a comment, which goes in parentheses: \
         '1.1 exa (mple)'"
    )]
    #[case(
        "1.1 ID-7203207600205735 uproxy-2",
        "member 1 '1.1 ID-7203207600205735 uproxy-2' has 'uproxy-2' after its received-by, where \
         the member ends; if it identifies the software of that recipient, it is a comment, which \
         goes in parentheses: '1.1 ID-7203207600205735 (uproxy-2)'"
    )]
    // Text that could be a member of its own is offered the comma too.
    #[case(
        "1.1 a 1.0 b",
        "member 1 '1.1 a 1.0 b' has '1.0 b' after its received-by, where the member ends; if it \
         identifies the software of that recipient, it is a comment, which goes in parentheses: \
         '1.1 a (1.0 b)', and if it opens the next member, a comma goes before it"
    )]
    // A ')' is no ctext, so only the comma is offered.
    #[case(
        "1.1 a 1.0 b)",
        "member 1 '1.1 a 1.0 b)' has '1.0 b)' after its received-by, where the member ends; if it \
         opens the next member, a comma goes before it"
    )]
    #[case(
        "1.1 fred (a) (b)",
        "member 1 '1.1 fred (a) (b)' carries more than one comment, and the production permits one"
    )]
    #[case(
        "1.1 fred (a) x",
        "member 1 '1.1 fred (a) x' has 'x' after its comment, where the member ends"
    )]
    #[case(
        "1.1 fred (unterminated",
        "member 1 '1.1 fred (unterminated': unterminated parenthesized comment"
    )]
    #[case(
        "(cached) 1.1 fred",
        "member 1 '(cached) 1.1 fred' does not begin with a received-protocol, but with '('"
    )]
    fn reports_non_conforming_values(#[case] v: &str, #[case] expected: &str) {
        let err = one_defect(v.as_bytes()).expect_err(v).message;
        assert!(err.contains(expected), "{v}: got {err}");
    }

    /// Each of a member's three token starts, written with an octet no `tchar`
    /// admits and the token after it: the octet is the token's character, as
    /// it is one position later. What ends a token before any of it is written
    /// -- a comment, the protocol's slash, whitespace or a comma after the
    /// slash, the port's colon -- is the token's absence, and stays one.
    #[rstest]
    #[case(
        "{1.1 proxy",
        "token_character_forbidden",
        "received-protocol containing '{'"
    )]
    #[case(
        "1.1 a, @1.0 b",
        "token_character_forbidden",
        "member 2 '@1.0 b' has a received-protocol containing '@'"
    )]
    #[case(
        "HTTP/{1.1 proxy",
        "token_character_forbidden",
        "protocol version containing '{'"
    )]
    #[case(
        "1.1 {proxy",
        "token_character_forbidden",
        "received-by containing '{'"
    )]
    #[case(
        "(cached) 1.1 fred",
        "token_empty",
        "does not begin with a received-protocol, but with '('"
    )]
    #[case(
        "/1.1 fred",
        "token_empty",
        "does not begin with a received-protocol, but with '/'"
    )]
    #[case(
        "HTTP/ 1.1 fred",
        "token_empty",
        "empty protocol version, with ' ' after the slash"
    )]
    #[case(
        "HTTP/(x) fred",
        "token_empty",
        "empty protocol version, with '(' after the slash"
    )]
    #[case("1.1 :80", "token_empty", "received-by beginning with ':'")]
    fn an_octet_where_a_token_begins_is_the_tokens(
        #[case] v: &str,
        #[case] id: &str,
        #[case] expected: &str,
    ) {
        let err = one_defect(v.as_bytes()).expect_err(v);
        assert_eq!(err.def.id, id, "{v}: {}", err.message);
        assert!(err.message.contains(expected), "{v}: got {}", err.message);
    }

    /// A hop writing commas inside its brackets splits one entry into many
    /// members, and the section reports each defect once, counting the rest.
    #[test]
    fn a_defect_drawn_by_many_members_is_reported_once_with_the_count() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            "via",
            hyper::header::HeaderValue::from_static(
                "ens-cache5.br9[0,200-0,M], ens-cache9.br9[1,200-0,H]",
            ),
        );
        let found = judge(&headers, "Response");
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        let mut unique = ids.clone();
        unique.dedup();
        assert_eq!(
            ids,
            unique,
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
        let token = found
            .iter()
            .find(|d| d.def.id == "token_character_forbidden")
            .expect("the bracket");
        assert_eq!(
            token.message,
            "Response Via header: member 1 'ens-cache5.br9[0' has a received-protocol containing '[', and 3 later members of this field draw the same"
        );
    }

    /// RFC 9110 took `uri-host` out of `received-by`, so the one host spelling a
    /// token cannot hold is the one that lost its place in the grammar. The
    /// finding says which production is missing, not merely which octet.
    #[test]
    fn a_bracketed_ipv6_literal_is_not_a_pseudonym() {
        for v in ["1.1 [::1]", "1.1 [2001:db8::1]:8080"] {
            let err = one_defect(v.as_bytes()).expect_err(v).message;
            assert!(
                err.contains("removed uri-host from this production"),
                "{v}: got {err}"
            );
        }
    }

    /// `ctext` admits `obs-text`, so a comment may legally hold an octet outside
    /// US-ASCII -- and the same octet in a `pseudonym` is not a `tchar` and is
    /// reported there, rather than the whole field being called unreadable.
    #[test]
    fn obs_text_is_a_comment_only_licence() {
        let mut inside = b"1.1 fred (U".to_vec();
        inside.push(0xdc);
        inside.extend_from_slice(b"nix)");
        assert!(one_defect(&inside).is_ok());

        let mut outside = b"1.1 fr".to_vec();
        outside.push(0xdc);
        outside.extend_from_slice(b"ed");
        assert!(one_defect(&outside)
            .expect_err("obs-text is not a tchar")
            .message
            .contains("received-by containing 0xDC"));
    }

    /// A comma inside a comment is text. A splitter that counts parentheses
    /// without reading `quoted-pair` disagrees, and cuts this value in two.
    #[test]
    fn a_comma_inside_a_comment_is_not_a_separator() {
        assert!(one_defect(b"1.1 fred (a\\), b), 1.0 lucy").is_ok());
    }

    /// Every production this field is made of, answering with the id it
    /// answers with everywhere else: the list's empty member, both `token`s of
    /// the `received-protocol`, the `pseudonym`, RFC 3986's port, and the
    /// comment. The last four rows are the member's own
    /// assembly, which no borrowed production has a defect for and which the
    /// `via` subject holds.
    #[rstest]
    #[case("1.1 fred, , 1.0 lucy", "list_member_empty")]
    #[case("1.1 fr@ed", "token_character_forbidden")]
    #[case("1.1@ fred", "token_character_forbidden")]
    #[case("(cached) 1.1 fred", "token_empty")]
    #[case("1.1/ fred", "token_empty")]
    #[case("1.1 fred:80x", "uri_port_character_forbidden")]
    #[case("1.1 fred (unterminated", "comment_delimiter_missing")]
    // Ending mid-escape leaves the comment open: the `)` is what is missing.
    #[case("1.1 fred (a\\", "comment_delimiter_missing")]
    #[case("1.1 [::1]", "via_received_by_obsolete")]
    #[case("1.1 ::1", "token_character_forbidden")]
    #[case("1.1", "via_received_by_missing")]
    #[case("1.1 fred (a) (b)", "via_comment_duplicated")]
    #[case("1.1 exa mple", "via_member_malformed")]
    // A comment where the received-by belongs is the member's missing part,
    // not an empty token: the parenthesis says what follows it.
    #[case("1.1 (squid)", "via_received_by_missing")]
    #[case("HTTP/1.1 (squid), 1.0 fred", "via_received_by_missing")]
    #[case("varnish (Varnish/6.0)", "via_received_by_missing")]
    fn a_via_member_borrows_every_production_it_is_made_of(#[case] value: &str, #[case] id: &str) {
        let defect = one_judged(&headers(&[("via", value)]), "Request").expect("a finding");
        assert_eq!(defect.def.id, id, "{value}");
    }

    /// A token and a comment carry the ambiguity a bare token does, and the
    /// sentence names the half only where the slash has proved the protocol.
    #[rstest]
    #[case(
        "HTTP/1.1 (squid)",
        "has a received-protocol and a comment, and no received-by between them"
    )]
    #[case(
        "varnish (Varnish/6.0)",
        "is the token 'varnish' and a comment, where `received-protocol RWS received-by` writes two"
    )]
    fn a_comment_after_one_token_names_the_half_only_when_it_is_known(
        #[case] value: &str,
        #[case] said: &str,
    ) {
        let defect = one_judged(&headers(&[("via", value)]), "Request").expect("a finding");
        assert!(defect.message.contains(said), "{value}: {}", defect.message);
    }

    /// The four sites that ask whether a member has a recipient after its
    /// protocol are one defect: the value stops, or the list's comma arrives,
    /// with or without the `RWS` that would have introduced the `received-by`.
    #[rstest]
    #[case("1.1")]
    #[case("1.1 ")]
    #[case("1.1, 1.0 fred")]
    #[case("1.1 , 1.0 fred")]
    fn every_way_of_stopping_after_the_protocol_is_one_entry(#[case] value: &str) {
        let defect = one_judged(&headers(&[("via", value)]), "Request").expect("a finding");
        assert_eq!(defect.def.id, "via_received_by_missing", "{value}");
    }

    /// A member of one bare token is not told which of its two halves is
    /// absent, because the grammar does not say. `protocol-version = token`
    /// and `pseudonym = token`, so `varnish` derives from both readings, and
    /// eleven responses spelling exactly that were told to add a recipient
    /// after the recipient they had written.
    ///
    /// The `1.1 , ` spelling is here because it looks like the other case and
    /// is not: the whitespace before the comma is the list's `OWS`, not the
    /// production's `RWS`, so that member is one bare token too.
    #[rstest]
    #[case("varnish")]
    #[case("1.1")]
    #[case("1.1 ")]
    #[case("varnish, 1.0 fred")]
    #[case("1.1 , 1.0 fred")]
    fn one_bare_token_does_not_say_which_half_it_is(#[case] value: &str) {
        let defect = one_judged(&headers(&[("via", value)]), "Request").expect("a finding");
        assert_eq!(defect.def.id, "via_received_by_missing", "{value}");
        let m = &defect.message;
        assert!(
            m.contains("single token"),
            "the shared claim, not one reading of it: {m}"
        );
        assert!(
            !m.contains("has a received-protocol and no received-by"),
            "the reading the grammar does not license: {m}"
        );
        // Both repairs, so the operator recognises the one they meant.
        assert!(m.contains("received-by after"), "{m}");
        assert!(m.contains("received-protocol before"), "{m}");
    }

    /// And the slash is what takes the ambiguity away: `/` is not a `tchar`, so
    /// a token holding one is a `received-protocol` and cannot be a pseudonym.
    /// There the narrower sentence is true and is the one written.
    #[rstest]
    #[case("HTTP/1.1")]
    #[case("HTTP/1.1, 1.0 fred")]
    #[case("HTTP/1.1 , 1.0 fred")]
    fn a_slash_names_the_half_that_is_missing(#[case] value: &str) {
        let defect = one_judged(&headers(&[("via", value)]), "Request").expect("a finding");
        assert_eq!(defect.def.id, "via_received_by_missing", "{value}");
        assert!(
            defect
                .message
                .contains("has a received-protocol and no received-by"),
            "{value}: {}",
            defect.message
        );
    }

    /// The lines of one field section are one list, so a member a line wrote
    /// empty at its end is an empty member of it.
    #[test]
    fn an_empty_member_at_a_line_boundary_is_found() {
        let hm = headers(&[("via", "1.1 fred,"), ("via", "1.1 wilma")]);
        let defect = one_judged(&hm, "Request").expect("an empty member");
        assert_eq!(defect.def.id, "list_member_empty");
        let err = defect.message;
        assert!(err.contains("member 2 is empty"), "got {err}");
    }

    /// A line holding nothing beside one holding a member is a list of no
    /// members beside a list of one, and the comma § 5.2 puts between them is
    /// the recipient's.
    #[test]
    fn an_empty_line_beside_a_member_is_no_empty_member() {
        let hm = headers(&[("via", "1.1 fred"), ("via", "")]);
        assert!(one_judged(&hm, "Request").is_none());
    }

    /// The same emptiness one line down is a list of no members, which is what
    /// `#element` permits.
    #[test]
    fn a_single_empty_line_is_a_list_of_no_members() {
        assert!(one_judged(&headers(&[("via", "")]), "Request").is_none());
    }

    /// A second field line carries the second hop at least as often as the first
    /// line is extended, so the rule that reads `headers.get()` sees one hop of
    /// a chain and calls the message judged.
    #[test]
    fn every_field_line_is_read() {
        let hm = headers(&[("via", "1.1 fred"), ("via", "1.0 [::1]")]);
        let err = one_judged(&hm, "Request")
            .expect("the second line is measured too")
            .message;
        assert!(err.contains("member 2"), "got {err}");
    }

    #[test]
    fn a_value_outside_us_ascii_does_not_hide_the_field() {
        use hyper::header::HeaderValue;
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "via",
            HeaderValue::from_bytes(b"1.1 fr\xffed").expect("a field value hyper accepts"),
        );
        let err = one_judged(&hm, "Request")
            .expect("the octet is reported where it sits")
            .message;
        assert!(err.contains("received-by containing 0xFF"), "got {err}");
    }

    #[test]
    fn the_finding_names_the_direction_it_is_in() -> anyhow::Result<()> {
        let rule = ViaHeaderSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let history = crate::transaction_history::TransactionHistory::empty();

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = headers(&[("via", "1.1 example.com")]);
        assert!(crate::test_helpers::run_rule(&rule, &tx, &history, &cfg).is_none());

        tx.request.headers = headers(&[("via", "1.1")]);
        let v = crate::test_helpers::run_rule(&rule, &tx, &history, &cfg)
            .expect("the request field is judged");
        assert!(v.message.starts_with("Request Via header:"), "{v:?}");

        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[("via", "1.1")]);
        let v = crate::test_helpers::run_rule(&rule, &tx, &history, &cfg)
            .expect("the response field is judged");
        assert!(v.message.starts_with("Response Via header:"), "{v:?}");
        Ok(())
    }

    #[test]
    fn needs_no_response() {
        let rule = ViaHeaderSyntax;
        assert!(!rule.needs_response());
    }

    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;

        let mut saw_a_finding = false;
        for ex in ViaHeaderSyntax.examples() {
            // The first line is the request line and is checked to be one rather
            // than skipped: a `skip(1)` that never looks at what it dropped is
            // how a field line goes unjudged when an example is edited later.
            let mut lines = ex.snippet.lines();
            let request_line = lines.next().expect("a snippet with a request line");
            assert!(
                request_line.ends_with(" HTTP/1.1"),
                "not a request line: {request_line:?}"
            );
            let pairs: Vec<(&str, &str)> = lines
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {l:?}"))
                })
                .collect();
            let found = one_judged(&headers(&pairs), "Request").map(|defect| defect.message);
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule reports its Compliant example {:?}: {found:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    assert!(
                        found.is_some(),
                        "rule accepts its NonCompliant example {:?}",
                        ex.snippet
                    );
                    saw_a_finding = true;
                }
            }
        }
        assert!(saw_a_finding, "the guard ran without exercising a finding");
    }
}
