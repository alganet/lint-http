// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::field_placement::is_nominated_by_connection;
use crate::helpers::headers::{combined_field_value_as_written, field_lines_as_written, trim_ows};
use crate::helpers::list::sender_list_members;
use crate::helpers::shown::{describe_octet, shown_in_finding};
use crate::helpers::websocket::{sec_websocket_key_defect, version_production_defect};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::base64::{
    sec_websocket_key_defect as key_violation, BASE64_CHARACTER_FORBIDDEN, BASE64_PAD_BITS_INVALID,
    BASE64_QUANTUM_MALFORMED, RFC_4648_3_3, RFC_4648_3_5, RFC_4648_4,
};
use crate::violations::http_version::HTTP_VERSION_INVALID;
use crate::violations::list::{LIST_MEMBER_MISSING, RFC_9110_5_6_1_2};
use crate::violations::sec_websocket_extensions::RFC_2616_2_1;
use crate::violations::sec_websocket_key::{
    RFC_6455_4_1, SEC_WEBSOCKET_KEY_LENGTH_INVALID, SEC_WEBSOCKET_KEY_MISSING,
};
use crate::violations::sec_websocket_protocol::SEC_WEBSOCKET_PROTOCOL_DUPLICATED;
use crate::violations::sec_websocket_version::{
    version_defect as version_violation, RFC_6455_4_3, SEC_WEBSOCKET_VERSION_EMPTY,
    SEC_WEBSOCKET_VERSION_INVALID, SEC_WEBSOCKET_VERSION_MALFORMED, SEC_WEBSOCKET_VERSION_MISSING,
};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::upgrade::{RFC_9110_7_8, UPGRADE_CONNECTION_OPTION_MISSING};
use crate::violations::ViolationDef;

pub struct SecWebsocketHeadersConsistent;

/// Two of this rule's four readings, and between them seven defs it declares
/// and none it writes.
///
/// **The key**: `Sec-WebSocket-Key = base64-value-non-empty`, and RFC 6455
/// hands the encoding to RFC 4648 without restating a character of it — so an
/// octet outside the alphabet, a symbol count no group of twenty-four bits
/// accounts for, and a final symbol whose discarded bits are not zero are the
/// same three defects an `Authorization: Basic` value can have. What is left is
/// item 7's own two sentences — the field has to be there at all, and what it
/// carries is a sixteen-byte nonce — which are the
/// [`sec_websocket_key`](crate::violations::sec_websocket_key) subject and are
/// declared here beside the encoding's three.
///
/// **The subprotocol list**: `Sec-WebSocket-Protocol-Client = 1#token`, so a
/// value naming nothing and an octet no `tchar` admits are the list's and the
/// token's — and the alphabet § 4.1 spells out in words (U+0021 to U+007E less
/// the separators) is `token`, which the ABNF beside it says in one word. A
/// stray comma is neither: the `#` is RFC 2616's, which allows null elements,
/// so [`list`](crate::violations::list)'s empty-member MUST NOT is a sentence
/// this field's grammar does not carry. The uniqueness requirement is about the *set* rather than the
/// members and § 5.6.1.1 writes nothing about it, so it is the
/// [`sec_websocket_protocol`](crate::violations::sec_websocket_protocol)
/// subject's — the field's own entry beside the productions it is spelled in.
///
/// **`Connection` is the one entry here that RFC 6455 did not have to write.**
/// The option that keeps `Upgrade` from being forwarded is owed by any sender of
/// that field, and § 7.8 is where HTTP says so; § 4.1's *MUST include the
/// "Upgrade" token* is the same requirement restated for this handshake, so the
/// finding takes [`upgrade`](crate::violations::upgrade)'s entry rather than
/// spelling a second id for one protocol's copy of it.
///
/// **The version is the same shape of borrow one level lower.** § 4.2.1 asks
/// for *an HTTP/1.1 or higher GET request*, which is a floor on a value that
/// derives from `HTTP-version` perfectly well — so it is
/// [`http_version`](crate::violations::http_version)'s `_invalid`, beside the
/// `_malformed` for a value that derives from nothing, and the entry names no
/// sentence because the floor belongs to whichever document defines the
/// exchange.
static DECLARED: &[&ViolationDef] = &[
    &HTTP_VERSION_INVALID,
    &BASE64_CHARACTER_FORBIDDEN,
    &BASE64_QUANTUM_MALFORMED,
    &BASE64_PAD_BITS_INVALID,
    &SEC_WEBSOCKET_KEY_MISSING,
    &SEC_WEBSOCKET_KEY_LENGTH_INVALID,
    &SEC_WEBSOCKET_VERSION_EMPTY,
    &SEC_WEBSOCKET_VERSION_MALFORMED,
    &SEC_WEBSOCKET_VERSION_MISSING,
    &SEC_WEBSOCKET_VERSION_INVALID,
    &SEC_WEBSOCKET_PROTOCOL_DUPLICATED,
    &UPGRADE_CONNECTION_OPTION_MISSING,
    &LIST_MEMBER_MISSING,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
];

/// One finding from the reading, and the entry it reports as.
///
/// The shape `expect_header_valid` settled, carried here while three of the four
/// judges were still unnamed — **and the `Option` around `def` is gone now that
/// the fourth has landed**, which is what a rule does when its last arm is
/// named. What is left unnamed in this rule is not a judge at all: the HTTP
/// version the handshake was sent over is read before any field is, and it
/// reports through the pre-catalogue path.
struct Defect {
    def: &'static ViolationDef,
    message: String,
}

impl Defect {
    /// A defect the catalogue names.
    fn named(def: &'static ViolationDef, message: String) -> Self {
        Self { def, message }
    }
}

impl SecWebsocketHeadersConsistent {
    /// The `Connection` half of the handshake: the field has to be there and it has
    /// to name `Upgrade`.
    ///
    /// The nomination question is `Connection`'s own, asked here of the one field
    /// name every `Upgrade` request has to name; the shared predicate is what knows
    /// that a `connection-option` is a field name and therefore compared without
    /// case. The lines are joined before it looks, because `Connection` is one list
    /// however many lines carry it.
    ///
    /// **This document restates a requirement HTTP already makes**, and the entry is
    /// the one HTTP's sentence owns: a sender of `Upgrade` owes the option whatever
    /// protocol it is upgrading to, so a handshake missing it is not a different
    /// defect from `Upgrade: h2c` missing it. The two sentences below are what this
    /// rule reads — the second is the same requirement written from the server's
    /// side of the same handshake — and `upgrade_and_connection_consistent` reports
    /// the same entry from the general sentence.
    // cite(RFC 6455 § 4.1): "The request MUST contain a |Connection| header field whose value MUST include the "Upgrade" token."
    // cite(RFC 6455 § 4.2.1): "A |Connection| header field that includes the token "Upgrade", treated as an ASCII case-insensitive value."
    fn connection_defect(headers: &hyper::HeaderMap) -> Option<Defect> {
        let Some(value) = combined_field_value_as_written(headers, "connection") else {
            return Some(Defect::named(
                &UPGRADE_CONNECTION_OPTION_MISSING,
                "the request carries no Connection header field, so it names no connection-option \
                 at all"
                    .into(),
            ));
        };
        if is_nominated_by_connection("upgrade", Some(&value)) {
            return None;
        }
        Some(Defect::named(
            &UPGRADE_CONNECTION_OPTION_MISSING,
            format!(
                "its Connection header field is `{}`, which does not include the Upgrade token",
                shown_in_finding(&value)
            ),
        ))
    }

    /// The `Sec-WebSocket-Version` half.
    ///
    /// Two questions in one place because the second only makes sense after the
    /// first: whether the value derives from `version`, and then whether the version
    /// it names is the one this document defines.
    // cite(RFC 6455 § 4.1): "The request MUST include a header field with the name |Sec-WebSocket-Version|.  The value of this header field MUST be 13."
    fn version_defect(headers: &hyper::HeaderMap) -> Option<Defect> {
        // Each field line is judged as the value it is. The client's field is one
        // `version`, so a second line is a second value its sender generated, and
        // § 11.3.5 forbids that in a sentence `singleton_fields_not_repeated`
        // reports. Joining the lines first judged the comma the join wrote: `13`
        // on two lines drew "derives from no `version`" about a value nobody sent.
        // The list form is the server's, which is how a server answers with the
        // versions it will speak.
        // cite(RFC 6455 § 4.3, label: Sec-WebSocket-Version-Server): "Sec-WebSocket-Version-Server = 1#version"
        let lines = field_lines_as_written(headers, "sec-websocket-version");
        if lines.is_empty() {
            return Some(Defect::named(
                &SEC_WEBSOCKET_VERSION_MISSING,
                "the request carries no Sec-WebSocket-Version header field".into(),
            ));
        }
        lines
            .iter()
            .find_map(|line| Self::version_line_defect(trim_ows(line)))
    }

    /// One `Sec-WebSocket-Version` line, measured against `version` and then
    /// against the one version this document defines.
    fn version_line_defect(value: &str) -> Option<Defect> {
        if let Some(defect) = version_production_defect(value) {
            // The production's two entries, whichever of the reader's five
            // verdicts arrived: the message keeps the verdict and the id keeps
            // the defect.
            return Some(Defect::named(
                version_violation(defect),
                format!(
                    "its Sec-WebSocket-Version is `{}`, which derives from no `version`: {}",
                    shown_in_finding(value),
                    defect.message()
                ),
            ));
        }
        if value == "13" {
            return None;
        }
        // The catalogue's `_invalid` is what this is: a value that derives from
        // the production and a requirement past the grammar refusing it. § 4.4
        // prints a request exactly like this one -- `Sec-WebSocket-Version: 25`,
        // answered with a 400 listing what the server will speak -- and that is
        // how a server *answers* it, not a licence for the sender. Which is also
        // why the entry ranks below the two that derive from nothing.
        // cite(RFC 6455 § 4.4): "a client can initially request the version of the WebSocket Protocol that it prefers (which doesn't necessarily have to be the latest supported by the client)"
        // cite(RFC 6455 § 4.4): "If the server doesn't support the requested version, it MUST respond with a |Sec-WebSocket-Version| header field (or multiple |Sec-WebSocket-Version| header fields) containing all versions it is willing to use."
        Some(Defect::named(
            &SEC_WEBSOCKET_VERSION_INVALID,
            format!(
                "its Sec-WebSocket-Version is `{}`, so it is not a handshake for the version this \
                 document defines; RFC 6455 § 4.4 makes that a version advertisement, and the \
                 answer it asks a server for is a 400 carrying the versions the server will speak",
                shown_in_finding(value)
            ),
        ))
    }

    /// The `Sec-WebSocket-Key` half.
    ///
    /// What is wrong with the value is asked of the production's owner, which is
    /// also what `Sec-WebSocket-Accept` is derived through -- so the handshake is
    /// judged from one reading of the key rather than two.
    ///
    /// Three of the four verdicts are the encoding's and carry its ids; the
    /// fourth is a well-formed encoding of the wrong number of octets, which is
    /// the field's own sentence and is the `sec_websocket_key` subject's. The
    /// field being absent altogether is the other sentence of the same numbered
    /// item, and the two landed together as that entry predicted.
    // cite(RFC 6455 § 4.1): "The request MUST include a header field with the name |Sec-WebSocket-Key|."
    fn key_defect(headers: &hyper::HeaderMap) -> Option<Defect> {
        // Each line on its own, for the reason the version above gives: two keys
        // are § 11.3.1's repetition and `singleton_fields_not_repeated`'s finding,
        // and joined they were one key holding a comma.
        let lines = field_lines_as_written(headers, "sec-websocket-key");
        if lines.is_empty() {
            return Some(Defect::named(
                &SEC_WEBSOCKET_KEY_MISSING,
                "the request carries no Sec-WebSocket-Key header field".into(),
            ));
        }
        lines.iter().find_map(|raw| {
            let defect = sec_websocket_key_defect(raw)?;
            let message = format!(
                "its Sec-WebSocket-Key is `{}`, which is not the nonce the field is defined as: {}",
                shown_in_finding(trim_ows(raw)),
                defect
            );
            Some(Defect::named(key_violation(&defect), message))
        })
    }

    /// The optional `Sec-WebSocket-Protocol`, which is two MUSTs about its members
    /// rather than one about the field.
    ///
    /// The members are walked without the empty-element filter every other list in
    /// this rule gets, because `1#token` has a floor and a filter that drops empty
    /// members answers it before it is asked. Past the floor the empty members are
    /// passed over: the `#` is RFC 2616's, whose null elements are allowed and do
    /// not count as elements, so `chat, , superchat` offers two subprotocols and
    /// the sentence asking each *element* to be a non-empty string is about those
    /// two. That is the reading `Sec-WebSocket-Extensions` and the server's
    /// `Sec-WebSocket-Version` take of the same notation in the same document. The
    /// alphabet the sentence spells out -- U+0021 to U+007E less the separators --
    /// is `token`, which is what the ABNF it hands off to says in one word.
    ///
    /// `[RFC2616]` inside the quote is the document's own wording and stays byte
    /// exact; the definition it resolves to today is cited beside it.
    // cite(RFC 6455 § 4.1): "The elements that comprise this value MUST be non-empty strings with characters in the range U+0021 to U+007E not including separator characters as defined in [RFC2616] and MUST all be unique strings."
    // cite(RFC 6455 § 4.1): "The ABNF for the value of this header field is 1#token, where the definitions of constructs and rules are as given in [RFC2616]."
    // The label is the production's full name and not the field's: a label of
    // `Sec-WebSocket-Protocol` and the `sec_websocket_protocol` subject's file
    // stem differ only in punctuation and case, which is one fragment identity
    // for two groups of sentences.
    // cite(RFC 6455 § 4.3, label: Sec-WebSocket-Protocol-Client): "Sec-WebSocket-Protocol-Client = 1#token"
    // cite(RFC 9110 § 5.6.2): "token = 1*tchar tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA"
    // cite(RFC 6455 § 4.3): "This section is using ABNF syntax/rules from Section 2.1 of [RFC2616], including the "implied *LWS rule"."
    fn subprotocol_defect(headers: &hyper::HeaderMap) -> Option<Defect> {
        let raw = combined_field_value_as_written(headers, "sec-websocket-protocol")?;
        let members: Vec<&str> = sender_list_members(&raw).collect();

        // The floor, which a field carrying only separators reaches without being
        // empty: `1#token` needs one element and `,` supplies none. The field is
        // written in RFC 2616's notation, which states the same floor in its own
        // words; the entry cites RFC 9110's, and says why on its page.
        // cite(RFC 9110 § 5.6.1.2): "In contrast, the following values would be invalid, since at least one non-empty element is required by the example-list production"
        // cite(RFC 2616 § 2.1): "Therefore, where at least one element is required, at least one non-null element MUST be present."
        if members.iter().all(|m| m.is_empty()) {
            return Some(Defect::named(
                &LIST_MEMBER_MISSING,
                format!(
                    "its Sec-WebSocket-Protocol is `{}`, and `1#token` needs one subprotocol name",
                    shown_in_finding(trim_ows(&raw))
                ),
            ));
        }
        // Past the floor, a null element is no element at all, so neither the
        // alphabet below nor the uniqueness after it is asked of one: two of them
        // are not one subprotocol named twice.
        // cite(RFC 2616 § 2.1): "Wherever this construct is used, null elements are allowed, but do not contribute to the count of elements present."
        let members: Vec<&str> = members.into_iter().filter(|m| !m.is_empty()).collect();
        for member in &members {
            if let Some(c) = crate::helpers::token::find_invalid_token_char(member) {
                // § 4.1 spells the alphabet out — U+0021 to U+007E less the
                // separators — and the ABNF beside it says the same in one
                // word, so the octet is refused by `token` and not by anything
                // about subprotocols.
                return Some(Defect::named(
                    token_character(c),
                    format!(
                        "its Sec-WebSocket-Protocol names the subprotocol `{}`, which holds {} — \
                     outside the characters this field's elements are spelled from",
                        shown_in_finding(member),
                        describe_octet(c as u8)
                    ),
                ));
            }
        }
        // "unique strings", and the sentence says nothing about case: two spellings
        // of one name are two strings, so the comparison is of what was written.
        for (i, member) in members.iter().enumerate() {
            if members[..i].contains(member) {
                return Some(Defect::named(
                    &SEC_WEBSOCKET_PROTOCOL_DUPLICATED,
                    format!(
                        "its Sec-WebSocket-Protocol names the subprotocol `{}` more than once, \
                         and the elements of this list are required to be unique",
                        shown_in_finding(member)
                    ),
                ));
            }
        }
        None
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
///
/// § 4.1 is not written here: its item 7 is what the
/// [`sec_websocket_key`](crate::violations::sec_websocket_key) entries enforce,
/// so the reference lives beside them and is imported back — which is also why
/// the numbered list a reader is sent to is described from the field's side.
const RFC_6455_4_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6455",
    section: Some("4.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.1",
    note: "Reading the Client's Opening Handshake — the same list from the server's side, which is where the two case-insensitive comparisons and the `Origin` decline are stated",
};
const RFC_6455_4_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6455",
    section: Some("4.4"),
    url: "https://www.rfc-editor.org/rfc/rfc6455.html#section-4.4",
    note: "Supporting Multiple Versions — why a `Sec-WebSocket-Version` other than 13 is a version advertisement rather than a malformed value, and what a server owes it",
};
const RFC_8441_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8441",
    section: Some("5"),
    url: "https://www.rfc-editor.org/rfc/rfc8441.html#section-5",
    note: "Updates RFC 6455: over HTTP/2 the handshake is an extended CONNECT, `Connection` and `Upgrade` MUST NOT be included, and `Sec-WebSocket-Key` is not processed — the sentences behind this rule's version gate",
};
const RFC_9220_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9220",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc9220.html#section-3",
    note: "Carries RFC 8441's mechanism to HTTP/3 with identical semantics",
};

impl RuleMeta for SecWebsocketHeadersConsistent {
    fn id(&self) -> &'static str {
        "sec_websocket_headers_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Measures a WebSocket opening handshake — a `GET` whose `Upgrade` field names `websocket` — against the requirements RFC 6455 § 4.1 lists for it:\n\n- The request's HTTP version is at least `1.1`.\n- `Connection` names the `Upgrade` connection-option.\n- `Sec-WebSocket-Version` derives from the `version` production and names version `13`. A value that derives from the production but names another version is RFC 6455 § 4.4's version advertisement: it is reported as a handshake for a protocol this document does not define, and the answer it asks a server for is a `400` listing the versions the server speaks — which `sec_websocket_version_advertised` is the rule that reads.\n- `Sec-WebSocket-Key` is a base64-encoded sixteen-octet nonce. Whether that nonce was *chosen* randomly, which the same sentence also requires, is not something one captured message states.\n- `Sec-WebSocket-Protocol`, when present, is a list of at least one subprotocol name, each a non-empty `token`, and no name written twice. The list is written in RFC 2616's notation, which §4.3 imports by name, and its `#rule` allows null elements: `chat, , superchat` names two subprotocols and is not reported, while a value of nothing but commas names none and is.\n\nOnly HTTP/1.x messages are measured. Over HTTP/2 and HTTP/3 the opening handshake is an extended CONNECT carrying a `:protocol` pseudo-header field (RFC 8441, RFC 9220), the `Connection` and `Upgrade` fields this rule reads are forbidden outright, and `Sec-WebSocket-Key` is not processed — so demanding them there would be advice a sender must not follow.\n\n`Host` is asked for by the same list and reported by `host_header`; the server's half of the handshake is `websocket_handshake_valid`'s. RFC 6455 § 4.1 also requires an `Origin` field from a browser client, and nothing in a capture says whether a client is one — § 4.2.1 says as much, telling a server not to read a missing `Origin` as evidence either way — so no rule here reports its absence."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_6455_4_1,
            RFC_6455_4_2_1,
            RFC_6455_4_3,
            RFC_6455_4_4,
            RFC_8441_5,
            RFC_9220_3,
            RFC_4648_3_3,
            RFC_4648_4,
            RFC_4648_3_5,
            RFC_2616_2_1,
            RFC_9110_5_6_1_2,
            RFC_9110_5_6_2,
            RFC_9110_7_8,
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
                snippet: "GET /chat HTTP/1.1\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Version: 13\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— missing Sec-WebSocket-Key"),
                snippet: "GET /chat HTTP/1.1\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Version: 13",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— HTTP/1.0, where the Upgrade mechanism this handshake needs does not reach"),
                snippet: "GET /chat HTTP/1.0\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Version: 13\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a version advertisement, which RFC 6455 § 4.4 prints as this exact request"),
                snippet: "GET /chat HTTP/1.1\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Version: 25\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the same subprotocol name twice"),
                snippet: "GET /chat HTTP/1.1\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Version: 13\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Protocol: chat, superchat, chat",
            },
        ]
    }
}

impl Rule for SecWebsocketHeadersConsistent {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let req = &tx.request;

            // Which captured messages are this document's opening handshake — the
            // method, the `Upgrade` keyword and the messaging syntax — is asked of the
            // shared gate, because `websocket_handshake_valid` measures the
            // server's half of the same exchange and the two rules have to agree on
            // which exchanges those are. The version it returns is read below: the
            // second half of the sentence the method comes from is a finding, and it is
            // this rule's.
            let version = crate::helpers::websocket::opening_handshake_version(req)?;

            // The other half of the sentence the method gate quotes, and the half nobody
            // in this catalogue was reading. The section describing how a server reads
            // this handshake opens its list with the same requirement, and a server that
            // finds the description unmatched is told to stop and answer with an error
            // status -- so a `GET / HTTP/1.0` carrying `Upgrade: websocket` is a
            // handshake that cannot succeed.
            // cite(RFC 6455 § 4.2.1): "An HTTP/1.1 or higher GET request"
            // cite(RFC 6455 § 4.2.1): "the server MUST stop processing the client's handshake and return an HTTP response with an appropriate error code (such as 400 Bad Request)"
            if (version.major, version.minor) < (1, 1) {
                return Some(ctx.report_with(
                    &HTTP_VERSION_INVALID,
                    format!(
                        "This WebSocket opening handshake is sent over {version}, and RFC 6455 \
                         § 4.1 requires the request's HTTP version to be at least 1.1"
                    ),
                ));
            }

            // The four remaining requirements, in the order § 4.1's list states them --
            // items 6, 7, 9 and 10, with the `Origin` of item 8 declined above. One
            // message carries one finding, so the first defect is the one reported, and
            // taking the document's order rather than a convenient one means the finding
            // an operator sees first is the one the list reaches first.
            let defect = [
                Self::connection_defect(&req.headers),
                Self::key_defect(&req.headers),
                Self::version_defect(&req.headers),
                Self::subprotocol_defect(&req.headers),
            ]
            .into_iter()
            .flatten()
            .next()?;

            Some(ctx.report_with(
                defect.def,
                format!(
                    "This request asks to be upgraded to the WebSocket Protocol, but {}",
                    defect.message
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &SecWebsocketHeadersConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    fn make_ws_request(headers: Vec<(&str, &str)>) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "GET".into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&headers);
        tx
    }

    fn run(tx: &crate::http_transaction::HttpTransaction) -> Option<Violation> {
        let rule = SecWebsocketHeadersConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        crate::test_helpers::run_rule(
            &rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
    }

    /// The four fields of a handshake this document has no complaint about.
    fn conforming() -> Vec<(&'static str, &'static str)> {
        vec![
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ]
    }

    #[rstest]
    #[case(conforming(), false)]
    #[case(vec![ // missing sec-websocket-key
        ("upgrade", "websocket"),
        ("connection", "Upgrade"),
        ("sec-websocket-version", "13")
    ], true)]
    #[case(vec![ // invalid base64
        ("upgrade", "websocket"),
        ("connection", "Upgrade"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", "!!!notbase64!!!")
    ], true)]
    #[case(vec![ // key decodes to non-16 bytes (e.g., 'a')
        ("upgrade", "websocket"),
        ("connection", "Upgrade"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", "YQ==")
    ], true)]
    #[case(vec![ // wrong version
        ("upgrade", "websocket"),
        ("connection", "Upgrade"),
        ("sec-websocket-version", "8"),
        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
    ], true)]
    #[case(vec![ // missing Connection header
        ("upgrade", "websocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
    ], true)]
    fn websocket_handshake_cases(
        #[case] headers: Vec<(&str, &str)>,
        #[case] expect_violation: bool,
    ) {
        assert_eq!(run(&make_ws_request(headers)).is_some(), expect_violation);
    }

    #[test]
    fn non_get_request_is_ignored() {
        let mut tx = make_ws_request(conforming());
        tx.request.method = "POST".into();
        assert!(run(&tx).is_none());
    }

    #[test]
    fn non_websocket_upgrade_is_ignored() {
        // Upgrade: h2
        let tx = make_ws_request(vec![("upgrade", "h2"), ("connection", "Upgrade")]);
        assert!(run(&tx).is_none());
    }

    #[test]
    fn connection_without_upgrade_token_reports_violation() {
        let tx = make_ws_request(vec![
            ("upgrade", "websocket"),
            ("connection", "keep-alive"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ]);
        let v = run(&tx).expect("a Connection naming no Upgrade option is a finding");
        assert!(v.message.contains("Upgrade token"));
        // HTTP's entry, not this document's: the option is owed by any sender of
        // `Upgrade`, and § 4.1 restates that for one protocol.
        assert_eq!(v.violation, "upgrade_connection_option_missing");
    }

    #[test]
    fn missing_sec_websocket_version_reports_violation() {
        let tx = make_ws_request(vec![
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ]);
        let v = run(&tx).expect("an absent Sec-WebSocket-Version is a finding");
        assert!(v.message.contains("no Sec-WebSocket-Version"));
    }

    #[test]
    fn whitespace_around_values_handled() {
        // The OWS the productions print between list members, and the OWS a field
        // value does not include, are both trimmed off before anything is compared.
        let tx = make_ws_request(vec![
            ("upgrade", " websocket  , other"),
            ("connection", " keep-alive, Upgrade "),
            ("sec-websocket-version", " 13 "),
            ("sec-websocket-key", " dGhlIHNhbXBsZSBub25jZQ== "),
        ]);
        assert!(run(&tx).is_none());
    }

    #[test]
    fn id_and_scope_are_correct() {
        let rule = SecWebsocketHeadersConsistent;
        assert_eq!(rule.id(), "sec_websocket_headers_consistent");
        assert!(!crate::rules::Rule::needs_response(&rule));
    }

    /// A field carrying an octet no production admits is present, and saying it is
    /// missing is a claim about the message rather than about the value that is
    /// wrong. The octet gets named.
    #[test]
    fn an_obs_text_key_is_a_malformed_key_and_not_an_absent_one() {
        let mut tx = make_ws_request(conforming());
        let mut hm = tx.request.headers.clone();
        hm.insert(
            "sec-websocket-key",
            HeaderValue::from_bytes(b"dGhlIHNhbXBsZSBub25jZ\xe9=").unwrap(),
        );
        tx.request.headers = hm;

        let v = run(&tx).expect("a key holding obs-text is a finding");
        assert!(
            !v.message.contains("carries no Sec-WebSocket-Key"),
            "reported a present field as absent: {}",
            v.message
        );
        assert!(v.message.contains("0xE9"), "{}", v.message);
    }

    /// The same, for the field the gate reads: a value carrying `obs-text` still
    /// names `websocket`, and dropping the whole field line would take the handshake
    /// out of this rule's sight entirely.
    #[test]
    fn an_obs_text_upgrade_still_names_the_protocol() {
        let mut tx = make_ws_request(conforming());
        let mut hm = tx.request.headers.clone();
        hm.insert(
            "upgrade",
            HeaderValue::from_bytes(b"websocket, \xe9foo").unwrap(),
        );
        tx.request.headers = hm;
        // Nothing else is wrong with this handshake, so the rule reaches the end.
        assert!(run(&tx).is_none());
    }

    /// The sentence the method gate quotes has two clauses and the second one is a
    /// finding of its own.
    #[rstest]
    #[case("HTTP/1.1", false)]
    #[case("HTTP/1.9", false)]
    #[case("HTTP/1.0", true)]
    #[case("HTTP/0.9", true)]
    fn the_handshake_needs_http_1_1_or_higher(#[case] version: &str, #[case] reported: bool) {
        let mut tx = make_ws_request(conforming());
        tx.request.version = version.into();
        let v = run(&tx);
        assert_eq!(v.is_some(), reported, "{version}");
        if let Some(v) = v {
            // The value derives from `HTTP-version` perfectly; what refuses it
            // is the exchange it is carrying, which is the `_invalid` half of
            // that subject and not the `_malformed` one.
            assert_eq!(v.violation, "http_version_invalid", "{version}");
        }
    }

    /// Over HTTP/2 and HTTP/3 this handshake does not exist, and the two fields the
    /// rule reads are ones those versions forbid — so demanding them would be
    /// telling a sender to break a different document.
    #[rstest]
    #[case("HTTP/2.0")]
    #[case("HTTP/3.0")]
    fn the_extended_connect_versions_are_not_measured(#[case] version: &str) {
        let mut tx = make_ws_request(vec![("upgrade", "websocket")]);
        tx.request.version = version.into();
        assert!(run(&tx).is_none());
    }

    /// A version value that derives from no `HTTP-version` names no version, so
    /// there is nothing to compare; the rule that reports the value owns it.
    #[test]
    fn a_version_deriving_from_no_production_stops_the_rule() {
        let mut tx = make_ws_request(vec![("upgrade", "websocket")]);
        tx.request.version = "HTTP/3".into();
        assert!(run(&tx).is_none());
    }

    /// Six ways to write a `Sec-WebSocket-Version` the production does not generate,
    /// each with its own sentence — none of them "expected 13".
    #[rstest]
    #[case("", "at least one DIGIT")]
    #[case("013", "leading zero")]
    #[case("1e", "DIGITs alone")]
    #[case("1234", "longer than three")]
    #[case("256", "above 255")]
    #[case("13, 8", "DIGITs alone")]
    fn a_version_value_is_measured_against_its_production(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let mut headers = conforming();
        headers.retain(|(n, _)| *n != "sec-websocket-version");
        headers.push(("sec-websocket-version", value));
        let v = run(&make_ws_request(headers)).expect("a value deriving from no `version`");
        assert!(v.message.contains("derives from no `version`"), "{v:?}");
        assert!(v.message.contains(expected), "{}", v.message);
    }

    /// The client's field is one `version`, and each of its lines is one. The
    /// repetition is `singleton_fields_not_repeated`'s; what is judged here is
    /// each value as written, so two right lines draw nothing and a wrong line
    /// is named for itself, never for the comma a join would write.
    #[rstest]
    #[case::the_same_version_twice("13", None)]
    #[case::an_advertisement_on_the_second_line("8", Some("`8`, so it is not a handshake"))]
    #[case::a_malformed_second_line("1x", Some("`1x`, which derives from no `version`"))]
    fn each_version_line_is_judged_as_the_value_it_is(
        #[case] second: &'static str,
        #[case] expected: Option<&str>,
    ) {
        let mut tx = make_ws_request(conforming());
        tx.request
            .headers
            .append("sec-websocket-version", HeaderValue::from_static(second));
        let found = run(&tx);
        match expected {
            None => assert!(found.is_none(), "{found:?}"),
            Some(text) => {
                let v = found.expect("the second line's own defect");
                assert!(v.message.contains(text), "{}", v.message);
                assert!(!v.message.contains("13,"), "{}", v.message);
            }
        }
    }

    /// Two keys are judged one at a time: two nonces draw nothing here, and a
    /// line that is no nonce is named for itself.
    #[rstest]
    #[case::the_same_nonce_twice("dGhlIHNhbXBsZSBub25jZQ==", None)]
    #[case::two_different_nonces("AAAAAAAAAAAAAAAAAAAAAA==", None)]
    #[case::a_short_second_key("YQ==", Some("sec_websocket_key_length_invalid"))]
    fn each_key_line_is_judged_as_the_value_it_is(
        #[case] second: &'static str,
        #[case] expected: Option<&str>,
    ) {
        let mut tx = make_ws_request(conforming());
        tx.request
            .headers
            .append("sec-websocket-key", HeaderValue::from_static(second));
        let found = run(&tx);
        assert_eq!(
            found.as_ref().map(|v| v.violation.as_str()),
            expected,
            "{found:?}"
        );
        if let Some(v) = found {
            assert!(v.message.contains(&format!("`{second}`")), "{}", v.message);
        }
    }

    /// § 4.4's own worked example, which is a conforming client asking for a version
    /// this document does not define. It is a finding, and the finding does not call
    /// the value invalid.
    #[test]
    fn the_documents_own_version_advertisement_is_named_as_one() {
        let mut headers = conforming();
        headers.retain(|(n, _)| *n != "sec-websocket-version");
        headers.push(("sec-websocket-version", "25"));
        let v = run(&make_ws_request(headers)).expect("a handshake for another version");
        assert!(!v.message.contains("derives from no"), "{}", v.message);
        assert!(v.message.contains("§ 4.4"), "{}", v.message);
    }

    /// The two MUSTs about `Sec-WebSocket-Protocol`'s members, and the values that
    /// satisfy them.
    #[rstest]
    #[case("chat", false)]
    #[case("chat, superchat", false)]
    #[case("chat, Chat", false)]
    #[case("chat, superchat, chat", true)]
    #[case("chat,, superchat", false)]
    #[case("chat, , , superchat,", false)]
    #[case("chat, , chat", true)]
    #[case(",", true)]
    #[case("", true)]
    #[case("chat/1", true)]
    fn subprotocol_members_are_non_empty_unique_tokens(
        #[case] value: &str,
        #[case] reported: bool,
    ) {
        let mut headers = conforming();
        headers.push(("sec-websocket-protocol", value));
        assert_eq!(
            run(&make_ws_request(headers)).is_some(),
            reported,
            "{value}"
        );
    }

    /// A subprotocol list written across two field lines is one list, so a name
    /// repeated between the lines is a name repeated.
    #[test]
    fn subprotocol_lines_are_joined_before_the_names_are_counted() {
        let mut tx = make_ws_request(conforming());
        let mut hm = tx.request.headers.clone();
        hm.append("sec-websocket-protocol", HeaderValue::from_static("chat"));
        hm.append("sec-websocket-protocol", HeaderValue::from_static("chat"));
        tx.request.headers = hm;
        let v = run(&tx).expect("one name on two lines is one name twice");
        assert!(v.message.contains("more than once"), "{}", v.message);
    }

    /// A `Connection` member padded with an octet that renders like a space is not
    /// the `Upgrade` connection-option, and the walk that trims `OWS` is what keeps
    /// that visible.
    #[test]
    fn an_obs_text_padded_connection_member_does_not_name_the_option() {
        let mut tx = make_ws_request(conforming());
        let mut hm = tx.request.headers.clone();
        hm.insert(
            "connection",
            HeaderValue::from_bytes(b"\xa0Upgrade").unwrap(),
        );
        tx.request.headers = hm;
        let v = run(&tx).expect("a member that is not the token is not the token");
        assert!(v.message.contains("Upgrade token"), "{}", v.message);
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "sec_websocket_headers_consistent");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
