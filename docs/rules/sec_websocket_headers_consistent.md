<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Sec Websocket Headers Consistent

## Description

Measures a WebSocket opening handshake — a `GET` whose `Upgrade` field names `websocket` — against the requirements RFC 6455 § 4.1 lists for it:

- The request's HTTP version is at least `1.1`.
- `Sec-WebSocket-Version` derives from the `version` production and names version `13`. A value that derives from the production but names another version is RFC 6455 § 4.4's version advertisement: it is reported as a handshake for a protocol this document does not define, and the answer it asks a server for is a `400` listing the versions the server speaks — which `sec_websocket_version_advertised` is the rule that reads.
- `Sec-WebSocket-Key` is a base64-encoded sixteen-octet nonce. Whether that nonce was *chosen* randomly, which the same sentence also requires, is not something one captured message states.
- `Sec-WebSocket-Protocol`, when present, is a list of at least one subprotocol name, each a non-empty `token`, and no name written twice. The list is written in RFC 2616's notation, which §4.3 imports by name, and its `#rule` allows null elements: `chat, , superchat` names two subprotocols and is not reported, while a value of nothing but commas names none and is.

Only HTTP/1.x messages are measured. Over HTTP/2 and HTTP/3 the opening handshake is an extended CONNECT carrying a `:protocol` pseudo-header field (RFC 8441, RFC 9220), the `Connection` and `Upgrade` fields this rule reads are forbidden outright, and `Sec-WebSocket-Key` is not processed — so demanding them there would be advice a sender must not follow.

`Host` is asked for by the same list and reported by `host_header`; the server's half of the handshake is `websocket_handshake_valid`'s. RFC 6455 § 4.1 also requires an `Origin` field from a browser client, and nothing in a capture says whether a client is one — § 4.2.1 says as much, telling a server not to read a missing `Origin` as evidence either way — so no rule here reports its absence.

§ 4.1 also requires `Connection` to name the `Upgrade` connection-option, which is RFC 9110 §7.8's requirement of any `Upgrade` sender restated; `upgrade_and_connection_consistent` reports it, for this handshake as for any other upgrade.

## Violations

- [base64_character_forbidden](../violations/base64_character_forbidden.md) — Value holds an octet outside the base64 alphabet
- [base64_pad_bits_invalid](../violations/base64_pad_bits_invalid.md) — Final base64 symbol carries bits a conforming encoder zeroes
- [base64_quantum_malformed](../violations/base64_quantum_malformed.md) — Value is not a whole number of base64 groups
- [http_version_invalid](../violations/http_version_invalid.md) — A protocol version is below the floor the exchange requires
- [list_member_missing](../violations/list_member_missing.md) — List with a one-element floor holds no element
- [sec_websocket_key_length_invalid](../violations/sec_websocket_key_length_invalid.md) — Sec-WebSocket-Key is not a sixteen-byte nonce
- [sec_websocket_key_missing](../violations/sec_websocket_key_missing.md) — WebSocket handshake carries no Sec-WebSocket-Key
- [sec_websocket_protocol_duplicated](../violations/sec_websocket_protocol_duplicated.md) — Sec-WebSocket-Protocol names one subprotocol twice
- [sec_websocket_version_empty](../violations/sec_websocket_version_empty.md) — Sec-WebSocket-Version is written with no value
- [sec_websocket_version_invalid](../violations/sec_websocket_version_invalid.md) — WebSocket handshake asks for a version other than 13
- [sec_websocket_version_malformed](../violations/sec_websocket_version_malformed.md) — Sec-WebSocket-Version derives from no version production
- [sec_websocket_version_missing](../violations/sec_websocket_version_missing.md) — WebSocket handshake carries no Sec-WebSocket-Version
- [token_character_forbidden](../violations/token_character_forbidden.md) — Token holds a character outside tchar
- [token_whitespace_or_control_forbidden](../violations/token_whitespace_or_control_forbidden.md) — Token holds whitespace or a control character

## Specifications

- [RFC 6455 §4.1](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.1): Client Requirements — the numbered list this rule measures: GET, HTTP version at least 1.1, `Upgrade: websocket`, the `Upgrade` connection-option, the `Sec-WebSocket-Key` nonce, `Sec-WebSocket-Version: 13`, and `Sec-WebSocket-Protocol`'s non-empty unique `token` members
- [RFC 6455 §4.2.1](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.1): Reading the Client's Opening Handshake — the same list from the server's side, which is where the two case-insensitive comparisons and the `Origin` decline are stated
- [RFC 6455 §4.3](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.3): Collected ABNF — `version = DIGIT | (NZDIGIT DIGIT) | ("1" DIGIT DIGIT) | ("2" DIGIT DIGIT)` with the comment limiting it to 0-255 and no leading zeros, the `-Client`/`-Server` suffixes that make a request's field one version and a response's a list of them, and the handshake's other fields collected beside it: `Sec-WebSocket-Key = base64-value-non-empty` and `Sec-WebSocket-Protocol-Client = 1#token`
- [RFC 6455 §4.4](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.4): Supporting Multiple Versions — why a `Sec-WebSocket-Version` other than 13 is a version advertisement rather than a malformed value, and what a server owes it
- [RFC 8441 §5](https://www.rfc-editor.org/rfc/rfc8441.html#section-5): Updates RFC 6455: over HTTP/2 the handshake is an extended CONNECT, `Connection` and `Upgrade` MUST NOT be included, and `Sec-WebSocket-Key` is not processed — the sentences behind this rule's version gate
- [RFC 9220 §3](https://www.rfc-editor.org/rfc/rfc9220.html#section-3): Carries RFC 8441's mechanism to HTTP/3 with identical semantics
- [RFC 4648 §3.3](https://www.rfc-editor.org/rfc/rfc4648.html#section-3.3): Interpretation of non-alphabet characters — a MUST to reject data outside the base alphabet, unless the referring specification says otherwise
- [RFC 4648 §4](https://www.rfc-editor.org/rfc/rfc4648.html#section-4): Base 64 Encoding — the 24-bit group written as four characters, and the padding that completes a final group of fewer bits
- [RFC 4648 §3.5](https://www.rfc-editor.org/rfc/rfc4648.html#section-3.5): Canonical encoding — the discarded bits of a final symbol MUST be zero in what an encoder writes, and a decoder MAY reject an encoding where they are not
- [RFC 2616 §2.1](https://www.rfc-editor.org/rfc/rfc2616.html#section-2.1): Augmented BNF — the notation RFC 6455 imports by name (§9.1 for the extension list, §4.3 for the collected grammar) and RFC 5789 for `Accept-Patch` (§1): the `#rule` whose null elements are allowed (RFC 9110 §5.6.1.1 forbids them) and which requires one that is not, and the implied *LWS rule that permits whitespace beside the separators. Obsolete and correct: the current document is what sends the reader here
- [RFC 9110 §5.6.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.2): The values a `1#element` production does not generate — the empty value among them — beside the recipient's instruction to ignore empty elements
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §7.8](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.8): Upgrade — the sender's obligation to name the field as a connection-option beside it, and the `#protocol` grammar that makes the field's presence the thing the obligation turns on

## Configuration

```toml
[rules.sec_websocket_headers_consistent]
enabled = true
```

## Examples

### ✅ Good

```http
GET /chat HTTP/1.1
Host: server.example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
```

### ❌ Bad — missing Sec-WebSocket-Key

```http
GET /chat HTTP/1.1
Host: server.example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Version: 13
```

### ❌ Bad — HTTP/1.0, where the Upgrade mechanism this handshake needs does not reach

```http
GET /chat HTTP/1.0
Host: server.example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
```

### ❌ Bad — a version advertisement, which RFC 6455 § 4.4 prints as this exact request

```http
GET /chat HTTP/1.1
Host: server.example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Version: 25
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
```

### ❌ Bad — the same subprotocol name twice

```http
GET /chat HTTP/1.1
Host: server.example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Protocol: chat, superchat, chat
```
