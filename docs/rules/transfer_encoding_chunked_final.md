<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Message Transfer-Encoding Chunked Final

## Description

Enforces RFC 9112 §6.1's requirements on the sequence of transfer codings: `chunked` may be applied at most once, and when any other coding is applied to a request `chunked` must come last. Codings are read in wire order across every `Transfer-Encoding` field line.

**Three sentences, and a response can fail only the first.**

- *"A sender MUST NOT apply the chunked transfer coding more than once to a message body (i.e., chunking an already chunked message is not allowed)."* — `chunked, chunked` is reported as duplication, not as a position problem, in either message.
- *"If any transfer coding other than chunked is applied to a request's content, the sender MUST apply chunked as the final transfer coding to ensure that the message is properly framed."* — this is unconditional, so a request reading `Transfer-Encoding: gzip` is reported (it applies a coding and never frames the result), and so is one reading `chunked, gzip`.
- *"If any transfer coding other than chunked is applied to a response's content, the sender MUST either apply chunked as the final transfer coding or terminate the message by closing the connection."* — a **response** has a second way to comply.

**Why a response is never reported under the third.** §6.3 says how a response whose last coding is not `chunked` is framed: *"the message body length is determined by reading the connection until it is closed by the server."* That is the alternative the sentence offers, met by the framing itself, whether or not a `Connection: close` announced it — §9.6 makes announcing a close a SHOULD, and an unannounced close is still a close. The rule used to read the alternative from that announcement, and reported `Transfer-Encoding: chunked, gzip` at `error` on every response that did not make it.

**A response with no body is not judged.** §6.1 permits `Transfer-Encoding` on a response to `HEAD` and on a `304 (Not Modified)`, "neither of which includes a message body", where it indicates what the origin *would have* applied to an unconditional `GET`. §6.3 names the rest: a `1xx` or `204` ends at its header section, and a `2xx` to `CONNECT` is followed by the tunnel. The field is forbidden in those three, and `status_transfer_encoding_forbidden` and `method_connect_framing_forbidden` report it there; a coding sequence in one frames nothing for this rule to judge. The *request's* own field is judged as usual, whatever its method.

**HTTP/1.x only.** §6.1 is HTTP/1.1's. HTTP/2 carries content in DATA frames, and *"The chunked transfer encoding defined in Section 7.1 of [HTTP/1.1] cannot be used in HTTP/2"* (RFC 9113 §8.1); HTTP/3 defines no transfer codings, and *"the Transfer-Encoding header field MUST NOT be used"* (RFC 9114 §4.1). `no_connection_specific_fields` reports the field on both, and telling its sender to apply `chunked` last would be advice the version forbids.

**§7.1 does not say `chunked` must be last.** It defines the chunked coding — its grammar, its role in framing, and (at the end) that it takes no parameters. This rule's specifications used to cite §7.1 for the ordering requirement, which lives in §6.1.

**Parsing.** Members are split on commas outside quoted-strings, the coding *name* is taken from in front of any parameters (so `chunked;ext=1` is still `chunked`), names are folded case-insensitively per §7, and values are decoded from raw octets — dropping a field line here would not merely lose a finding, it would silently reorder the sequence being judged. A value whose quoting never closes is declined, because its members cannot be delimited; `transfer_coding_registered` is the rule that reports it.

## Violations

- [transfer_encoding_chunked_duplicated](../violations/transfer_encoding_chunked_duplicated.md) — The chunked transfer coding is applied more than once
- [transfer_encoding_chunked_missing](../violations/transfer_encoding_chunked_missing.md) — A coding is applied and chunked never is
- [transfer_encoding_chunked_position_invalid](../violations/transfer_encoding_chunked_position_invalid.md) — The chunked transfer coding is not the final one

## Specifications

- [RFC 9112 §6.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1): Transfer-Encoding — every requirement this rule enforces is here: chunked at most once, and chunked last (unconditionally for requests, or the connection closes for responses)
- [RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3): Message Body Length — a response whose last coding is not chunked is read until the server closes, which is the alternative §6.1 gives a response; and the responses that have no body at all
- [RFC 9112 §7.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1): Chunked Transfer Coding — what chunked is, and why nothing may follow it. It does NOT contain the ordering requirement this rule's SpecRef used to attribute to it
- [RFC 9110 §10.1.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.4): The transfer-coding grammar the members are parsed with, including the quoted-string a parameter may carry
- [RFC 9113 §8.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1): HTTP/2 carries content in DATA frames, and chunked cannot be used in it; no_connection_specific_fields reports the field there
- [RFC 9114 §4.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1): HTTP/3 defines no transfer codings and the field must not be used; no_connection_specific_fields reports it there

## Configuration

```toml
[rules.transfer_encoding_chunked_final]
enabled = true
```

## Examples

### ✅ Good

```http
POST /upload HTTP/1.1
Host: example.com
Transfer-Encoding: gzip, chunked
```

### ✅ Good (response closes the connection instead of chunking)

```http
HTTP/1.1 200 OK
Transfer-Encoding: gzip
Connection: close
```

### ✅ Good (a response whose last coding is not chunked ends when the server closes, announced or not)

```http
HTTP/1.1 200 OK
Transfer-Encoding: chunked, gzip
```

### ❌ Bad (request applies gzip and never frames the result)

```http
POST /upload HTTP/1.1
Host: example.com
Transfer-Encoding: gzip
```

### ❌ Bad (nothing may follow chunked)

```http
POST /upload HTTP/1.1
Host: example.com
Transfer-Encoding: chunked, gzip
```

### ❌ Bad (chunking an already chunked message)

```http
POST /upload HTTP/1.1
Host: example.com
Transfer-Encoding: chunked, chunked
```
