<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Message Content-Length vs Transfer-Encoding

## Description

This rule flags messages (requests or responses) that include both `Content-Length` and `Transfer-Encoding` headers. A sender must never combine them: the two describe message framing differently, so a message carrying both says two things about where it ends.

Recipients are told to let `Transfer-Encoding` win and an intermediary that forwards the message must strip the `Content-Length` first. Where that does not happen consistently, two recipients can disagree about the message boundary — the primitive behind request smuggling and response splitting — so the combination is treated as an attack signal rather than mere redundancy.

**HTTP/1.x only.** The prohibition is RFC 9112 §6.2's, and it names `Content-Length` as the field that may not be there. HTTP/2 and HTTP/3 turn that around: a message with content *"can include a content-length header field"* (RFC 9113 §8.1.1), and it is `Transfer-Encoding` those versions forbid outright (RFC 9113 §8.2.2, RFC 9114 §4.1). `no_connection_specific_fields` reports that field on both, and telling its sender to drop the `Content-Length` would leave the message malformed and take away the one framing field the version allows.

## Violations

- [content_length_forbidden](../violations/content_length_forbidden.md) — Content-Length is sent in a message that is transfer-coded

## Specifications

- [RFC 9112 §6.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.2): Content-Length as framing — the declared length is how a recipient determines where the data and the message end, and the sender-side prohibition on sending it in a message that carries a Transfer-Encoding
- [RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3): The recipient side and the stakes: Transfer-Encoding overrides, a forwarding intermediary must strip the Content-Length, and such a message may be an attempt at request smuggling or response splitting
- [RFC 9113 §8.1.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1.1): HTTP/2 lets a message with content carry Content-Length; the field it forbids is Transfer-Encoding, which no_connection_specific_fields reports
- [RFC 9114 §4.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1): HTTP/3 defines no transfer codings and the Transfer-Encoding field must not be used; no_connection_specific_fields reports it there

## Configuration

```toml
[rules.content_length_vs_transfer_encoding]
enabled = true
```

## Examples

### ✅ Good Message

```http
POST /submit HTTP/1.1
Host: example.com
Content-Length: 15

payload
```

### ❌ Bad Message

```http
POST /submit HTTP/1.1
Host: example.com
Content-Length: 15
Transfer-Encoding: chunked
```
