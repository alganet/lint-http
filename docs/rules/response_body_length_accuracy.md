<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Response Body Length Accuracy

## Description

Checks that a response's `Content-Length` matches the number of body octets actually observed. RFC 9112 §6.2 makes that value the framing — "necessary for determining where the data (and message) ends" — and RFC 9110 §8.6 says why a proxy in particular must care: "a sender MUST NOT forward a message with a Content-Length header field value that is known to be incorrect". A length that disagrees with the framing is how response splitting reaches the next hop.

**RFC 9112 §6.3 lists eight ways a body length is determined, in precedence order, and this rule is item 6.** The items above it are the reason most of what follows is an exemption rather than a check:

- *Item 1* — a response to `HEAD`, and any `1xx`, `204` or `304`, ends at the blank line "regardless of the header fields present". Its `Content-Length` describes a body that was deliberately not sent: §8.6 requires, in a MUST, that a HEAD response's value equal what a `GET` would have returned, and a 304's equal what a `200` would have. Comparing either against zero captured octets reports a conforming response, so these are not measured here. Whether the value matches what a GET *would* have returned needs two transactions; `head_response_headers_match_get` has them. What item 1 *does* say about these is checkable and is checked: there must be no body at all, so a `204` that answered with content is reported for the body's existence rather than for any mismatch. Nothing else looks — the rule covering these statuses reads the header fields that advertise a body, not the body.
- *Item 2* — a `2xx` to `CONNECT` becomes a tunnel, and a client "MUST ignore any Content-Length or Transfer-Encoding header fields received in such a message".
- *Item 3* — when `Transfer-Encoding` is also present it overrides, so the declared length is disregarded. Carrying both is its own MUST NOT (§6.2) and `content_length_vs_transfer_encoding` reports it. That is HTTP/1.x's: HTTP/2 and HTTP/3 have no transfer codings, the field is forbidden there and `no_connection_specific_fields` reports it, and a length that disagrees with the content makes the message malformed (RFC 9113 §8.1.1, RFC 9114 §4.1.2) — so on those versions the length is still compared.
- *Item 8* — a response with no declared length is close-delimited; there is nothing to compare.

**Syntax belongs to another rule.** A value that is not `1*DIGIT`, or whose field lines disagree, leaves no number to compare, so this rule declines and `content_length_valid` reports it. That rule also implements §6.3's allowance for `Content-Length: 42, 42` — a comma list of equal values is one value, not a malformed field.

**What the comparison is against.** The recorded length counts octets that streamed through with the transfer coding resolved and any `Content-Encoding` left encoded — which is what `Content-Length` counts. Where no body was captured, nothing is claimed — and where the reading of one stopped before its end, nothing is claimed either. A client that abandons a download leaves a count of the octets that arrived rather than a measure of the body, and the shortfall is the reading's, not the sender's; a partial count cannot be told from a genuinely short body, so the comparison declines. This is not the same condition as an over-limit capture, where only the retained prefix is short and the count stays exact.

## Violations

- [content_length_conflicting](../violations/content_length_conflicting.md) — Content-Length disagrees with the octets received
- [method_head_content_forbidden](../violations/method_head_content_forbidden.md) — A response to HEAD carries content octets

## Specifications

- [RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3): Message body length, in precedence order — this rule is item 6, and items 1, 2 and 3 are why most responses are exempt rather than checked
- [RFC 9110 §8.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6): Content-Length: the field, its grammar, the MUSTs that make a HEAD or 304 response's value describe a body it did not send, and the MUST NOT against forwarding a value known to be incorrect — this rule's reason to exist
- [RFC 9112 §6.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.2): Content-Length as framing — the declared length is how a recipient determines where the data and the message end, and the sender-side prohibition on sending it in a message that carries a Transfer-Encoding
- [RFC 9110 §9.3.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2): HEAD — the SHOULD to send the same header fields a GET would have carried, the MAY that excuses fields whose value is determined only while generating the content, and GET's content paragraph repeated word for word

## Configuration

```toml
[rules.response_body_length_accuracy]
enabled = true
```

## Examples

### ✅ Good

```http
GET /x HTTP/1.1

HTTP/1.1 200 OK
Content-Length: 3

abc
```

### ✅ Good (a HEAD response declares what a GET would have returned)

```http
HEAD /large.iso HTTP/1.1

HTTP/1.1 200 OK
Content-Length: 1048576
```

### ✅ Good (304 declares what a 200 would have returned)

```http
GET /x HTTP/1.1

HTTP/1.1 304 Not Modified
Content-Length: 1024
```

### ✅ Good (Transfer-Encoding overrides, so nothing here is measured)

```http
GET /x HTTP/1.1

HTTP/1.1 200 OK
Content-Length: 10
Transfer-Encoding: chunked

abc
```

### ❌ Bad (the response is incomplete, and must not be forwarded)

```http
GET /x HTTP/1.1

HTTP/1.1 200 OK
Content-Length: 10

abc
```

### ❌ Bad (a HEAD response must send no content, and nothing here declares a length to notice it by)

```http
HEAD /x HTTP/1.1

HTTP/1.1 200 OK
Transfer-Encoding: chunked

abc
```
