<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Request Body Length Accuracy

## Description

Checks that a request's `Content-Length` matches the number of body octets actually observed. RFC 9112 §6.2 makes that number the framing — "the Content-Length field value provides the framing information necessary for determining where the data (and message) ends" — and §6.3 says a recipient that does not receive that many octets "MUST consider the message to be incomplete and close the connection". A mismatch is that message.

**Only when there is no `Transfer-Encoding`.** §6.3 licenses the comparison in exactly those terms: "If a valid Content-Length header field is present *without Transfer-Encoding*, its decimal value defines the expected message body length in octets." When both fields are present the Transfer-Encoding overrides, and the declared length is a number the specification says to disregard — so this rule stays silent. Sending both is its own MUST NOT (§6.2) and `content_length_vs_transfer_encoding` reports it. **That is HTTP/1.x's.** HTTP/2 and HTTP/3 have no transfer codings, so there the field overrides nothing: it is forbidden, `no_connection_specific_fields` reports it, and the length is still the one the content is held to (RFC 9113 §8.1.1, RFC 9114 §4.1.2), so it is still compared.

**Syntax belongs to another rule.** A `Content-Length` that is not a valid `1*DIGIT` — or whose field lines disagree, or which no integer can represent — leaves no number to compare, so this rule declines and `content_length_valid` reports it. That rule is also where §6.3's comma-list allowance lives: `Content-Length: 3, 3` is one value of three, not a malformed field.

**What the comparison is against.** The recorded length counts the octets that streamed through with the transfer coding resolved and any `Content-Encoding` left encoded — which is what `Content-Length` counts too, so the two are directly comparable. Where no body was captured, nothing is claimed — and where the reading of one stopped before its end, nothing is claimed either. An upload the client abandoned leaves an incomplete message on the wire, which is §6.3's business with the recipient, and not a `Content-Length` the client declared wrongly, which is what this finding says; a partial count cannot be told from a genuinely short body, so the comparison declines. This is not the same condition as an over-limit capture, where only the retained prefix is short and the count stays exact.

## Violations

- [content_length_conflicting](../violations/content_length_conflicting.md) — Content-Length disagrees with the octets received

## Specifications

- [RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3): Message body length — item 6 is what licenses this rule at all, and its condition is 'without Transfer-Encoding'; item 3 is why a message carrying both is measured by neither
- [RFC 9112 §6.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.2): Content-Length as framing — the declared length is how a recipient determines where the data and the message end, and the sender-side prohibition on sending it in a message that carries a Transfer-Encoding
- [RFC 9110 §8.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6): Where the field and its `1*DIGIT` grammar are actually defined — the syntax itself is `content_length_valid`'s subject, not this rule's

## Configuration

```toml
[rules.request_body_length_accuracy]
enabled = true
```

## Examples

### ✅ Good

```http
POST /upload HTTP/1.1
Host: example.com
Content-Length: 3

abc
```

### ✅ Good (a comma list of equal values is one value)

```http
POST /upload HTTP/1.1
Host: example.com
Content-Length: 3, 3

abc
```

### ✅ Good (Transfer-Encoding overrides, so nothing here is measured)

```http
POST /upload HTTP/1.1
Host: example.com
Content-Length: 10
Transfer-Encoding: chunked

abc
```

### ❌ Bad (the request is incomplete)

```http
POST /upload HTTP/1.1
Host: example.com
Content-Length: 10

abc
```
