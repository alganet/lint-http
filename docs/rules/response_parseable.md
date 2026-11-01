<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# The Origin's Response Parses

## Description

Reports an origin's answer that no HTTP parser here reads: two differing `Content-Length` lines, a `Content-Length` that is no number, an unparseable status line; an HTTP/2 header block the h2 client rejects as malformed, such as one carrying a connection-specific field or an uppercase field name; or a body whose framing breaks part-way after the head was already forwarded: a chunk-size line or chunk end no grammar derives, or HTTP/2 DATA summing to other than the `content-length` (RFC 9113 §8.1.1).

**Every other rule reads a message that parsed, so none of them can see this one.** RFC 9112 §6.3 has a proxy that receives a response whose framing it cannot trust close the connection, discard the response and send a 502 in its place, and this proxy does: the record of the exchange holds that 502, marked as the proxy's own, and the parser's reason for refusing the origin's answer. RFC 9113 §8.1.1 asks the same of an HTTP/2 intermediary. This rule reads the reason. A failure that is no answer at all — a refused connection, a reset before any octet, a timeout — carries no reason and is not reported, and neither does an answer refused only for its size, since no HTTP document bounds a field section and that limit is the proxy's.

**Live traffic only.** A capture written by something other than this proxy holds whatever its writer parsed, and a record of an unparseable answer exists only where this proxy refused one.

## Violations

- [response_malformed](../violations/response_malformed.md) — The origin answered with a response no HTTP parser here reads

## Specifications

- [RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3): Why differing values are an error and why a single field line may carry a comma-separated list, provided every member is valid and identical

## Configuration

```toml
[rules.response_parseable]
enabled = true
```
