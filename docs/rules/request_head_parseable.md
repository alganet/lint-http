<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# The Client's Request Head Parses

## Description

Reports a request head the client sent that no HTTP parser here reads: an invalid method token, whitespace between a field name and its colon, two differing `Content-Length` lines; or, over HTTP/2, a field name with an uppercase letter, which h2 refuses by closing the connection (RFC 9113 §8.2.1).

**No transaction rule can see it, because no request exists.** The server side of this proxy answers such a head with a 400 before handing anything on, as RFC 9112 §2.2 has a server answer octets that do not match the message grammar, so the exchange leaves no transaction record. The refusal is recorded instead as an event on the connection carrying the parser's reason, and this rule reads that. A head refused only for its size is not recorded, since no HTTP document bounds a field section and that limit is the proxy's; neither is a connection that failed for any reason other than a parse.

**Live traffic only.** The event exists only where this proxy's server side refused a head.

## Violations

- [request_head_malformed](../violations/request_head_malformed.md) — The client sent a request head no HTTP/1.1 parser reads

## Specifications

- [RFC 9112 §2.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.2): Message Parsing — a request-line or field line no parser reads is answered 400, or the message rejected as invalid

## Configuration

```toml
[rules.request_head_parseable]
enabled = true
```
