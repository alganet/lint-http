<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# The Origin's Response Parses

## Description

Reports an origin's answer that no HTTP parser here reads: two differing `Content-Length` lines, a `Content-Length` that is no number, an unparseable status line, a field section over the parser's limit.

**Every other rule reads a message that parsed, so none of them can see this one.** RFC 9112 §6.3 has a proxy that receives a response whose framing it cannot trust close the connection, discard the response and send a 502 in its place, and this proxy does: the record of the exchange holds that 502, marked as the proxy's own, and the parser's reason for refusing the origin's answer. This rule reads the reason. A failure that is no answer at all — a refused connection, a reset before any octet, a timeout — carries no reason and is not reported.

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
