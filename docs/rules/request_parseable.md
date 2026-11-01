<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# The Client's Request Body Parses

## Description

Reports a client's request body whose framing breaks part-way: a chunk-size line or chunk end no grammar derives, or HTTP/2 DATA summing to other than the `content-length` (RFC 9113 §8.1.1). The field section parsed and was forwarded; the body then stopped deriving from RFC 9112 §7.1's `chunked-body`, and every recipient stops reading at that octet, so the origin would receive the request cut short. This proxy answers such a request with a 400 instead, and keeps the decoder's reason on the record, which is what this rule reads.

**A body that stopped for any other reason is not reported**: a client that went away, a connection reset, a body over this proxy's limits. Each leaves the request body marked as interrupted, with no reason, and none is the client's grammar.

**Live traffic only**, as `response_parseable` is: a record of a broken request body exists only where this proxy read one.

## Violations

- [request_malformed](../violations/request_malformed.md) — The client's request body breaks its chunked framing

## Specifications

- [RFC 9112 §7](https://www.rfc-editor.org/rfc/rfc9112.html#section-7): Transfer Codings — names are case-insensitive and ought to be registered; §7.3 puts registration behind IETF Review, which is why an unrecognised name is a configuration question

## Configuration

```toml
[rules.request_parseable]
enabled = true
```
