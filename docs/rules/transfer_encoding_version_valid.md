<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Transfer-Encoding and HTTP/1.0

## Description

Reads `Transfer-Encoding` against the HTTP/1.0 side of an exchange. The coding was added in HTTP/1.1, and RFC 9112 §6.1 says so twice.

**A response to an HTTP/1.0 request.** "A server MUST NOT send a response containing Transfer-Encoding unless the corresponding request indicates HTTP/1.1 (or later minor revisions)." An HTTP/1.0 client is assumed not to undo a transfer coding, and reads the chunk framing as content. Reported at `error`.

**An HTTP/1.0 message carrying the field**, a request or a response to an HTTP/1.1 request. "A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the message as if the framing is faulty, even if a Content-Length is present, and close the connection after processing the message." So the message is misread whatever its sender meant; reported at `error` with no strength, since the sentence binds the recipient and a client's own MUST NOT turns on whether it knows the server handles HTTP/1.1, which no message shows.

**What this rule does not decide.** HTTP/2 and HTTP/3 have no `Transfer-Encoding` at all, and the field there is `no_connection_specific_fields`'s finding. The order and the repetition of codings are `transfer_encoding_chunked_final`'s.

## Violations

- [transfer_encoding_version_conflicting](../violations/transfer_encoding_version_conflicting.md) — An HTTP/1.0 message carries Transfer-Encoding
- [transfer_encoding_version_forbidden](../violations/transfer_encoding_version_forbidden.md) — A response to an HTTP/1.0 request carries Transfer-Encoding

## Specifications

- [RFC 9112 §6.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1): Transfer-Encoding — every requirement this rule enforces is here: chunked at most once, and chunked last (unconditionally for requests, or the connection closes for responses)

## Configuration

```toml
[rules.transfer_encoding_version_valid]
enabled = true
```

## Examples

### ❌ Bad (a chunked response to an HTTP/1.0 request)

```http
> GET / HTTP/1.0

< HTTP/1.1 200 OK
< Transfer-Encoding: chunked
```

### ❌ Bad (an HTTP/1.0 request its recipient reads as faulty framing)

```http
POST /upload HTTP/1.0
Transfer-Encoding: chunked
```
