<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Content Transfer Encoding Valid

## Description

Flags any `Content-Transfer-Encoding` header in an HTTP message. HTTP does not use this field: it belongs to MIME, and a gateway from a MIME-compliant protocol is required to remove it before the message reaches an HTTP client, so one arriving over HTTP means that removal did not happen.

The consequence is silent corruption rather than a mere style problem — an HTTP recipient ignores the field, so a body that was (say) base64-encoded for MIME transport is read without being decoded.

**Except for the identity mechanisms.** `7bit`, `8bit` and `binary` mean no transformation was performed (RFC 2045 §6.2), so a recipient ignoring the field reads the content exactly as meant; a download script writing `Content-Transfer-Encoding: binary` corrupts nothing. Those are reported under `content_transfer_encoding_redundant`, at `info`: the field still means nothing in HTTP and can be removed.

The value is reported as detail: a single `token` naming one of `7bit`, `8bit`, `binary`, `quoted-printable`, `base64` (case-insensitive), or a private `x-` mechanism, is well-formed MIME — but being well-formed MIME does not make the field belong in HTTP.

## Violations

- [content_transfer_encoding_forbidden](../violations/content_transfer_encoding_forbidden.md) — A MIME field HTTP does not use survived into an HTTP message
- [content_transfer_encoding_redundant](../violations/content_transfer_encoding_redundant.md) — A MIME field HTTP does not use names the identity transformation

## Specifications

- [RFC 9112 §B.5](https://www.rfc-editor.org/rfc/rfc9112.html#appendix-B.5): Why the field is reported at all: HTTP does not use Content-Transfer-Encoding, and gateways from MIME-compliant protocols must remove it
- [RFC 2045 §5.1](https://www.rfc-editor.org/rfc/rfc2045.html#section-5.1): The `token` an `x-token` is made of, and the fifteen `tspecials` it excludes — `(` `)` `<` `>` `@` `,` `;` `:` `\` `"` `/` `[` `]` `?` `=`. This is not HTTP's `token`: MIME subtracts those delimiters from the visible US-ASCII and keeps `{` and `}`, which `tchar` does not admit
- [RFC 2045 §6.1](https://www.rfc-editor.org/rfc/rfc2045.html#section-6.1): The MIME `mechanism` grammar the value is described against — five named encodings plus `ietf-token` / `x-token`, all case-insensitive
- [RFC 2045 §6.2](https://www.rfc-editor.org/rfc/rfc2045.html#section-6.2): `7bit`, `8bit` and `binary` all mean the identity transformation: they name the domain of the data and encode nothing
- [RFC 2045 §6.3](https://www.rfc-editor.org/rfc/rfc2045.html#section-6.3): Private mechanisms must be spelled with an `X-` prefix, which is why an `x-` value is well-formed MIME rather than an unrecognized one

## Configuration

```toml
[rules.content_transfer_encoding_valid]
enabled = true
```

## Examples

### ✅ Good HTTP carries no transfer encoding of its own here

```http
HTTP/1.1 200 OK
Content-Type: application/octet-stream

<response body>
```

### ❌ Bad well-formed MIME, but HTTP does not use the field

```http
HTTP/1.1 200 OK
Content-Transfer-Encoding: base64

<response body>
```

### ❌ Bad an identity mechanism: the field means nothing in HTTP and the content is as written, reported at `info`

```http
HTTP/1.1 200 OK
Content-Type: application/octet-stream
Content-Transfer-Encoding: binary

<response body>
```

### ❌ Bad not a MIME mechanism either

```http
HTTP/1.1 200 OK
Content-Transfer-Encoding: no-such-mechanism

<response body>
```
