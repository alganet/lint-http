<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Content-Digest and Repr-Digest Match What They Cover

## Description

Recomputes each `sha-256` and `sha-512` member of a response's `Content-Digest` and `Repr-Digest` over the octets the capture holds, and reports a member that is not their hash.

**`Content-Digest` covers the content as sent.** RFC 9530 §2 computes it over the actual message content, a content coding included, so a gzip response's digest is of the gzip octets, and a `HEAD` answer's is of empty content (Appendix B.2): one carrying the digest of the representation a `GET` would carry is told the content is empty and that the representation's digest is `Repr-Digest`'s, since RFC 9110 §9.3.2 lets a `HEAD` answer omit a field whose value comes from the content. It is compared wherever the content was captured whole: not where the capture is a prefix, the reading stopped early, or a transfer coding other than `chunked` is still on the octets.

**`Repr-Digest` covers the representation**, which the content is wherever the exchange hands over what `Content-Type` labels, all of it (no `Content-Range`, no `multipart/byteranges`), in no content coding; it is compared there and nowhere else, since a decoder or the rest of the representation would be needed. Either field is read in the header section and in the trailer section, which RFC 9530 §6.4 lets both use.

**What this rule does not decide.** A member whose value is no Byte Sequence or decodes to nothing, and a key naming no registered algorithm, are `digest_header_syntax`'s; only the two registered active algorithms are recomputed. A repeated key is read by the value RFC 9651 keeps, the last. A request's digests are not read.

## Violations

- [digest_value_conflicting](../violations/digest_value_conflicting.md) — A Content-Digest or Repr-Digest member is not the digest of what it covers

## Specifications

- [RFC 9530 §2](https://www.rfc-editor.org/rfc/rfc9530.html#section-2): `Content-Digest`: a Dictionary keyed by hashing algorithm whose values are Byte Sequences
- [RFC 9530 §3](https://www.rfc-editor.org/rfc/rfc9530.html#section-3): `Repr-Digest`: digests of the entire selected representation data

## Configuration

```toml
[rules.digest_and_content_consistent]
enabled = true
```

## Examples

### ✅ Good the SHA-256 of the content as sent

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Digest: sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:

{"hello": "world"}
```

### ❌ Bad a digest of other content

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Digest: sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:

{"hello": "there"}
```
