<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Content-Encoding Is One the Request Accepted

## Description

Reads each content coding a response applied against the `Accept-Encoding` its request sent, by RFC 9110 §12.5.3's test: a listed coding is acceptable unless its weight is 0, which §12.4.2 makes "not acceptable"; a coding not listed is acceptable only under a `*` whose weight is not 0; and an empty field wants no coding at all. A coding the request did not accept is reported at `warn` where the request accepted the uncoded representation, since §12.5.3 has the origin send that when no acceptable coding is available.

`x-gzip` and `x-compress` are read as `gzip` and `compress`, as §8.4.1 has a recipient read them. **Not read:** a request with no `Accept-Encoding`, which accepts any coding; and one that refused the uncoded representation too (`identity;q=0`, or `*;q=0` with no entry for `identity`), the case the sentence leaves open. A `Content-Encoding` member that names no coding (`*`, or a name no `token` admits) is `content_encoding_registered`'s finding and is read past. A weight that is no `qvalue` is ignored, leaving its member at the default weight of 1, as `accept_and_content_type_negotiation` reads one. A `204`, `205` or `304`, which carries no content to code, is not read either; a `HEAD` is, since its fields say what its `GET`'s would be.

## Violations

- [content_coding_conflicting](../violations/content_coding_conflicting.md) — A response is coded with a content coding the request's Accept-Encoding did not accept

## Specifications

- [RFC 9110 §12.5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.3): The wider Accept-Encoding grammar (`codings = content-coding / "identity" / "*"`), which is why the two headers are checked against different vocabularies
- [RFC 9110 §12.4.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.4.2): Quality Values — `weight = OWS ";" OWS "q=" qvalue`, the `qvalue` production and its three-digit fraction, the case-insensitive `q` parameter name, and what a weight of zero means

## Configuration

```toml
[rules.accept_encoding_and_content_encoding_consistent]
enabled = true
```

## Examples

### ✅ Good

```http
GET / HTTP/1.1
Host: example.com
Accept-Encoding: gzip;q=0, identity

HTTP/1.1 200 OK
Content-Type: text/html
```

### ❌ Bad (gzip was refused with a weight of 0)

```http
GET / HTTP/1.1
Host: example.com
Accept-Encoding: gzip;q=0, identity

HTTP/1.1 200 OK
Content-Type: text/html
Content-Encoding: gzip
```
