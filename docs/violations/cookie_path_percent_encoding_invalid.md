<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# cookie_path_percent_encoding_invalid

Set-Cookie Path attribute holds a '%' that begins no percent-encoding

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 6265 §5.1.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.4): Paths and path-match — a request-path matches a cookie-path it is identical to, or one it extends at a `/`, so a matching request-path holds every octet of the cookie-path
- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes

## Configuration

```toml
[violations.cookie_path_percent_encoding_invalid]
# Set-Cookie Path attribute holds a '%' that begins no percent-encoding
severity = "info"
```

## Reported By

- [cookie_path_valid](../rules/cookie_path_valid.md)
