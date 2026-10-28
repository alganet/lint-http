<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_coding_conflicting

A response is coded with a content coding the request's Accept-Encoding did not accept

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 9110 §12.5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.3): The wider Accept-Encoding grammar (`codings = content-coding / "identity" / "*"`), which is why the two headers are checked against different vocabularies

## Configuration

```toml
[violations.content_coding_conflicting]
# A response is coded with a content coding the request's Accept-Encoding did not accept
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [accept_encoding_and_content_encoding_consistent](../rules/accept_encoding_and_content_encoding_consistent.md)
