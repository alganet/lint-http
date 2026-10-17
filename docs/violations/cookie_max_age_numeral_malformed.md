<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# cookie_max_age_numeral_malformed

Set-Cookie Max-Age is readable but is not non-zero-digit *DIGIT

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

**It departs from that level.** The SHOULD NOT is § 4.1.1's, and the sibling entries that quote it report at `warn` on the strength of it. This one cannot, for the reason `cookie_expires_malformed` cannot: § 5.2.2 is a MUST on the recipient, and it reads every value this entry names, a zero or a negative one as the deletion the sender meant. The sender departed from the grammar and no conforming reader is affected, and `warn` on the web's ordinary way of deleting a cookie is how an operator learns to turn a whole id off.

## Specifications

- [RFC 6265 §4.1.1](https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.1): Set-Cookie syntax — servers SHOULD NOT send a non-conforming Set-Cookie; the `cookie-av` list, where each attribute is written with or without a value, and the `path-value` that excludes control characters and `;`
- [RFC 6265 §5.2.2](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.2.2): The Max-Age attribute — ignored unless it is a `-`-or-DIGIT first character with an all-DIGIT remainder

## Configuration

```toml
[violations.cookie_max_age_numeral_malformed]
# Set-Cookie Max-Age is readable but is not non-zero-digit *DIGIT
# SHOULD obliges the sender, so this defaults to warn.
# Departs from that: The SHOULD NOT is § 4.1.1's, and the sibling entries that quote it report at `warn` on the strength of it. This one cannot, for the reason `cookie_expires_malformed` cannot: § 5.2.2 is a MUST on the recipient, and it reads every value this entry names, a zero or a negative one as the deletion the sender meant. The sender departed from the grammar and no conforming reader is affected, and `warn` on the web's ordinary way of deleting a cookie is how an operator learns to turn a whole id off.
severity = "info"
```

## Reported By

- [cookie_attribute_consistent](../rules/cookie_attribute_consistent.md)
