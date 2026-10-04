<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# cookie_attribute_obsolete

Set-Cookie carries an attribute only RFC 2109 defined

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 6265 §1](https://www.rfc-editor.org/rfc/rfc6265.html#section-1): Introduction — RFC 2109, already obsoleted by RFC 2965, moved to Historic along with it; neither describes the field as it is used
- [RFC 6265 §5.2](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.2): The Set-Cookie Header — the algorithm a user agent MUST use to parse a set-cookie-string: it discards each attribute's leading `;` and removes leading and trailing WSP from the name and value

## Configuration

```toml
[violations.cookie_attribute_obsolete]
# Set-Cookie carries an attribute only RFC 2109 defined
severity = "info"
```

## Reported By

- [cookie_attribute_consistent](../rules/cookie_attribute_consistent.md)
