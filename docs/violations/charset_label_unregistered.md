<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# charset_label_unregistered

A charset label the Encoding Standard reads is not in the IANA registry

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9110 §8.3.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.2): Charset: what the parameter means, that names are matched case-insensitively, and the "ought to be registered" guidance that motivates this rule — guidance, not a requirement, and not something this rule verifies
- [Encoding §4.2](https://encoding.spec.whatwg.org/#names-and-labels): Names and labels — the table of encodings and the labels user agents must support, and the algorithm that gets an encoding from a label

## Configuration

```toml
[violations.charset_label_unregistered]
# A charset label the Encoding Standard reads is not in the IANA registry
severity = "info"
```

## Reported By

- [charset_registered](../rules/charset_registered.md)
