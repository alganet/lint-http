<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# timing_allow_origin_conflicting

A Timing-Allow-Origin member is an origin no request origin's serialization equals

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [Fetch §4.11](https://fetch.spec.whatwg.org/#concept-tao-check): TAO check — success when the field's values contain `*` or the result of serializing the request origin
- [Resource Timing §3.5.1](https://www.w3.org/TR/resource-timing/#sec-cross-origin-resources): a cross-origin resource failing the timing allow check is an opaque entry, its timing attributes zero

## Configuration

```toml
[violations.timing_allow_origin_conflicting]
# A Timing-Allow-Origin member is an origin no request origin's serialization equals
severity = "warn"
```

## Reported By

- [timing_allow_origin_valid](../rules/timing_allow_origin_valid.md)
