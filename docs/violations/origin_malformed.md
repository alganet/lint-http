<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# origin_malformed

An Origin derives from neither null nor a serialized origin

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**A value that does not derive from the ABNF production it cites.** The production states no keyword; what obliges it is RFC 9110 §2.2 — "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules" — which binds the sender, so a finding here reports at `error` by default.

## Specifications

- [Fetch §3.2](https://fetch.spec.whatwg.org/#origin-header): The `Origin` request header — where a fetch originates from, sent for CORS fetches and for any request whose method is neither GET nor HEAD; its value is `origin-or-null`, one `serialized-origin` or the case-sensitive `null`, which supplants RFC 6454's `origin-list-or-null`

## Configuration

```toml
[violations.origin_malformed]
# An Origin derives from neither null nor a serialized origin
# GRAMMAR obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [origin_matching_for_cors](../rules/origin_matching_for_cors.md)
- [request_origin_header_present_for_cors](../rules/request_origin_header_present_for_cors.md)
- [timing_allow_origin_valid](../rules/timing_allow_origin_valid.md)
