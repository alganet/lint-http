<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# uri_character_forbidden

Value holds a character no URI is written with

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**A value that does not derive from the ABNF production it cites.** The production states no keyword; what obliges it is RFC 9110 §2.2 — "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules" — which binds the sender, so a finding here reports at `error` by default.

## Specifications

- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed

## Configuration

```toml
[violations.uri_character_forbidden]
# Value holds a character no URI is written with
# GRAMMAR obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [content_location_and_uri_consistent](../rules/content_location_and_uri_consistent.md)
- [content_security_policy_valid](../rules/content_security_policy_valid.md)
- [digest_challenge_valid](../rules/digest_challenge_valid.md)
- [link_header_valid](../rules/link_header_valid.md)
- [location_header_uri_valid](../rules/location_header_uri_valid.md)
- [origin_matching_for_cors](../rules/origin_matching_for_cors.md)
- [problem_details_structure_valid](../rules/problem_details_structure_valid.md)
- [referer_uri_valid](../rules/referer_uri_valid.md)
- [reporting_endpoints_url_valid](../rules/reporting_endpoints_url_valid.md)
- [request_uri_percent_encoding_valid](../rules/request_uri_percent_encoding_valid.md)
- [timing_allow_origin_valid](../rules/timing_allow_origin_valid.md)
