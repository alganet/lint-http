<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# percent_encoding_digits_missing

Percent-encoding stops before its two hexadecimal digits

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**A value that does not derive from the ABNF production it cites.** The production states no keyword; what obliges it is RFC 9110 §2.2 — "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules" — which binds the sender, so a finding here reports at `error` by default.

## Specifications

- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes

## Configuration

```toml
[violations.percent_encoding_digits_missing]
# Percent-encoding stops before its two hexadecimal digits
# GRAMMAR obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [alt_svc_header_syntax](../rules/alt_svc_header_syntax.md)
- [alt_used_valid](../rules/alt_used_valid.md)
- [content_location_and_uri_consistent](../rules/content_location_and_uri_consistent.md)
- [content_security_policy_valid](../rules/content_security_policy_valid.md)
- [digest_challenge_valid](../rules/digest_challenge_valid.md)
- [forwarded_header_valid](../rules/forwarded_header_valid.md)
- [host_header](../rules/host_header.md)
- [http2_pseudo_headers_valid](../rules/http2_pseudo_headers_valid.md)
- [http3_pseudo_headers_valid](../rules/http3_pseudo_headers_valid.md)
- [link_header_valid](../rules/link_header_valid.md)
- [location_header_uri_valid](../rules/location_header_uri_valid.md)
- [problem_details_structure_valid](../rules/problem_details_structure_valid.md)
- [referer_uri_valid](../rules/referer_uri_valid.md)
- [reporting_endpoints_url_valid](../rules/reporting_endpoints_url_valid.md)
- [request_uri_percent_encoding_valid](../rules/request_uri_percent_encoding_valid.md)
- [warning_header_syntax](../rules/warning_header_syntax.md)
- [x_forwarded_consistent](../rules/x_forwarded_consistent.md)
