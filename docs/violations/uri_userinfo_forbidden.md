<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# uri_userinfo_forbidden

An http or https reference carries a userinfo

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9110 §4.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4): Deprecation of userinfo in http(s) URIs — a sender MUST NOT generate the subcomponent and its "@" in an http or https reference sent as a target URI or a field value, and a recipient SHOULD treat its presence as an error, since it is likely there to obscure the authority

## Configuration

```toml
[violations.uri_userinfo_forbidden]
# An http or https reference carries a userinfo
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [content_location_and_uri_consistent](../rules/content_location_and_uri_consistent.md)
- [content_security_policy_valid](../rules/content_security_policy_valid.md)
- [link_header_valid](../rules/link_header_valid.md)
- [location_header_uri_valid](../rules/location_header_uri_valid.md)
- [refresh_header_syntax](../rules/refresh_header_syntax.md)
- [report_to_groups_valid](../rules/report_to_groups_valid.md)
- [reporting_endpoints_url_valid](../rules/reporting_endpoints_url_valid.md)
- [request_target_form_valid](../rules/request_target_form_valid.md)
