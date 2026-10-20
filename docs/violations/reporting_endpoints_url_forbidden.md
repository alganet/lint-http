<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# reporting_endpoints_url_forbidden

A Reporting-Endpoints endpoint names a URL that is not potentially trustworthy

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [Reporting API §3.2](https://www.w3.org/TR/reporting-1/#header): `Reporting-Endpoints` — a Dictionary whose every member is an endpoint, defined by a String Item interpreted as a URI-reference; the entry value MUST be a string, and the URL it represents MUST be potentially trustworthy

## Configuration

```toml
[violations.reporting_endpoints_url_forbidden]
# A Reporting-Endpoints endpoint names a URL that is not potentially trustworthy
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [reporting_endpoints_url_valid](../rules/reporting_endpoints_url_valid.md)
