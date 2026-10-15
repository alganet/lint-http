<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# permissions_policy_report_to_malformed

A directive's report-to parameter is not a Token

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

**It departs from that level.** The must is § 5.2's and binds the sender, so the value breaks a requirement. What it costs is the endpoint alone: the allowlist beside it is applied as written, so what is lost is the reports of the times the policy bites — the low end of the bracket `cross_origin_opener_policy_report_to_malformed` argues its own level in.

## Specifications

- [Permissions Policy](https://w3c.github.io/webappsec-permissions-policy/#structured-header-serialization): §5.2 Structured header serialization — the production this subject answers for. Not §5.1, which is the HTML attribute and has a feature-identifier grammar of its own

## Configuration

```toml
[violations.permissions_policy_report_to_malformed]
# A directive's report-to parameter is not a Token
# MUST obliges the sender, so this defaults to error.
# Departs from that: The must is § 5.2's and binds the sender, so the value breaks a requirement. What it costs is the endpoint alone: the allowlist beside it is applied as written, so what is lost is the reports of the times the policy bites — the low end of the bracket `cross_origin_opener_policy_report_to_malformed` argues its own level in.
severity = "info"
```

## Reported By

- [permissions_policy_directives_valid](../rules/permissions_policy_directives_valid.md)
