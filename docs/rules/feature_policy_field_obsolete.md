<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Feature-Policy Field Obsolete

## Description

Reports a response carrying a `Feature-Policy` header field.

**Its own specification renamed it.** Feature Policy became Permissions Policy, whose introduction says so, and the renamed document defines one header field, `Permissions-Policy` (§6.1), written as a Structured Field Dictionary — `camera=(), fullscreen=(self)` where `Feature-Policy` wrote `camera 'none'; fullscreen 'self'`. So a policy in the old field is one the current specification does not read, and moving it is a rewrite into the new syntax rather than a rename of the line.

**Nothing is claimed about browsers.** Which engines still read `Feature-Policy`, and whether one does when `Permissions-Policy` is beside it, is a fact about implementations with no citable source here, so the finding says what the specification supports and no more. When the response carries a `Permissions-Policy` too, the finding says that the current field is already there and the old line can go once the two state the same policy.

**The value is printed, not graded.** Its syntax is one no current document defines, so whether a directive in it is well spelled is not a question this rule asks.

Scope: a response's header section; several field lines are read as one value (RFC 9110 §5.2).

## Violations

- [feature_policy_obsolete](../violations/feature_policy_obsolete.md) — A response writes its policy in Feature-Policy, a field its specification renamed

## Specifications

- [Permissions Policy §1](https://w3c.github.io/webappsec-permissions-policy/#introduction): Introduction, and its note that the document used to be named Feature Policy — the sentence that makes a `Feature-Policy` field one its own specification no longer defines
- [Permissions Policy §6.1](https://w3c.github.io/webappsec-permissions-policy/#permissions-policy-http-header-field): The `Permissions-Policy` HTTP header field: the field a response communicates its policy in, and the only one this document defines

## Configuration

```toml
[rules.feature_policy_field_obsolete]
enabled = true
# The evidence is a renamed specification rather than a keyword addressed to a
# sender, so the finding is advice and the severity says so.
```

## Examples

### ✅ Good (the field the current specification defines)

```http
HTTP/1.1 200 OK
Permissions-Policy: camera=(), fullscreen=(self)
```

### ❌ Bad (the same policy in the field Permissions Policy renamed)

```http
HTTP/1.1 200 OK
Feature-Policy: camera 'none'; fullscreen 'self'
```
