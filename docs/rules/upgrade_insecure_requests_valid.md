<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Upgrade-Insecure-Requests Is 1

## Description

Reads an `Upgrade-Insecure-Requests` request header for the one value the W3C Upgrade Insecure Requests document's grammar writes: `"Upgrade-Insecure-Requests:" *WSP "1" *WSP` (§3.2.1). A value other than `1` — `yes`, `0`, `true`, nothing at all — derives from no production, and a server keying its upgrade on the field reads no preference from it. Spaces and tabs beside the `1` are the grammar's own and are not reported.

**What this rule does not decide.** A field written on two lines is `singleton_fields_not_repeated`'s finding, since the grammar has no list and two lines join to `1, 1`; such a field is not read here. Whether a user agent should have sent the field — §3.2.1's requirements on requests for a priori insecure URLs and for HSTS hosts — depends on the user agent's HSTS state, which no message carries.

## Violations

- [upgrade_insecure_requests_malformed](../violations/upgrade_insecure_requests_malformed.md) — Upgrade-Insecure-Requests carries a value other than 1

## Specifications

- [Upgrade Insecure Requests §3.2.1](https://www.w3.org/TR/upgrade-insecure-requests/#preference): The Upgrade-Insecure-Requests HTTP Request Header Field — `*WSP "1" *WSP`, a client's preference for an encrypted and authenticated response

## Configuration

```toml
[rules.upgrade_insecure_requests_valid]
enabled = true
```

## Examples

### ✅ Good

```http
GET / HTTP/1.1
Upgrade-Insecure-Requests: 1
```

### ❌ Bad a value the grammar does not write, which states no preference

```http
GET / HTTP/1.1
Upgrade-Insecure-Requests: yes
```
