<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Sec-Purpose Is a Token

## Description

Reads a `Sec-Purpose` request header for the type Fetch §3.8 gives it: "a structured header whose value must be a token". Fetch writes its keywords in lower case, as the Infra Standard it depends on has every WHATWG document do, so the sentence binds the user agent sending the request. A value that parses as an Item of another type — `"prefetch"` written as a String, a number, a Boolean — is reported, with the Token to write.

**What this rule does not decide.** Whether the field parses as an Item is `structured_headers_valid`'s finding, and a field that does not parse is not read here; neither is a field written on two lines, which is that rule's too. Which Token is written is not judged: §3.8 says the sole token defined is `prefetch` and attaches no keyword to it. Parameters on the Item are not read, since §3.8 defines none.

## Violations

- [sec_purpose_value_invalid](../violations/sec_purpose_value_invalid.md) — Sec-Purpose is not a Token

## Specifications

- [Fetch §3.8](https://fetch.spec.whatwg.org/#sec-purpose-header): `Sec-Purpose` — a structured header whose value must be a token; the sole token defined is `prefetch`

## Configuration

```toml
[rules.sec_purpose_valid]
enabled = true
```

## Examples

### ✅ Good

```http
GET /next HTTP/1.1
Sec-Purpose: prefetch
```

### ❌ Bad the defined token written as a String

```http
GET /next HTTP/1.1
Sec-Purpose: "prefetch"
```
