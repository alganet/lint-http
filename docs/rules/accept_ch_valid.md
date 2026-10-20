<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Accept-CH Members Are Tokens

## Description

Reads each member of an `Accept-CH` response header for the type RFC 8942 §3.1 gives it: "Its value MUST be an sf-list (Section 3.1 of [RFC8941]) whose members are Tokens". A member of another type — a hint written as a String, an Inner List of hints, a number — is reported, with the Token to write, since a user agent matching the members against the hints it knows finds none there.

**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s finding, and a field that does not parse is not read here. Whether a Token names a hint any document defines is not read, and neither is §3.1's sentence that a user agent ignores the opt-in over a transport that is not secure.

## Violations

- [accept_ch_member_invalid](../violations/accept_ch_member_invalid.md) — An Accept-CH member is not a Token

## Specifications

- [RFC 8942 §3.1](https://www.rfc-editor.org/rfc/rfc8942.html#section-3.1): The Accept-CH Response Header Field — its value MUST be an sf-list whose members are Tokens, each a hint the server opts in to receive

## Configuration

```toml
[rules.accept_ch_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-UA-Model, Sec-CH-UA-Platform-Version
```

### ❌ Bad a hint written as a String

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-UA-Platform, "Sec-CH-UA-Model"
```

### ❌ Bad hints grouped in an Inner List

```http
HTTP/1.1 200 OK
Accept-CH: (Sec-CH-UA-Platform Sec-CH-UA-Model)
```
