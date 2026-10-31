<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Cache-Status Members and Parameters Typed

## Description

Reads each member of a `Cache-Status` field against the types RFC 9211 gives it.

**The identifier.** §2 has each List member identify the cache that inserted it, and "this identifier MUST be a String or Token". A member that is a number, a Boolean, a Byte Sequence or an Inner List — `Cache-Status: 1; hit` — is reported.

**The parameters.** §2.1 to §2.8 each give one parameter its type: `hit`, `stored` and `collapsed` a Boolean, `fwd` a Token, `fwd-status` and `ttl` an Integer, `key` a String, `detail` a String or a Token. A parameter written with no `=` is the Boolean true, which only the three Boolean parameters may be. So `ttl="10"`, `hit=1`, `fwd="miss"` and a bare `ttl` are each reported, with what was written and what to write. Every parameter written is read, an earlier one of a repeated key included.

**Why it matters though the field parses.** Each of those values is a legal List member, so the field is read; RFC 9651 §2.2 then has a recipient ignore the entire field when a constraint its definition sets is violated, and RFC 9211 defines no other handling, so every cache's report in the field is lost.

**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s finding, and a field that does not parse is not read here. A parameter no definition names is an extension and is not judged, and neither is which `fwd` reason is written: §2.2 lists reasons without closing the set. Nor is a `fwd-status`, `stored` or `collapsed` on a member with no `fwd`: §2.3, §2.5 and §2.6 each say the parameter "is only meaningful when fwd is present", which tells a reader what to make of it and asks nothing of the cache that wrote it. 

**A `hit` beside a `fwd`.** §2.1 calls the two exclusive: a true `hit` says the request was not forwarded, and `fwd` says it went forward and why. A member carrying both is reported at `warn`, as a contradiction for the cache's operator to resolve, since the sentence's "should" is lowercase and states no requirement. A `hit=?0` beside a `fwd` agrees with it, and where a key is written twice the last value, the one RFC 9651 §4.2.3.2 keeps, is read.

## Violations

- [cache_status_member_invalid](../violations/cache_status_member_invalid.md) — A Cache-Status member identifies its cache with something other than a String or Token
- [cache_status_parameter_conflicting](../violations/cache_status_parameter_conflicting.md) — A Cache-Status member says its cache both satisfied the request and forwarded it
- [cache_status_parameter_invalid](../violations/cache_status_parameter_invalid.md) — A Cache-Status parameter is written in a type its definition does not give it

## Specifications

- [RFC 9211 §2](https://www.rfc-editor.org/rfc/rfc9211.html#section-2): The Cache-Status HTTP Response Header Field — a List whose members each identify a cache, an identifier that MUST be a String or Token, and the eight parameters (hit, fwd, fwd-status, ttl, stored, collapsed, key, detail) with the type of each
- [RFC 9651 §2.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-2.2): Error Handling — a field that fails parsing is ignored, and so is one whose field-specific constraints are violated, unless its definition defines other handling

## Configuration

```toml
[rules.cache_status_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Cache-Status: OriginCache; hit; ttl=1100, "CDN Company Here"; fwd=uri-miss; stored; key="/a"
```

### ❌ Bad a remaining lifetime written as a String, so a recipient ignores the field

```http
HTTP/1.1 200 OK
Cache-Status: ExampleCache; hit; ttl="10"
```

### ❌ Bad a member saying its cache both satisfied the request and forwarded it

```http
HTTP/1.1 200 OK
Cache-Status: ExampleCache; hit; fwd=uri-miss
```

### ❌ Bad a cache identified by an Integer, where § 2 requires a String or Token

```http
HTTP/1.1 200 OK
Cache-Status: 1; hit
```
