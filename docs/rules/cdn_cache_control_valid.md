<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# CDN-Cache-Control Directive Values Typed

## Description

Reads each directive of a `CDN-Cache-Control` field against the Structured Fields type its `Cache-Control` definition infers.

**RFC 9213 §2.1 maps every directive's value onto a type and binds the sender to it**: "Implementations MUST NOT generate values that violate these inferred constraints on the cache directive's value." `max-age`, `s-maxage`, `stale-while-revalidate` and `stale-if-error` are `delta-seconds`, a non-negative Integer; a directive defined with no argument — `no-store`, `must-revalidate`, `public`, `immutable` and the rest — is the Boolean true, which a member written with no `=` already is; `no-cache` and `private` are the Boolean true or a String listing field names. So `max-age="3600"`, `max-age=3600.0`, `no-store=1`, `no-store=?0` and `private=set-cookie` are each reported, with what was written and what to write.

**Why it matters though the field parses.** Each of those values is a legal Dictionary member, so the field is read; §2.1's next sentence has a CDN not consume a value that violates its directive's type, so the directive is lost while the field still stands in for `Cache-Control` on the caches that read it.

**What this rule does not decide.** Whether the field parses as a Dictionary is `structured_headers_valid`'s finding, and a field that does not parse is not read here. A directive no document this crate cites defines infers no type here, and is not judged. Parameters on a directive are ignored, as §2.1 has a cache ignore them. Only the registered `CDN-Cache-Control` is read: §2.4 forbids treating the `-Cache-Control` suffix as what makes a field a targeted one.

## Violations

- [cdn_cache_control_directive_invalid](../violations/cdn_cache_control_directive_invalid.md) — A CDN-Cache-Control directive's value violates the type its definition infers

## Specifications

- [RFC 9213 §2.1](https://www.rfc-editor.org/rfc/rfc9213.html#section-2.1): Parsing targeted fields — a Dictionary whose members are cache directives, each value mapped onto the Structured Fields type its directive infers, and a sender bound not to generate any other
- [RFC 9111 §5.2.2.1](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.1): `max-age` response directive — the argument uses the token form, and a sender MUST NOT generate the quoted-string form
- [RFC 9111 §5.2.2.4](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.4): no-cache — the unqualified form's prohibition on reuse without forwarding for validation, the argument syntax `#field-name`, the qualified form defined as an argument listing one or more field names, and the Note that caches often handle it as an unqualified no-cache
- [RFC 9111 §5.2.2.5](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.5): `no-store` — a cache MUST NOT store any part of the request or the response, and MUST NOT use the response to satisfy another request
- [RFC 9111 §5.2.2.7](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.7): private — the unqualified form's prohibition on a shared cache storing the response at all, the argument syntax `#field-name`, the qualified form defined as an argument listing one or more field names, and the Note that caches often handle it as an unqualified private

## Configuration

```toml
[rules.cdn_cache_control_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
CDN-Cache-Control: max-age=3600, stale-while-revalidate=60, no-cache="set-cookie"
```

### ❌ Bad a lifetime written as a String is one a CDN does not consume

```http
HTTP/1.1 200 OK
CDN-Cache-Control: max-age="3600"
```

### ❌ Bad no-store is the Boolean true, and `=1` makes it an Integer

```http
HTTP/1.1 200 OK
CDN-Cache-Control: no-store=1
```
