<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# CSP Nonces Are Unique and Unpredictable

## Description

Reads every `'nonce-…'` source in a directive that takes a source list, in both fields a policy is delivered in, for the two things CSP3 §7.1 asks of the server. A nonce overrides the other restrictions of its directive, so a script carrying it runs whatever else the policy forbids, and the value is only a protection while nobody but the page knows it.

**A new value each time a policy is transmitted.** A nonce an earlier response from the same origin already carried, in either field, is reported at `error`, from the MUST. The deployed shape is a shared cache: a `public` page holding a nonce is stored once and handed to everyone who asks, so the value is no secret from any of them. A `304`, a `206` and an answer to `HEAD` are not compared, on either side: each speaks for a response already stored (RFC 9111 has a cache update a stored response with a `304`'s or a `HEAD` response's header fields), whose markup carries the nonce it was first sent with.

**At least 128 bits.** A value of fewer than 22 characters, not counting `=` padding, is reported at `warn`, from the SHOULD: a `base64-value` character is one of 64, so it holds six bits at most whatever encoding wrote it. A longer value is not judged, since 32 hex digits are 128 bits and nothing on the wire says how a value was made.

A nonce whose value does not derive from `base64-value` is `content_security_policy_valid`'s finding and is not read here.

## Violations

- [content_security_policy_nonce_duplicated](../violations/content_security_policy_nonce_duplicated.md) — A CSP nonce repeats one an earlier response carried
- [content_security_policy_nonce_length_invalid](../violations/content_security_policy_nonce_length_invalid.md) — A CSP nonce is too short to hold 128 bits

## Specifications

- [CSP3 §7.1](https://www.w3.org/TR/CSP3/#security-nonces): Nonce Reuse — a nonce overrides the other restrictions of its directive, so the server generates a unique value each time it transmits a policy, of at least 128 bits before encoding

## Configuration

```toml
[rules.content_security_policy_nonce_valid]
enabled = true
```

## Examples

### ✅ Good (16 random bytes, base64-encoded)

```http
HTTP/1.1 200 OK
Content-Security-Policy: script-src 'nonce-fyv1vOvJPvsY5H+KrabfOg=='
```

### ❌ Bad (8 characters hold 48 bits at most)

```http
HTTP/1.1 200 OK
Content-Security-Policy: script-src 'nonce-v5I1YZKO'
```

### ❌ Bad (a shared cache hands the nonce it stored to the next client)

```http
GET / HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Cache-Control: public, max-age=300
Content-Security-Policy: script-src 'nonce-fyv1vOvJPvsY5H+KrabfOg=='

GET / HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Age: 8
Cache-Control: public, max-age=300
Content-Security-Policy: script-src 'nonce-fyv1vOvJPvsY5H+KrabfOg=='
```
