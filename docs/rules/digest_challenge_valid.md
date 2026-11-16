<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Digest Challenge Valid

## Description

Reports a `Digest` challenge that writes one of its parameters in the syntax RFC 7616 §3.3 refuses for it. The section closes with two sentences: "For historical reasons, a sender MUST only generate the quoted string syntax values for the following parameters: realm, domain, nonce, opaque, and qop", and "For historical reasons, a sender MUST NOT generate the quoted string syntax values for the following parameters: stale and algorithm".

**The lists are the challenge's, not the credential's.** §3.4 writes the same pair of sentences about what a client sends back, over a different set of names — and `qop` is on the opposite side of each: a server must quote it, a client must not. `digest_auth_valid` enforces §3.4 over `Authorization` and `Proxy-Authorization`; this rule enforces §3.3 over `WWW-Authenticate` and `Proxy-Authenticate`, and neither answers for the other.

**Both spellings derive from the grammar**, which is why this is a rule and not a parse error: §11.2's `auth-param` offers `token / quoted-string` for every value, and RFC 7616 removes the choice per parameter for reasons it states outright. What it costs a sender is that recipients of these parameters were deployed against one spelling each.

**And §3.7's MUST over the challenges beside each other**: "If the server responds with multiple challenges, then each one of these challenges MUST use a different digest algorithm." It is read per realm, because RFC 9110 §11.5 lets one response challenge for several realms with one scheme: two Digest challenges for one realm naming one algorithm (an absent `algorithm` is MD5) are reported, as true under either reading, and two realms each offering MD5 are not. Realms and algorithm names are compared as written.

**And three values.** §3.3 also says `charset`'s only allowed value is "UTF-8" and that `userhash` is "true" or "false"; a value outside those is reported at `warn`, compared without regard to case. `domain` is a space-separated list of URIs, and each is read in the URI alphabet, as every other reference field's value is (RFC 3986 §2, §2.1, §3.2.2 and §3.5).

**And one name.** An `algorithm` the IANA Hash Algorithms for HTTP Digest Authentication registry does not list, alone or as its `-sess` variant (§6.1), is reported at `warn`: §3.3 has a client that does not understand it ignore the challenge. Names are compared without regard to case, since RFC 7616 says nothing of it.

**And one absence.** §3.3 says of `qop` that "This parameter MUST be used by all implementations": RFC 2617 left it optional only for RFC 2069's sake, and RFC 7616 drops that compatibility, so a Digest challenge with no `qop`, or `Digest` alone, is reported. A client answering one can only compute RFC 2069's response, with no client nonce and no nonce count.

**A parameter written with nothing after its `=` is not read here either.** It has no spelling to correct, and `auth_param_value_empty` already names it, so `nonce=` draws that finding and not this one beside it.

## Violations

- [digest_challenge_algorithm_duplicated](../violations/digest_challenge_algorithm_duplicated.md) — Two Digest challenges for one realm offer the same algorithm
- [digest_challenge_algorithm_unregistered](../violations/digest_challenge_algorithm_unregistered.md) — A Digest challenge names an algorithm the registry does not list
- [digest_challenge_parameter_invalid](../violations/digest_challenge_parameter_invalid.md) — A Digest challenge parameter carries a value RFC 7616 does not give it
- [digest_challenge_qop_missing](../violations/digest_challenge_qop_missing.md) — A Digest challenge offers no qop
- [digest_challenge_quoting_invalid](../violations/digest_challenge_quoting_invalid.md) — A Digest challenge parameter is written in the syntax its definition refuses
- [percent_encoding_digits_missing](../violations/percent_encoding_digits_missing.md) — Percent-encoding stops before its two hexadecimal digits
- [percent_encoding_malformed](../violations/percent_encoding_malformed.md) — Percent-encoding is not two hexadecimal digits
- [uri_bracket_forbidden](../violations/uri_bracket_forbidden.md) — Path, query or fragment holds a square bracket
- [uri_character_forbidden](../violations/uri_character_forbidden.md) — Value holds a character no URI is written with
- [uri_fragment_character_forbidden](../violations/uri_fragment_character_forbidden.md) — A fragment holds a number sign of its own

## Specifications

- [RFC 7616 §3.3](https://www.rfc-editor.org/rfc/rfc7616.html#section-3.3): The WWW-Authenticate Response Header Field — the parameters a Digest challenge may carry, and the two lists saying which of them must and must not be written as a quoted-string
- [RFC 7616 §3.7](https://www.rfc-editor.org/rfc/rfc7616.html#section-3.7): Hash Algorithms for HTTP Digest Authentication — a server offering several Digest challenges MUST use a different digest algorithm in each and MUST list them most preferred first; a client SHOULD use the first it supports
- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed
- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes
- [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2): Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere
- [RFC 3986 §3.5](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.5): Fragment: indicated by a number sign and terminated by the end of the URI; separated from the rest of the URI before a dereference and resolved solely by the user agent

## Configuration

```toml
[rules.digest_challenge_valid]
enabled = true
```

## Examples

### ✅ Good (every parameter on the side its own list puts it)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Digest realm="users", nonce="abc", qop="auth", stale=false, algorithm=SHA-256
```

### ❌ Bad (a nonce the section admits only as a quoted-string)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Digest realm="users", nonce=abc, qop="auth"
```

### ❌ Bad (qop is quoted in a challenge and unquoted in credentials)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Digest realm="users", nonce="abc", qop=auth
```

### ❌ Bad (and the list pointing the other way)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Digest realm="users", nonce="abc", qop="auth", stale="true"
```

### ❌ Bad (two challenges for one realm, both MD5 by default: § 3.7 gives each its own algorithm)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Digest realm="users", nonce="a", qop="auth"
WWW-Authenticate: Digest realm="users", nonce="b", qop="auth"
```

### ❌ Bad (no qop: RFC 7616 has every implementation use it)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Digest realm="users", nonce="abc"
```

### ❌ Bad (an algorithm the registry does not list: a client ignores the challenge)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Digest realm="users", nonce="abc", qop="auth", algorithm=SHA-512
```

### ❌ Bad (charset's only allowed value is UTF-8)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Digest realm="users", nonce="abc", qop="auth", charset=ISO-8859-1
```

### ✅ Good (one realm, an algorithm per challenge, most preferred first)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Digest realm="users", nonce="a", qop="auth", algorithm=SHA-256
WWW-Authenticate: Digest realm="users", nonce="b", qop="auth", algorithm=MD5
```
