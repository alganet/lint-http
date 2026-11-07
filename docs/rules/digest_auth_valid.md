<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Digest Auth Valid

## Description

Digest credentials must include the required auth-params, each spelled as RFC 7616 says. This rule checks a `Digest` credential for the parameters it cannot be verified without (`username`, `realm`, `nonce`, `uri`, `response`) and for the spelling RFC 7616 gives each of them, in either field that carries one. Whether each parameter is an `auth-param` at all -- a `token` name, an `=`, a `token` or `quoted-string` value -- is RFC 9110 §11.2's grammar, and `authorization_credentials_valid` reads it in every credential, Digest's included, so it is not reported here a second time. RFC 7616 §3.8 gives the scheme's proxy half a section of its own and says the client *"MUST then reissue the request with a Proxy-Authorization header field, with parameters as specified for the Authorization header field"*, so a `Proxy-Authorization: Digest ...` is read by the same parameters and each finding names the field it read.

**`cnonce` and `nc` are demanded exactly where the credential's own `qop` makes the demand observable.** RFC 7616 §3.4 marks each *"MUST be used by all implementations"*; RFC 2617 computes a qop-less response without either and makes both conditional on a qop directive. A credential that carries `qop` is inside both documents' requirements at once — and both compute the `response` value over `cnonce` and `nc`, so their absence leaves the credential unverifiable by the recipient it was written for. A credential with no `qop` is RFC 2617's older shape and neither is demanded of it: RFC 7616 alone would ask for them, but rejecting the qop-less form outright would reject credentials the obsolete document defines and deployed servers still verify, and no observable line short of `qop` separates the two vintages.

**§3.4's two per-parameter quoting MUSTs are enforced in both directions.** A sender *"MUST only generate the quoted string syntax"* for `username`, `realm`, `nonce`, `uri`, `response`, `cnonce` and `opaque`, and *"MUST NOT"* for `algorithm`, `qop` and `nc` — for historical reasons, which is the point: recipients of each parameter were deployed against one spelling, so the wrong spelling is a credential some verifiers will not read. An unquoted `uri` was deliberately accepted here for a long time and no longer is. `username*`, `userhash` and unknown extension parameters are in neither list, so only the spelling they arrived in is judged. A credential carrying both `username` and `username*` is reported, since §3.4 has a recipient treat the pair as an error.

Servers and clients relying on Digest authentication may behave incorrectly when required parameters are missing or malformed.

## Violations

- [digest_credentials_parameter_empty](../violations/digest_credentials_parameter_empty.md) — A required Digest parameter is written with nothing in it
- [digest_credentials_parameter_missing](../violations/digest_credentials_parameter_missing.md) — Digest credentials omit a parameter the response computation needs
- [digest_credentials_quoting_invalid](../violations/digest_credentials_quoting_invalid.md) — A Digest parameter is written in the syntax its definition refuses
- [digest_credentials_username_conflicting](../violations/digest_credentials_username_conflicting.md) — Digest credentials carry both username and username*
- [ext_value_charset_forbidden](../violations/ext_value_charset_forbidden.md) — An extended parameter value names a character encoding reserved for future use
- [ext_value_malformed](../violations/ext_value_malformed.md) — An extended parameter value is no ext-value
- [ext_value_utf8_invalid](../violations/ext_value_utf8_invalid.md) — An extended parameter value's percent-escapes decode to no UTF-8
- [language_tag_character_forbidden](../violations/language_tag_character_forbidden.md) — Language tag holds a character outside letters, digits and hyphen
- [language_tag_edge_hyphen_forbidden](../violations/language_tag_edge_hyphen_forbidden.md) — Language tag starts or ends with a hyphen
- [language_tag_empty](../violations/language_tag_empty.md) — Language tag is empty
- [language_tag_leading_letter_missing](../violations/language_tag_leading_letter_missing.md) — Language tag's first subtag is not letters alone
- [language_tag_malformed](../violations/language_tag_malformed.md) — Language tag's subtags are in an order RFC 5646 does not write
- [language_tag_subtag_duplicated](../violations/language_tag_subtag_duplicated.md) — Language tag repeats a variant or a singleton
- [language_tag_subtag_empty](../violations/language_tag_subtag_empty.md) — Language tag has an empty subtag
- [language_tag_subtag_length_invalid](../violations/language_tag_subtag_length_invalid.md) — Language subtag is longer than eight characters
- [language_tag_whitespace_or_control_forbidden](../violations/language_tag_whitespace_or_control_forbidden.md) — Language tag holds whitespace or a control character

## Specifications

- [RFC 7616 §3.4](https://www.rfc-editor.org/rfc/rfc7616.html#section-3.4): The Authorization Header Field — the Digest credentials, their parameters, the 4xx consequence for missing or improper ones, the "MUST be used by all implementations" on cnonce and nc, and the two historical-reasons quoting MUSTs enforced in both directions
- [RFC 2617 §3.2.2](https://www.rfc-editor.org/rfc/rfc2617.html#section-3.2.2): The Authorization Request Header — `cnonce` and `nc` MUST be specified if a qop directive is sent, which is the sentence that makes their absence observable from the credential alone
- [RFC 8187 §3.2.1](https://www.rfc-editor.org/rfc/rfc8187.html#section-3.2.1): `ext-value = charset "'" [ language ] "'" value-chars` — the charset that may not be empty, the language that may be, and the `value-chars` made of `pct-encoded` and `attr-char`. Obsoletes RFC 5987, which older references named; the production is unchanged
- [RFC 8187 §B](https://www.rfc-editor.org/rfc/rfc8187.html#appendix-B): The implementation report, which lists the four header fields using this encoding — `Authentication-Control`, this one, `Content-Disposition` and `Link`. What says the document in force for a `username*` is RFC 8187 and not the RFC 5987 that RFC 7616 named in 2015
- [RFC 5646 §2.1](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.1): Syntax: the `Language-Tag` production, wherever a field or a parameter carries one. Its prose properties are enforced; its subtag ordering and length classes are not
- [RFC 5646 §2.2.5](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.5): Variant subtags: the same variant MUST NOT appear twice in a tag (`de-DE-1901-1901` is the RFC's own invalid example)
- [RFC 5646 §2.2.6](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.6): Extension subtags: each singleton MUST appear at most once outside private use (`en-a-bbb-a-ccc` is the RFC's own invalid example)
- [RFC 9110 §11.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-11.2): Authentication Parameters — `auth-scheme = token`, `auth-param = token BWS "=" BWS ( token / quoted-string )`, and `token68`'s alphabet

## Configuration

```toml
[rules.digest_auth_valid]
enabled = true
```

## Examples

### ✅ Good

```http
GET /protected HTTP/1.1
Authorization: Digest username="Mufasa", realm="test", nonce="abc", uri="/protected", response="d41d8cd98f00b204e9800998ecf8427e"
```

### ❌ Bad (missing response)

```http
GET /protected HTTP/1.1
Authorization: Digest username="Mufasa", realm="test", nonce="abc", uri="/protected"
```

### ❌ Bad (username unquoted — §3.4 admits only the quoted string syntax for it)

```http
GET /protected HTTP/1.1
Authorization: Digest username=Mu!fasa, realm="test", nonce="abc", uri="/protected", response="d41d8c"
```

### ❌ Bad (qop sent with no cnonce or nc — the response value is computed over both)

```http
GET /protected HTTP/1.1
Authorization: Digest username="Mufasa", realm="test", nonce="abc", uri="/protected", response="d41d8c", qop=auth
```

### ✅ Good (username* is §3.4's answer for a name a quoted-string cannot hold)

```http
GET /protected HTTP/1.1
Authorization: Digest username*=UTF-8''%c3%bcser, realm="test", nonce="abc", uri="/protected", response="d41d8c"
```

### ❌ Bad (username and username* together, which §3.4 has a recipient treat as an error)

```http
GET /protected HTTP/1.1
Authorization: Digest username="a", username*=UTF-8''a, realm="test", nonce="abc", uri="/protected", response="d41d8c"
```

### ❌ Bad (a username* whose percent-escape is not hexadecimal)

```http
GET /protected HTTP/1.1
Authorization: Digest username*=UTF-8''%zz, realm="test", nonce="abc", uri="/protected", response="d41d8c"
```

### ✅ Good (an empty realm returned as the challenge supplied it)

```http
< 401 Unauthorized HTTP/1.1
< WWW-Authenticate: Digest realm="", nonce="abc"

> GET /protected HTTP/1.1
> Host: example.com
> Authorization: Digest username="Mufasa", realm="", nonce="abc", uri="/protected", response="d41d8c"
```

### ❌ Bad (the field RFC 7616 §3.8 reissues the same parameters in)

```http
GET /protected HTTP/1.1
Proxy-Authorization: Digest username="Mufasa", realm="test", nonce="abc", uri="/protected"
```
