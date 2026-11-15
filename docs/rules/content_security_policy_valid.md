<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Content Security Policy Valid

## Description

Validate basic policy syntax in responses, in both fields § 3 delivers a policy in — `Content-Security-Policy` and `Content-Security-Policy-Report-Only`, whose § 3.1 and § 3.2 write the identical `1#serialized-policy`. The report-only field is the one it matters most to read: § 3.2 exists so a developer can watch a policy while *monitoring (but not enforcing)* its effects, so a directive the user agent cannot parse breaks nothing and is never noticed. Each finding names the field it read. This rule checks that the header value is UTF-8, not empty, directives are present and well-formed (directive names follow CSP's `directive-name = 1*( ALPHA / DIGIT / "-" )` grammar — narrower than the HTTP `token`), and common structural issues are flagged (unterminated single-quoted keywords, empty directives due to trailing semicolons, empty nonces/hashes). A nonce or hash written without its single quotes is read for what it is: `nonce-abc123` and `sha256-abc` are a `host-source` (CSP3 § 2.3.1's `host-char` is `ALPHA / DIGIT / "-"`) that a user agent matches against hosts, reported at `warn` as a source spelled like a nonce or hash, since no grammar is broken; one no source expression derives, such as `sha256-abc+def=`, is the grammar's finding. In a directive whose value is a source list, every source is read against CSP3's `source-expression`: a quoted word that is no keyword, nonce or hash (`'wasm-eval'` is the name a violation report gives, not a keyword) and an unquoted one that is no host-source or scheme-source (`exa'mple.com`) match nothing in a user agent, and are reported at `warn`, since `keyword-source` is a list other documents extend. A hash's digest is read against `base64-value`, as a nonce's is. A `'none'` beside a source expression that allows something (`script-src 'none' https://cdn.example`) is reported: CSP3 § 2.3.1's source list is `'none'` alone or a list of source expressions, and § 6.7.2.7 gives `'none'` no effect beside another, so the directive allows what the others name. Beside only the keywords that shape a violation report (`'report-sample'`, `'report-sha256'`), the list still matches nothing and is not reported.

A `report-uri` value is a URI reference rather than a source expression, and it is where a violation report is sent, so an `http` or `https` one carrying a userinfo is reported: RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in such a reference sent as a field value. The finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1). One naming no host — `https:///csp` — is reported too, since RFC 9110 §4.2.1 and §4.2.2 forbid a sender to generate an `http` or `https` URI with an empty host identifier, and one naming no authority at all (`https:/csp`) fails the two schemes' own grammars. Each value is also read in the URI alphabet, as every other reference field's is: a character RFC 3986 §2 gives no place (`{`, `|`), a `%` not followed by two hex digits (§2.1), a square bracket anywhere but around an IP-literal host (§3.2.2), and a second `#` inside the fragment (§3.5).

A `block-all-mixed-content` directive is reported at `info`: Mixed Content §6.1 retires it, since a user agent now blocks all mixed content it cannot upgrade, so the line changes nothing. `upgrade-insecure-requests`, which the same section keeps, is not.

The value grammars of the directives that take no source list (`sandbox`, `trusted-types`, `require-trusted-types-for`, `webrtc`) are not read.

## Violations

- [content_security_policy_base64_value_empty](../violations/content_security_policy_base64_value_empty.md) — A nonce or hash source names no value
- [content_security_policy_base64_value_malformed](../violations/content_security_policy_base64_value_malformed.md) — A nonce value holds a character base64-value does not admit
- [content_security_policy_directive_duplicated](../violations/content_security_policy_directive_duplicated.md) — A CSP policy names one directive twice, and the second is ignored
- [content_security_policy_directive_empty](../violations/content_security_policy_directive_empty.md) — A policy opens with a semicolon and names no first directive
- [content_security_policy_directive_name_character_forbidden](../violations/content_security_policy_directive_name_character_forbidden.md) — A CSP directive name holds a character the production does not admit
- [content_security_policy_directive_obsolete](../violations/content_security_policy_directive_obsolete.md) — A CSP policy carries a directive its specification retired
- [content_security_policy_empty](../violations/content_security_policy_empty.md) — Content-Security-Policy is written with no policy in it
- [content_security_policy_host_source_ambiguous](../violations/content_security_policy_host_source_ambiguous.md) — A host-source is spelled like a nonce, hash or keyword source missing its quotes
- [content_security_policy_none_ignored](../violations/content_security_policy_none_ignored.md) — 'none' is written beside a source expression that allows something
- [content_security_policy_source_delimiter_missing](../violations/content_security_policy_source_delimiter_missing.md) — A nonce or hash source is written without its single quotes
- [content_security_policy_source_empty](../violations/content_security_policy_source_empty.md) — A quoted source expression is written with nothing in it
- [content_security_policy_source_malformed](../violations/content_security_policy_source_malformed.md) — A source expression derives from no alternative of source-expression
- [content_security_policy_source_trailing_character_forbidden](../violations/content_security_policy_source_trailing_character_forbidden.md) — A single-quoted source is followed by something after its closing quote
- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element
- [percent_encoding_digits_missing](../violations/percent_encoding_digits_missing.md) — Percent-encoding stops before its two hexadecimal digits
- [percent_encoding_malformed](../violations/percent_encoding_malformed.md) — Percent-encoding is not two hexadecimal digits
- [uri_authority_missing](../violations/uri_authority_missing.md) — An http or https reference names no authority
- [uri_bracket_forbidden](../violations/uri_bracket_forbidden.md) — Path, query or fragment holds a square bracket
- [uri_character_forbidden](../violations/uri_character_forbidden.md) — Value holds a character no URI is written with
- [uri_fragment_character_forbidden](../violations/uri_fragment_character_forbidden.md) — A fragment holds a number sign of its own
- [uri_host_empty](../violations/uri_host_empty.md) — An http or https reference names no host
- [uri_userinfo_forbidden](../violations/uri_userinfo_forbidden.md) — An http or https reference carries a userinfo

## Specifications

- [CSP3](https://www.w3.org/TR/CSP3/): W3C Content Security Policy Level 3 — directive and source-list syntax
- [CSP3 §2.2](https://www.w3.org/TR/CSP3/#framework-policy): Policies: `serialized-policy = serialized-directive *( optional-ascii-whitespace ";" [ optional-ascii-whitespace serialized-directive ] )` — one unbracketed directive and any number of bracketed ones, which is what decides whether a given `;` names anything
- [CSP3 §2.2.1](https://www.w3.org/TR/CSP3/#parse-serialized-policy): Parse a serialized CSP — a directive value is the token split on ASCII whitespace, directive names are case-insensitive, and a name already in the directive set makes the later occurrence be skipped
- [CSP3 §2.3](https://www.w3.org/TR/CSP3/#framework-directives): Directives: `directive-name = 1*( ALPHA / DIGIT / "-" )`, letters, digits and a hyphen and nothing else — where an HTTP `token` also admits `_`, `.` and a dozen other marks
- [CSP3 §2.3.1](https://www.w3.org/TR/CSP3/#framework-directive-source-list): Source Lists: `source-expression`, the `nonce-source` and `hash-source` productions whose single quotes are written *inside* them, and the `base64-value` both of them carry
- [CSP3 §3.2](https://www.w3.org/TR/CSP3/#cspro-header): The `Content-Security-Policy-Report-Only` field — `1#serialized-policy`, the same production § 3.1 gives the enforced field, delivered for monitoring rather than enforcement
- [Mixed Content §6.1](https://www.w3.org/TR/mixed-content/#strict-checking): Strict Mixed Content Checking, under Obsolescences: the `block-all-mixed-content` directive an earlier version defined, obsolete because a user agent now blocks all mixed content it cannot upgrade
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element
- [RFC 9110 §4.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1): http URI Scheme — a TCP connection and no more, `http-URI = "http" "://" authority path-abempty [ "?" query ]`, the default port, and the MUST NOT against an empty host identifier with the recipient's MUST to reject one
- [RFC 9110 §4.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2): https URI Scheme — what "secured" means for a resource named by one and the client's MUST to secure its requests for it, the same shape as the http scheme with TLS and port 443, and the MUST NOT against an empty host identifier
- [RFC 9110 §4.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4): Deprecation of userinfo in http(s) URIs — a sender MUST NOT generate the subcomponent and its "@" in an http or https reference sent as a target URI or a field value, and a recipient SHOULD treat its presence as an error, since it is likely there to obscure the authority
- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed
- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes
- [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2): Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere
- [RFC 3986 §3.5](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.5): Fragment: indicated by a number sign and terminated by the end of the URI; separated from the rest of the URI before a dereference and resolved solely by the user agent
- [MDN Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy): Mozilla MDN overview and directive examples

## Configuration

```toml
[rules.content_security_policy_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Content-Security-Policy: default-src 'self'; script-src 'nonce-abc123' https://example.com; upgrade-insecure-requests
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Content-Security-Policy:
```

### ❌ Bad — a directive Mixed Content retired: all mixed content is now blocked unless it can be upgraded

```http
HTTP/1.1 200 OK
Content-Security-Policy: default-src 'self'; block-all-mixed-content
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Content-Security-Policy: def@ult-src 'self'
```

### ❌ Bad (a nonce without its quotes is a host-source naming a host called nonce-abc123)

```http
HTTP/1.1 200 OK
Content-Security-Policy: script-src nonce-abc123
```

### ❌ Bad ('wasm-eval' is no keyword; compilation is allowed by 'wasm-unsafe-eval')

```http
HTTP/1.1 200 OK
Content-Security-Policy: script-src 'self' 'wasm-eval'
```

### ✅ Good (a trailing `;` is a zero-directive repetition the production generates)

```http
HTTP/1.1 200 OK
Content-Security-Policy: default-src 'self';
```

### ✅ Good (two policies on one line, each enforced: the form two field lines take once a recipient joins them)

```http
HTTP/1.1 200 OK
Content-Security-Policy: default-src 'self', script-src 'none'
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Content-Security-Policy: default-src 'self
```

### ❌ Bad (something after a source's closing quote)

```http
HTTP/1.1 200 OK
Content-Security-Policy: script-src 'self''unsafe-inline'
```

### ❌ Bad (the other field § 3 delivers a policy in, where nothing breaking is the point)

```http
HTTP/1.1 200 OK
Content-Security-Policy-Report-Only: def@ult-src 'self'
```

### ❌ Bad ('none' beside a source has no effect, so the CDN is allowed)

```http
HTTP/1.1 200 OK
Content-Security-Policy: script-src 'none' https://cdn.example
```

### ❌ Bad (the second script-src is ignored, so the CDN is never allowed)

```http
HTTP/1.1 200 OK
Content-Security-Policy: script-src 'self'; script-src https://cdn.example
```

### ❌ Bad (a report-uri is a URI reference, and a brace is no character one is written with)

```http
HTTP/1.1 200 OK
Content-Security-Policy: default-src 'self'; report-uri /csp{1}
```
