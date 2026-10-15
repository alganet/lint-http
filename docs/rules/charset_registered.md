<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Charset Registered

## Description

Check charset names against the IANA Character Sets registry, wherever HTTP writes one. A `Content-Type`'s `charset` parameter is one site and an `Accept-Charset` member is the other; the rule also reports a quoted charset name of nothing (`charset=""`).

**Two fields, one question, and that is what the rule is named after.** RFC 9110 §8.3.2 defines charset names once and §12.5.2 sends a reader there for the ones an `Accept-Charset` carries, so the same name reached through a `parameter` value and through a bare `token` is the same name. Reading only `Content-Type` left a field whose every member *is* a charset name unasked. **Every unregistered member of an `Accept-Charset` is reported**, unlike the `Content-Type` walk, which picks the first of however many lines: `#( ( token / "*" ) [ weight ] )` states a preference per position, so three names nobody registered are three names to correct. The `*` is exempt, being the production's other alternative rather than a charset; an empty member and a name that is not a `token` are `accept_charset_valid`'s findings, since a name that does not derive is not a name to look up.

**The registry is the check.** RFC 9110 §8.3.2 says charset names *ought to* be registered in the IANA "Character Sets" registry, and this crate carries a snapshot of it: every name, preferred MIME name and alias, so `latin1` is as registered as `ISO-8859-1`. It used to ask a three-name list in its configuration instead, which reported `Shift_JIS`, `windows-1252` and every other registered charset as unregistered. **`allowed` adds to the registry**: a deployment that knowingly sends a name nobody registered names it there. **A response's name the Encoding Standard labels is reported at `info`** (`charset_label_unregistered`), naming the encoding a user agent decodes it as: `charset=utf8` is no registered name, and every browser reads it as UTF-8 by the standard's table, so nothing is guessed. A request's name is read by a server, which the table does not bind, and stays `charset_unregistered`. **A JavaScript type's name is its registration's**: RFC 9239 §4.1 has the parameter on those types name a registered charset, so there an unlisted name, in either direction, is `javascript_charset_unregistered` in place of either. Whether a registered name is one a type's own document allows is `media_type_charset_valid`'s question. Matching is case-insensitive, as §8.3.2 requires, and a quoted value is compared after unescaping, since the quoted and unquoted forms are equivalent.

**`token` is not the charset production.** An unquoted name is checked against `token`, while a charset name follows `mime-charset` (RFC 2978 §2.3). The two sets are *incomparable*: `mime-charset` admits `{` and `}` that `token` rejects, and `token` admits `*`, `.` and `|` that `mime-charset` rejects — so `charset=utf.8` reaches the registry check rather than being called malformed. Neither direction changes a verdict: RFC 9110 §8.3.2 says no registered charset name uses braces, and a name carrying `.` or `*` is reported by the registry check unless the registry or `allowed` holds it. Only which rule says so differs.

**Scope:** this rule reports only on charsets. A `Content-Type` that does not parse as a `media-type`, a `charset` parameter whose value is no `token` or `quoted-string` (`charset=`, `charset="utf-8`, `charset=utf@8`), and the presence of more than one `Content-Type` field line are all `content_type_valid`'s findings, since that rule reads every part of the `media-type`, and a value that is not a `parameter-value` names no charset to look up; everything about an `Accept-Charset` member other than its name — the weight, the empty element, the deprecation — is `accept_charset_valid`'s. It reads every `Content-Type` and every `Accept-Charset` line in the header section of each message, in both directions, and attributes each to whoever wrote it; trailers are not read, since a `Content-Type` there is malformed framing rather than a charset question.

**One silence worth knowing about:** an unbalanced quote in an *earlier* parameter swallows the rest of the value, so `boundary="unterminated; charset=bogus` yields no charset finding here. The value is malformed and `content_type_valid` reports it; there is genuinely no parameter list left to read once the quoting breaks.

## Violations

- [charset_empty](../violations/charset_empty.md) — Charset parameter carries no name
- [charset_label_unregistered](../violations/charset_label_unregistered.md) — A charset label the Encoding Standard reads is not in the IANA registry
- [charset_unregistered](../violations/charset_unregistered.md) — A charset name is not in the IANA registry
- [javascript_charset_unregistered](../violations/javascript_charset_unregistered.md) — A JavaScript type's charset is not a registered charset

## Specifications

- [RFC 9110 §8.3.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.2): Charset: what the parameter means, that names are matched case-insensitively, and the "ought to be registered" guidance that motivates this rule — guidance, not a requirement, and not something this rule verifies
- [RFC 9110 §12.5.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.2): Accept-Charset: `#( ( token / "*" ) [ weight ] )` — the production that says a charset name may carry a weight and nothing else, the meaning given to the `*`, the pointer to §8.3.2 for the names themselves, and the Note that deprecates the field. Like §12.5.4 and unlike §12.5.1 and §12.5.3, it gives the field no meaning in a response
- [RFC 9110 §5.6.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.6): Parameters — `parameters = *( OWS ";" OWS [ parameter ] )`, the `name=value` pair inside it with neither half optional, and the bracketing that leaves a trailing `;` conforming
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §5.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4): `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE` — the two delimiters, the class between them, and the backslash escape
- [RFC 2978 §2.3](https://www.rfc-editor.org/rfc/rfc2978.html#section-2.3): `mime-charset`, the production a charset name actually follows. It and `token` are incomparable — `{`/`}` on one side, `*`/`.`/`|` on the other — so checking `token` is stricter in one direction and looser in the other, and neither direction changes a verdict
- [IANA Character Sets](https://www.iana.org/assignments/character-sets/character-sets.xhtml): The registry this rule reads, as the snapshot this crate carries, names and aliases alike; the configured `allowed` array adds to it
- [Encoding §4.2](https://encoding.spec.whatwg.org/#names-and-labels): Names and labels — the table of encodings and the labels user agents must support, and the algorithm that gets an encoding from a label
- [RFC 9239 §4.1](https://www.rfc-editor.org/rfc/rfc9239.html#section-4.1): Charset Parameter: on a JavaScript type the value MUST be a registered charset, and it is read only for a Script goal source, a Module goal source being UTF-8 whatever it says

## Configuration

```toml
[rules.charset_registered]
enabled = true
# The IANA Character Sets registry is the check, every name and alias it lists,
# and this crate carries a snapshot of it. `allowed` names what this deployment
# knowingly uses beyond it, and adds to the registry rather than replacing it.
allowed = []
```

## Examples

### ✅ Good

```http
GET / HTTP/1.1
Host: example.com
Content-Type: text/plain; charset=utf-8
```

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset="UTF-8"
X-Content-Type-Options: nosniff

<html>...</html>
```

### ✅ Good (registered, and on no list a deployment keeps)

```http
HTTP/1.1 200 OK
Content-Type: text/plain; charset=Shift_JIS
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Content-Type: text/plain; charset=unknown-charset
```

### ❌ Bad (a label the Encoding Standard reads, which IANA does not hold)

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf8
X-Content-Type-Options: nosniff

<html>...</html>
```

### ❌ Bad (a JavaScript type, whose registration requires a registered name)

```http
HTTP/1.1 200 OK
Content-Type: text/javascript; charset=utf8
X-Content-Type-Options: nosniff
```

### ❌ Bad (a quoted charset name of nothing)

```http
HTTP/1.1 200 OK
Content-Type: text/plain; charset=""
```
