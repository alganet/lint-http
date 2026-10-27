<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Charset Present

## Description

This rule checks if `Content-Type` headers for text-based resources (starting with `text/`) include a `charset` parameter. Responses only, and the type is matched case-insensitively, so `TEXT/HTML` is in scope.

The parameter tells a recipient which character encoding the text was written in. Without it the recipient looks to the content itself, and where the content declares nothing either, it decodes by a default or a guess of its own — and text decoded in an encoding it was not written in is garbled. For `text/html` the finding says where else the page may declare it: HTML requires a page with no byte order mark and no `charset` here to carry a `<meta charset>`, and a header reader cannot see which of those a page has.

HTTP does not require the parameter — RFC 9110 defines what `charset` means and mandates nothing about sending it — and most `text/*` registrations leave it optional, so this rule is a deliberate policy rather than a conformance check, reported at one level for every type it asks except the two whose registrations do require it (below). Only the parameter's presence is checked; whether its value names a registered charset is a separate rule's concern.

**The JavaScript types are outside the policy**, because their own registration declines it: RFC 9239 §4 makes the parameter optional on `text/javascript` and the other `text/*` names it registers "despite the recommendation in BCP 13 [RFC6838] for text/* types", a module script is decoded as UTF-8 whatever the parameter says, and UTF-8 is assumed without it. The names are the ones RFC 9239 registers — `text/javascript` with its alias names, and `text/ecmascript` with its — so `text/x-javascript`, which browsers run and nothing registers, is still asked.

**So are the types whose registration fixes the encoding at UTF-8**, for the same reason in stronger terms. HTML's registration of `text/event-stream` (§17.7) admits the parameter only with the value `utf-8`, says it "serves no purpose" and is allowed "for compatibility with legacy servers", and HTML decodes every event stream as UTF-8 (§9.2.6). RFC 6350 §3.1 makes vCard's charset UTF-8 with "no way to override this". WebVTT registers `text/vtt` with no parameter at all, and its parser decodes every file as UTF-8 (§6.1). There is no recipient guessing the encoding for the finding to warn about. `text/markdown` and `text/calendar` go the other way: RFC 7763 §2 says "charset is REQUIRED" and RFC 5545 §3.1.4 that it "MUST be used in MIME transports", so each is reported under an entry of its own, at `error`. One file asks for it by where it is served: RFC 9116 §3 has a `security.txt` carry `text/plain` with `charset=utf-8`, so a 2xx `text/plain` answering `/.well-known/security.txt`, or the legacy `/security.txt`, with no charset is `content_type_security_txt_charset_missing`, at `error`.

**A response with no content to render is skipped**: `1xx`, `204`, `205` and `304`. The hazard this rule names is a recipient guessing the encoding of text it is about to render, and none of those messages carries any — the field beside them describes something the recipient is not receiving. A `304` is the case where the advice was not merely idle but contradictory, since §15.4.5 tells the sender not to generate representation metadata on one at all and `status_304_representation_metadata` reports it. **A response to `HEAD` is deliberately not skipped**: §8.2 makes its representation header fields describe the data a `GET` would have enclosed, so a charset absent there is absent from the representation.

The parameter list is read quote-aware, so a `;` inside a quoted value does not start a new parameter and text that merely looks like `charset=` inside another value does not count. If the quoting never closes, the rule declines to judge rather than report a charset missing that the value plainly carries — an unreadable parameter list is `content_type_valid`'s finding, not an absent charset.

## Violations

- [content_type_calendar_charset_missing](../violations/content_type_calendar_charset_missing.md) — A text/calendar response names no charset, which iCalendar requires in MIME transports
- [content_type_charset_missing](../violations/content_type_charset_missing.md) — A text media type does not say which character encoding it used
- [content_type_markdown_charset_missing](../violations/content_type_markdown_charset_missing.md) — A text/markdown response names no charset, which its registration requires
- [content_type_security_txt_charset_missing](../violations/content_type_security_txt_charset_missing.md) — A security.txt is served as text/plain with no charset, which RFC 9116 requires to be utf-8

## Specifications

- [RFC 9110 §8.3.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.1): `media-type` and the case-insensitivity of its type/subtype tokens, which decides what counts as `text/*` here
- [RFC 9110 §8.3.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.2): What `charset` is for. Note it mandates nothing: no requirement to send the parameter exists, so reporting its absence is this crate's policy
- [RFC 7763 §2](https://www.rfc-editor.org/rfc/rfc7763.html#section-2): Markdown Media Type Registration Application — charset is REQUIRED, with no default
- [RFC 5545 §3.1.4](https://www.rfc-editor.org/rfc/rfc5545.html#section-3.1.4): Character Set — the charset Content-Type parameter MUST be used in MIME transports
- [RFC 9116 §3](https://www.rfc-editor.org/rfc/rfc9116.html#section-3): Location of the security.txt File — under `/.well-known/`, accessed over `https`, with a Content-Type of `text/plain` and the charset parameter set to `utf-8`
- [RFC 9239 §4](https://www.rfc-editor.org/rfc/rfc9239.html#section-4): The JavaScript types' own registration: the `charset` parameter is optional on them despite BCP 13's recommendation for `text/*`, a module script is UTF-8 whatever it says, and UTF-8 is assumed without it — which is why those types are outside this rule
- [HTML IANA §17.7](https://html.spec.whatwg.org/multipage/iana.html#text/event-stream): HTML's definition of `text/event-stream`: the `charset` parameter's only value is `utf-8` and it "serves no purpose", since a stream is always decoded as UTF-8 — which is why that type is outside this rule
- [RFC 6350 §3.1](https://www.rfc-editor.org/rfc/rfc6350.html#section-3.1): vCard's charset is UTF-8 and there is no way to override it — which is why `text/vcard` is outside this rule
- [WebVTT §6.1](https://www.w3.org/TR/webvtt1/#file-parsing): A WebVTT parser decodes its input as UTF-8, and the `text/vtt` registration lists no parameter — which is why that type is outside this rule
- [HTML Semantics §4.2.5.4](https://html.spec.whatwg.org/multipage/semantics.html#charset): Specifying the document's character encoding — the three places an HTML page may declare it, of which this field is the only one a header reader sees
- [MDN Content-Type](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Type): Content-Type

## Configuration

```toml
[rules.charset_present]
enabled = true
```

## Examples

### ✅ Good Response

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
```

### ❌ Bad Response

```http
HTTP/1.1 200 OK
Content-Type: text/html
# Missing charset parameter
```

### ✅ Good JavaScript, whose registration makes the parameter optional

```http
HTTP/1.1 200 OK
Content-Type: text/javascript
```

### ✅ Good An event stream, which is always decoded as UTF-8

```http
HTTP/1.1 200 OK
Content-Type: text/event-stream
```

### ❌ Bad (text/markdown's registration requires the parameter, with no default)

```http
HTTP/1.1 200 OK
Content-Type: text/markdown
```

### ❌ Bad (iCalendar has the parameter used in every MIME transport)

```http
HTTP/1.1 200 OK
Content-Type: text/calendar
```

### ❌ Bad (RFC 9116 has a security.txt carry charset=utf-8)

```http
GET /.well-known/security.txt HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Content-Type: text/plain
```
