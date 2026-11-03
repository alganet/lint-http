<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Media Type Charset Valid

## Description

Checks a `Content-Type`'s `charset` against what the media type's own definition says it may be, for the four types whose definitions say: the JavaScript types (RFC 9239), `text/html` (HTML §4.2.5.4), `text/event-stream` (HTML §17.7) and `text/vcard` (RFC 6350 §3.1).

**Three of them fix the label.** HTML has a page's encoding declaration name `utf-8` and the page be UTF-8; HTML's definition of the event stream admits the parameter with the value `utf-8` alone; RFC 6350 calls any value but `UTF-8` invalid. So on those types any other name is reported, compared without regard to case, and that includes `utf8`: a label the Encoding Standard reads as UTF-8, which the finding says, and not the one these documents name.

**The JavaScript types ask about the encoding.** RFC 9239 §4 asks a classic script to be UTF-8 and discourages every other scheme, and a user agent decodes a classic script by its label unless it opens with a byte order mark. So a name the Encoding Standard or the IANA registry knows as an encoding other than UTF-8 is reported, at `warn` on the SHOULD; `utf8`, and a name nobody knows, are §4.1's registry question and `charset_registered`'s finding. A module script is decoded as UTF-8 whatever its label says, and a header does not say which of the two a script is, so the finding names both. The finding is about the label and not the octets, which a header reader cannot see.

**What is not here.** Whether a `text/*` type carries the parameter at all is `charset_present`'s question, and whether a name is registered is `charset_registered`'s. A value that is no `media-type`, and a `charset` parameter that is no `parameter-value`, are `content_type_valid`'s. `text/vtt` lists no parameter in its registration, which is a question about the parameter rather than its value. Every `Content-Type` line in the header section of each message is read, in both directions, and the first offending name in a section is reported, attributed to whoever wrote it. Where a section carries several lines, which one a user agent decodes by is the recipient's (Fetch keeps the last media type and drops a charset an earlier line gave another), so the finding says what the label does to a user agent taking that line.

## Violations

- [event_stream_charset_forbidden](../violations/event_stream_charset_forbidden.md) — An event stream is labelled with a charset other than utf-8
- [html_charset_forbidden](../violations/html_charset_forbidden.md) — An HTML page is labelled with a charset other than utf-8
- [javascript_charset_forbidden](../violations/javascript_charset_forbidden.md) — A JavaScript type is labelled with an encoding other than UTF-8
- [vcard_charset_forbidden](../violations/vcard_charset_forbidden.md) — A vCard is labelled with a charset other than UTF-8

## Specifications

- [RFC 9110 §8.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3): Content-Type: the media type of the representation, in a request or a response, which is where the charset parameter this rule reads is written
- [RFC 9239 §4](https://www.rfc-editor.org/rfc/rfc9239.html#section-4): Encoding: a Source goal source SHOULD be UTF-8 and other schemes are discouraged, a Module goal source MUST be, and the charset parameter is optional
- [HTML Semantics §4.2.5.4](https://html.spec.whatwg.org/multipage/semantics.html#charset): Specifying the document's character encoding: a declaration, where there is one, names "utf-8", and the page is UTF-8 whether or not there is one
- [HTML IANA §17.7](https://html.spec.whatwg.org/multipage/iana.html#text/event-stream): text/event-stream: the charset parameter may be provided, its value must be "utf-8", and it serves no purpose
- [RFC 6350 §3.1](https://www.rfc-editor.org/rfc/rfc6350.html#section-3.1): Charset: a vCard is UTF-8, there is no way to override this, and any other value of the charset parameter is invalid
- [Encoding §4.2](https://encoding.spec.whatwg.org/#names-and-labels): Names and labels — the table of encodings and the labels user agents must support, and the algorithm that gets an encoding from a label

## Configuration

```toml
[rules.media_type_charset_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8
X-Content-Type-Options: nosniff

<html>...</html>
```

### ✅ Good (no charset: a classic script with none is decoded as UTF-8)

```http
HTTP/1.1 200 OK
Content-Type: text/javascript
X-Content-Type-Options: nosniff
```

### ❌ Bad (a script labelled with an encoding other than UTF-8)

```http
HTTP/1.1 200 OK
Content-Type: text/javascript; charset=ISO-8859-1
X-Content-Type-Options: nosniff
```

### ❌ Bad (a page declaring any encoding but utf-8)

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=iso-8859-1
X-Content-Type-Options: nosniff

<html>...</html>
```

### ❌ Bad (an event stream, whose definition in HTML fixes the value)

```http
HTTP/1.1 200 OK
Content-Type: text/event-stream; charset=iso-8859-1
```

### ❌ Bad (a vCard, whose charset cannot be overridden)

```http
HTTP/1.1 200 OK
Content-Type: text/vcard; charset=iso-8859-1
```
