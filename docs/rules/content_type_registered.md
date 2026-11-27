<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Message Content-Type IANA Registered

## Description

Reports a `Content-Type` naming a media type that the IANA Media Types registry does not hold, in a request or in a response.

**A response's JavaScript is asked its name first.** HTML §4.12.1.2 has a server label a JavaScript resource `text/javascript` and with no other JavaScript MIME type, so a response labelled `application/javascript`, `application/x-javascript` or any other name MIME Sniffing counts as JavaScript is `javascript_media_type_obsolete`, registered or not, and is not asked of the registry. Every browser runs such a response as a script all the same, and the finding says so. A request's type is not asked this, since the sentence is addressed to servers.

**A media range is not asked.** A wildcard such as `*/*` names a set of media types, not one the registry could hold, and that the label is a range is `content_type_valid`'s `media_type_wildcard_forbidden`.

**The registry is the check.** RFC 9110 §8.3.1 says media types *ought to* be registered, and this crate carries a snapshot of the registry to ask, beside IANA's list of provisional standards-tree registrations: RFC 6838 §5.2.1 publishes a type a standards body is still developing there, and it is registered until abandoned. `application/reports+json`, which the Reporting API has a browser send, is one. It used to ask a short list in its configuration instead, which reported every registered type the list left out — `application/pdf`, `text/markdown`, `multipart/mixed` — as unregistered.

**`allowed` adds to the registry.** A deployment that knowingly uses a type nobody registered, such as `application/x-protobuf`, names it there, and the rule stops reporting it. It never narrows: a registered type the deployment does not serve is not what this entry is about. Entries may be exact (`text/plain`), a type wildcard (`image/*`), `*/*`, or a structured syntax suffix (`+json`, matching `application/vnd.example+json` but not `application/json` or `text/notjson`). The wildcard and suffix forms are conveniences of this configuration, not media-type syntax. Comparisons are case-insensitive.

**The finding is a `warn`, and why it is not more.** Registration is asked of whoever defines a type, and two parties that agree on an unregistered one exchange it without harm. What the registry buys is that a third party can learn what the bytes are.

**Four types HTML templates are told so.** HTML's IANA chapter writes a registration template for `text/event-stream`, `text/ping`, `application/speculationrules+json` and `application/microdata+json`, which the registry has not entered. Each is still outside the registry and still reported, and its finding names the section that says what the content is, in place of saying that nothing does.

## Violations

- [javascript_media_type_obsolete](../violations/javascript_media_type_obsolete.md) — A response labels JavaScript with a type other than text/javascript
- [media_type_unregistered](../violations/media_type_unregistered.md) — A media type is not in the IANA registry

## Specifications

- [RFC 9110 §8.3.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.1): Media Type: `media-type = type "/" subtype parameters`, both halves `token` and both case-insensitive, and the "ought to be registered with IANA" guidance — guidance rather than a requirement, and not something this crate verifies
- [RFC 6838 §4.2.8](https://www.rfc-editor.org/rfc/rfc6838.html#section-4.2.8): Structured syntax suffixes — a suffix is appended to a base subtype after a `+`, which is what a `+json` allowlist entry matches
- [IANA Media Types](https://www.iana.org/assignments/media-types/media-types.xhtml): The registry this rule reads, as the snapshot this crate carries; the configured `allowed` array adds to it
- [HTML Scripting §4.12.1.2](https://html.spec.whatwg.org/multipage/scripting.html#scriptingLanguages): Scripting languages: servers should use text/javascript for JavaScript resources, should not use other JavaScript MIME types, and must not use non-JavaScript MIME types

## Configuration

```toml
[rules.content_type_registered]
enabled = true
# The IANA Media Types registry is the check, and this crate carries a snapshot
# of it. `allowed` names what this deployment knowingly uses beyond it, and adds
# to the registry rather than replacing it. An entry may be exact
# (`application/x-protobuf`), a type wildcard (`image/*`), `*/*`, or a
# structured syntax suffix (`+json`); the last three are conveniences of this
# option, not media-type syntax.
allowed = []
```

## Examples

### ✅ Good

```http
Content-Type: text/plain
Content-Type: application/json; charset=utf-8
Content-Type: application/ld+json
Content-Type: image/png
```

### ✅ Good (registered, whatever a deployment lists)

```http
Content-Type: application/pdf
Content-Type: text/markdown; charset=utf-8
```

### ❌ Bad

```http
Content-Type: application/vnd.unknown
Content-Type: text/x-custom
```

### ❌ Bad — a script labelled with a JavaScript type other than text/javascript

```http
HTTP/1.1 200 OK
Content-Type: application/javascript
```

### ✅ Good (the one name HTML asks for)

```http
HTTP/1.1 200 OK
Content-Type: text/javascript; charset=utf-8
```
