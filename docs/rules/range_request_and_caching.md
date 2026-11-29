<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Range Request And Caching

## Description

A client that has been given a 206 (Partial Content) response holds a fragment of a representation, and the fragments can only be combined if they share the same strong validator.  When the stored response provided an entity tag, a cache validating it has to send that tag back — RFC 9111 §4.3.1 makes it a MUST, and names three fields that satisfy it: `If-Match`, `If-None-Match` or `If-Range`.

This rule tracks earlier transactions for the same client and resource.  After a 206, it reports a later `Range` request **in that same range unit** that validates the stored copy by date — with `If-Unmodified-Since` or `If-Modified-Since` — and carries none of those three fields, and an `If-Range` holding a tag other than the one most recently provided for the resource. A response answered with `no-store` beside `must-understand` is kept only by a cache that implements that directive (RFC 9111 §5.2.2.3), so after one the client may hold either copy, and a request that is right for either is not reported.

**A range request with no precondition is not reported.** §4.3.1's MUST is what a cache does "When generating a conditional request for validation", and RFC 9110 §13 makes a request conditional by the precondition fields it carries. A request with none is a media player seeking, a download manager resuming, or a cache completing a stored partial copy, which RFC 9111 §3.3 lets it do with a plain range request; §3.4 combines the parts only when the 206 answering it states the same strong validator. The rule used to report every such request, at `error`.

**The date is asked about on different terms, because §13.1.5 states different ones.**  That sentence forbids an `If-Range` holding an `HTTP-date` to a client that has an entity tag "for the corresponding representation", and says nothing about how the client came by one — so a plain 200 carrying an `ETag` is enough, no partial copy is needed, and a second precondition beside it does not excuse the field.  Only the two §4.3.1 findings above are conditioned on the 206 and on its range unit.  The validator compared against is the one from the most recent response carrying any, since a later 200 or 304 replaces what the client stores.

Where the stored response carried only a `Last-Modified` date the rule is silent: §4.3.1 asks for that date with a SHOULD that excludes subrange requests and a MAY that covers them, and neither makes its absence a defect.  Weak entity tags are skipped, because `If-Range` may not carry one and ranges sharing only a weak validator cannot be combined at all.

**What it assumes.** §4.3.1 is addressed to caches, and no field on the wire says whether a client is one; a client that validates a fragment by date while holding its tag is read as the cache the sentence binds. Two negotiated variants of one resource share the history the query hands over, which is keyed on the URI, so the rule narrows it to the cache key §4.3.1 names: the tag and the partial copy are taken only from responses whose `Vary` fields this request presents, whose method allows them to answer it, and which a cache was allowed to keep (a `304` counts, since it renews the entry it validated). A gzip range request is compared against the gzip variant's tag, and §13.1.5's "entity tag for the corresponding representation" is that variant's.  A stored 206 whose unit the header section does not name is passed over rather than guessed at: a multipart 206 carries its `Content-Range` in each body part instead of the header section (§15.3.7.2), so unless the request it answered is in the same history there is nothing to compare a later unit against.  Turn the rule off for traffic that is not caching.

**An `If-Range` tag is compared with the stored one only while no write sits between them.** After a `2xx` or `3xx` answer to an unsafe method sent by the same client to the same URI, the server may hold a new tag, and the write's answer may have handed it back (RFC 9110 §9.3.4); an `If-Range` naming it is not reported. A range request validating by date is still reported after a write: a partial copy the write marked for validation (RFC 9111 §4.4) still holds its tag.

## Violations

- [conditional_entity_tag_missing](../violations/conditional_entity_tag_missing.md) — A revalidating request omits the entity tags it holds
- [conditional_validator_conflicting](../violations/conditional_validator_conflicting.md) — A precondition names a validator older than the last one seen
- [if_range_validator_date_forbidden](../violations/if_range_validator_date_forbidden.md) — If-Range carries a date the client may not send: it holds an entity tag, or the date is not a strong validator

## Specifications

- [RFC 9111 §4.3.1](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.3.1): Sending a Validation Request — a cache MUST send the entity tags of the stored responses it is validating, in `If-Match`, `If-None-Match` or `If-Range`, and SHOULD send the `Last-Modified` value where the conditions for it hold
- [RFC 9110 §13.1.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.5): `If-Range`: `entity-tag / HTTP-date`, the first-three-characters DQUOTE test that tells them apart, the MUST NOT on a request with no `Range`, the MUST NOT on a weak entity-tag, the MUST NOT on a date where the client holds an entity tag, the strong comparison and the exact date match a recipient evaluates the condition with, and the recipient's MUST to ignore the `Range` when it is false
- [RFC 9110 §15.3.7.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7.3): Partial responses combine only when they share the same strong validator — the client-side premise, and the reason a weak tag is skipped
- [RFC 9111 §3.4](https://www.rfc-editor.org/rfc/rfc9111.html#section-3.4): Combining partial content requires a shared strong validator
- [RFC 9110 §14.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2): GET is the only method for which range handling is defined, which is what bounds this rule to GET

## Configuration

```toml
[rules.range_request_and_caching]
enabled = true
```

## Examples

### ✅ Good — the stored tag comes back in `If-Range`

```http
HTTP/1.1 206 Partial Content
ETag: "etag123"
Content-Range: bytes 0-99/1000

GET /resource HTTP/1.1
Range: bytes=100-199
If-Range: "etag123"
```

### ✅ Good — or in `If-None-Match`, which the same sentence allows

```http
HTTP/1.1 206 Partial Content
ETag: "etag123"
Content-Range: bytes 0-99/1000

GET /resource HTTP/1.1
Range: bytes=100-199
If-None-Match: "etag123"
```

### ✅ Good — a range request with no precondition validates nothing: a seek, a resume, or a copy being completed

```http
HTTP/1.1 206 Partial Content
ETag: "etag123"
Content-Range: bytes 0-99/1000

GET /resource HTTP/1.1
Range: bytes=100-199
```

### ✅ Good — a date-only stored response asks for nothing

```http
HTTP/1.1 206 Partial Content
Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT
Content-Range: bytes 0-99/1000

GET /resource HTTP/1.1
Range: bytes=100-199
```

### ❌ Bad — validated by date after a 206 that provided a tag

```http
HTTP/1.1 206 Partial Content
ETag: "etag123"
Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT
Content-Range: bytes 0-99/1000

GET /resource HTTP/1.1
Range: bytes=100-199
If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT
```

### ❌ Bad — `If-Range` holds a tag that was never provided

```http
HTTP/1.1 206 Partial Content
ETag: "etag123"
Content-Range: bytes 0-99/1000

GET /resource HTTP/1.1
Range: bytes=100-199
If-Range: "other"
```

### ❌ Bad — a date in `If-Range` while holding an entity tag, which needs no partial copy

```http
HTTP/1.1 200 OK
ETag: "etag123"
Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT

GET /resource HTTP/1.1
Range: bytes=0-99
If-Range: Wed, 21 Oct 2015 07:28:00 GMT
```
