<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Conditional Headers Consistent

## Description

Validate consistency and mutual exclusivity of conditional request headers. It ensures `If-Range` is only used with `Range` requests, disallows a weak entity-tag in `If-Range`, measures an `If-Range` value against the alternative it chose — `If-Range = entity-tag / HTTP-date`, and §13.1.5's own test is to examine the first three characters for a DQUOTE — flags `If-Modified-Since` on methods other than GET/HEAD, and flags a repeated `If-Modified-Since`/`If-Unmodified-Since` field, whose combined value is a list of dates the recipient must ignore.

**A date conditional beside its entity-tag counterpart is not flagged.** A recipient ignores `If-Modified-Since` beside `If-None-Match`, and `If-Unmodified-Since` beside `If-Match`, but RFC 9110 §13.1.3 and §13.1.4 say the two "are only combined for the sake of interoperating with older intermediaries" that implement only the date, and RFC 9111 §4.3.1 has a cache validating a stored response send its `Last-Modified` beside its entity tags. Every browser revalidation carries both.

**An `If-Range` naming a tag the server handed this client is not measured against the alternation.** An entity tag is opaque and compared character by character (§8.8.3.2), so a client resuming a download with the `ETag` it was given sends those octets, and a malformed tag — one without its quotes reads as a date — is the server's defect, reported by `etag_syntax` on the response that carried it. The weak-tag prohibition still applies: that is a MUST NOT on the client choosing to send a weak tag here, whoever wrote it.

## Violations

- [conditional_date_ignored](../violations/conditional_date_ignored.md) — A date conditional is sent where the recipient must discard it
- [etag_character_forbidden](../violations/etag_character_forbidden.md) — Entity-tag holds a character etagc does not admit
- [etag_delimiter_missing](../violations/etag_delimiter_missing.md) — Entity-tag is not quoted
- [etag_leading_character_forbidden](../violations/etag_leading_character_forbidden.md) — Entity-tag has something before its opening quote
- [etag_trailing_character_forbidden](../violations/etag_trailing_character_forbidden.md) — Entity-tag is followed by something after its closing quote
- [etag_weak_indicator_invalid](../violations/etag_weak_indicator_invalid.md) — Weakness indicator is not written W/
- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [http_date_calendar_invalid](../violations/http_date_calendar_invalid.md) — Timestamp names a day, time or year outside the bounds RFC 5322 gives it
- [http_date_day_name_conflicting](../violations/http_date_day_name_conflicting.md) — Timestamp names a weekday its own date does not fall on
- [http_date_empty](../violations/http_date_empty.md) — A date field is written with no timestamp on it
- [http_date_malformed](../violations/http_date_malformed.md) — Timestamp derives from no HTTP-date format
- [http_date_obsolete](../violations/http_date_obsolete.md) — Timestamp is written in an obsolete date format
- [http_date_whitespace_forbidden](../violations/http_date_whitespace_forbidden.md) — Timestamp is padded with whitespace the grammar does not print
- [if_range_empty](../violations/if_range_empty.md) — If-Range is written with no validator in it
- [if_range_forbidden](../violations/if_range_forbidden.md) — If-Range is sent in a request with no Range
- [if_range_validator_weak_forbidden](../violations/if_range_validator_weak_forbidden.md) — If-Range carries a weak entity-tag

## Specifications

- [RFC 9110 §13.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1): Preconditions
- [RFC 9110 §13.1.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.3): `If-Modified-Since`: the recipient MUST ignore it when an `If-None-Match` is present, MUST ignore it when the value is no HTTP-date or has more than one member or the method is neither GET nor HEAD, and SHOULD answer a false condition with a 304 rather than performing the method
- [RFC 9110 §13.1.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.4): `If-Unmodified-Since`: the recipient MUST ignore it when an `If-Match` is present, and when the value is no HTTP-date
- [RFC 9110 §13.1.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.5): `If-Range`: `entity-tag / HTTP-date`, the first-three-characters DQUOTE test that tells them apart, the MUST NOT on a request with no `Range`, the MUST NOT on a weak entity-tag, the MUST NOT on a date where the client holds an entity tag, the strong comparison and the exact date match a recipient evaluates the condition with, and the recipient's MUST to ignore the `Range` when it is false
- [RFC 9110 §13.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.2): Evaluation of Preconditions (precedence rules)
- [RFC 9110 §14.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2): Range (the header If-Range depends on)
- [RFC 9110 §8.8.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.3): Entity Tags — `entity-tag = [ weak ] opaque-tag`, `weak = %s"W/"` (case-sensitive by the `%s` prefix), `opaque-tag = DQUOTE *etagc DQUOTE`, and `etagc` as VCHAR minus the DQUOTE plus obs-text
- [RFC 9110 §5.6.7](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.7): Date/Time Formats — `HTTP-date = IMF-fixdate / obs-date`, the recipient's MUST to accept all three, and the sender's MUST to generate only the first
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [RFC 5322 §3.3](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.3): Date and Time Specification — the semantics § 5.6.7 borrows, including the requirement that a date-time be semantically valid

## Configuration

```toml
[rules.conditional_headers_consistent]
enabled = true
```

## Examples

### ✅ Good

```http
GET /resource HTTP/1.1
Host: example.com
If-None-Match: "abc"
```

```http
GET /resource HTTP/1.1
Host: example.com
Range: bytes=0-99
If-Range: "abc"
```

### ❌ Bad

```http
POST /resource HTTP/1.1
Host: example.com
If-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT   # If-Modified-Since is not meaningful for POST
```

### ✅ Good A revalidation carrying both validators: the date is ignored beside If-None-Match, and is there for older intermediaries that implement only it

```http
GET /resource HTTP/1.1
Host: example.com
If-None-Match: "abc"
If-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT
```

### ❌ Bad

```http
GET /resource HTTP/1.1
Host: example.com
Range: bytes=0-99
If-Range: W/"weaktag"   # If-Range must not contain a weak entity-tag
```

```http
GET /resource HTTP/1.1
Host: example.com
If-Range: "strongtag"   # missing Range header -> invalid use of If-Range
```
