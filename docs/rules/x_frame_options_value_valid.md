<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# X Frame Options Value Valid

## Description

The `X-Frame-Options` response header protects content from being embedded in frames by other origins. This rule validates that the header, when present, uses one of the two values in the HTML Standard's conformance ABNF: `DENY` or `SAMEORIGIN` (matched case-insensitively). The `ALLOW-FROM` variant from RFC 7034 is flagged: the HTML Standard supersedes that document, browsers do not implement it, and a resource relying on it is unprotected — use the CSP `frame-ancestors` directive instead. Multiple header occurrences are also rejected.

**Every finding says what a browser applies**, because HTML's processing model answers for any value, not only a conforming one. It reads several lines as the one comma-separated list they join into, and folds the list into a set of distinct values: more than one naming `DENY`, `SAMEORIGIN` or `ALLOWALL` refuses every frame, more than one naming none of them is treated as an absent field, and a lone unrecognised value is too. So `DENY` and `SAMEORIGIN` on two lines leave the resource unframeable from any origin, which is `DENY`'s policy, and two `SAMEORIGIN` lines are one `SAMEORIGIN`. Where an enforced Content-Security-Policy `frame-ancestors` directive sits beside the field, the model returns before it reads the field at all, and the finding says that instead: the field then speaks only to a user agent that predates the directive. An `ALLOW-FROM` there leaves nothing unprotected — the directive is already doing what it tried to do — so it is reported as redundant, at `info`, and not as the retired value a resource relies on; a report-only policy enforces nothing and changes neither.

**On the answer to a subresource request** (a `Sec-Fetch-Dest` naming a script, an image, `empty` or another of Fetch's subresource destinations) the header is not read, since the response becomes no Document: each finding stands, and says no browser reads the header there in place of what one would embed.

## Violations

- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [x_frame_options_allow_from_obsolete](../violations/x_frame_options_allow_from_obsolete.md) — X-Frame-Options carries the retired ALLOW-FROM variant
- [x_frame_options_allow_from_redundant](../violations/x_frame_options_allow_from_redundant.md) — X-Frame-Options carries ALLOW-FROM beside the frame-ancestors directive that overrides it
- [x_frame_options_invalid](../violations/x_frame_options_invalid.md) — X-Frame-Options carries neither DENY nor SAMEORIGIN

## Specifications

- [HTML Speculative Loading §7.7](https://html.spec.whatwg.org/multipage/speculative-loading.html#the-x-frame-options-header): Governing definition: conformance ABNF `"DENY" / "SAMEORIGIN"`, case-insensitive processing, `ALLOW-FROM` not to be implemented
- [RFC 7034 §2.1](https://www.rfc-editor.org/rfc/rfc7034.html#section-2.1): Historical definition (including the dropped `ALLOW-FROM` variant); superseded by the HTML Standard
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [CSP3 §6.4.2](https://www.w3.org/TR/CSP3/#directive-frame-ancestors): `frame-ancestors` — which URLs may embed the resource, the rough equivalences between its source expressions and `X-Frame-Options`' values, and § 6.4.2.2's statement that an enforced `frame-ancestors` overrides that header outright

## Configuration

```toml
[rules.x_frame_options_value_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
X-Frame-Options: DENY

...response body...
```

```http
HTTP/1.1 200 OK
X-Frame-Options: SAMEORIGIN

...response body...
```

### ❌ Bad `ALLOW-FROM` is obsolete and not implemented

```http
HTTP/1.1 200 OK
X-Frame-Options: ALLOW-FROM https://example.com/

...response body...
```

### ❌ Bad Beside an enforced `frame-ancestors` the directive decides, and the obsolete value is reported at `info`

```http
HTTP/1.1 200 OK
Content-Security-Policy: frame-ancestors https://example.com
X-Frame-Options: ALLOW-FROM https://example.com/

...response body...
```

### ❌ Bad — a list, which a browser reads as refusing every frame

```http
HTTP/1.1 200 OK
X-Frame-Options: DENY, SAMEORIGIN

...response body...
```

### ❌ Bad — the same list on two lines, and the same policy

```http
HTTP/1.1 200 OK
X-Frame-Options: DENY
X-Frame-Options: SAMEORIGIN

...response body...
```

### ❌ Bad

```http
HTTP/1.1 200 OK
X-Frame-Options: SOMETHINGELSE

...response body...
```
