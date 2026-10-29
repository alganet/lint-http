<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Cross-Origin-Opener-Policy Value

## Description

This rule checks the `Cross-Origin-Opener-Policy` response header value and ensures it is one of the allowed tokens: **`same-origin`**, **`same-origin-allow-popups`**, **`noopener-allow-popups`**, or **`unsafe-none`**. `Cross-Origin-Opener-Policy-Report-Only` is read the same way under the same entries, each finding naming its field; its branch of the processing model acts on `same-origin` and `same-origin-allow-popups` only, so `noopener-allow-popups` there watches for nothing. The value is a structured-field token, compared as written — a browser reading `Same-Origin` ignores the header — and it may carry parameters, of which HTML names `report-to` for a reporting endpoint. A parameter given twice on the Item (`report-to="nowhere"; report-to="default"`) is reported too, since RFC 9651 §4.2.3.2 keeps the last and the first is dead text. A browser takes that endpoint only from a String, so `report-to=coop` loses the reports: on the enforcing header the policy still holds and its violations go unreported, and on the report-only header, whose reports are all it does, the header does nothing at all. On a subresource's answer, and over a plain `http` target on a host other than this machine, where no opener policy is obtained, the endpoint costs nothing and the finding says no browser reads the header there. The header must be a single value and must not contain comma-separated lists or multiple header fields. Note: `same-origin-plus-COEP` is an opener policy value, but the HTML Standard states it cannot be set directly through this header — it results from combining `same-origin` with a compatible `Cross-Origin-Embedder-Policy` — so a response carrying it is flagged. This header is response-only; the rule applies to server responses. The policy is a Document's, so on a response to a subresource request — one whose `Sec-Fetch-Dest` names a script, an image, a manifest or a `fetch()` call (`empty`) — no browser reads the header at all; a value it could not read is still reported there, and the message says the header has no reader instead of naming what the document gets. The same holds for a frame's or a worker's answer (`Sec-Fetch-Dest: iframe`, `frame`, `embed`, `object`, `worker`): HTML §7.4.5 obtains the policy only when the navigable is a top-level traversable, so the document a frame loads keeps `unsafe-none` whatever the header says, and the message says no browser reads it there.

## Violations

- [cross_origin_opener_policy_invalid](../violations/cross_origin_opener_policy_invalid.md) — Cross-Origin-Opener-Policy names no opener policy
- [cross_origin_opener_policy_report_to_malformed](../violations/cross_origin_opener_policy_report_to_malformed.md) — An opener policy's report-to is not a String, so it reports nowhere
- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [structured_field_parameter_duplicated](../violations/structured_field_parameter_duplicated.md) — Structured field gives one parameter key more than once on a member

## Specifications

- [MDN Cross-Origin-Opener-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy): Cross-Origin-Opener-Policy
- [HTML §7.1.3.1](https://html.spec.whatwg.org/multipage/browsers.html#the-coop-headers): The `Cross-Origin-Opener-Policy` header is parsed as a single structured-field item (token); `same-origin-plus-COEP` is derived from `same-origin` + a compatible COEP, never set directly
- [HTML](https://html.spec.whatwg.org/multipage/browsers.html#cross-origin-opener-policies): “Cross-origin opener policies” — the possible opener policy values and their meanings
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [RFC 9651 §4.2.3.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.2): Parsing Parameters — a key the parameters already hold has its value overwritten by the later one

## Configuration

```toml
[rules.cross_origin_opener_policy_valid]
enabled = true
```

## Examples

### ✅ Good (response)

```http
HTTP/1.1 200 OK
Cross-Origin-Opener-Policy: same-origin
```

### ✅ Good (with a reporting endpoint, and surrounding whitespace tolerated)

```http
HTTP/1.1 200 OK
Cross-Origin-Opener-Policy:  same-origin-allow-popups; report-to="coop"  
```

### ✅ Good (the report-only header, watching a policy before it is enforced)

```http
HTTP/1.1 200 OK
Cross-Origin-Opener-Policy-Report-Only: same-origin; report-to="coop"
```

### ❌ Bad (the endpoint is a Token, and a browser takes it only from a String: the report-only header then does nothing at all)

```http
HTTP/1.1 200 OK
Cross-Origin-Opener-Policy-Report-Only: same-origin; report-to=coop
```

### ❌ Bad (a token is compared as written, and a browser ignores this one)

```http
HTTP/1.1 200 OK
Cross-Origin-Opener-Policy: SAME-ORIGIN-ALLOW-POPUPS
```

### ❌ Bad (unsupported value)

```http
HTTP/1.1 200 OK
Cross-Origin-Opener-Policy: other
```

### ❌ Bad (on a fetch() call's answer, which becomes no Document, so no browser reads it there)

```http
GET /api/user HTTP/1.1
Host: example.com
Sec-Fetch-Dest: empty

HTTP/1.1 200 OK
Content-Type: application/json
Cross-Origin-Opener-Policy: restrict-properties
```

### ❌ Bad (comma-separated list)

```http
HTTP/1.1 200 OK
Cross-Origin-Opener-Policy: same-origin, unsafe-none
```

### ❌ Bad (multiple header fields)

```http
HTTP/1.1 200 OK
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Opener-Policy: unsafe-none
```
