<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Cross-Origin-Embedder-Policy Value

## Description

This rule checks the `Cross-Origin-Embedder-Policy` response header value and ensures it uses one of the secure tokens that enable cross-origin isolation: **`require-corp`** or **`credentialless`**. `Cross-Origin-Embedder-Policy-Report-Only` is read the same way under the same entries, each finding naming its field. The value is a structured-field token, compared as written — a browser reading `Require-Corp` isolates nothing — and it may carry parameters, of which HTML names `report-to` for a reporting endpoint. A parameter given twice on the Item is reported too, since RFC 9651 §4.2.3.2 keeps the last and the first is dead text. A browser takes that endpoint only from a String, so `report-to=coep` beside a value that isolates loses the reports: on the enforcing header the policy still holds and its violations go unreported, and on the report-only header, whose reports are all it does, the header does nothing at all. On a subresource's answer, and over a plain `http` target on a host other than this machine, the endpoint costs nothing and the finding says no browser reads the header there. The header must be a single value and must not contain comma-separated lists or multiple header fields. Note: `unsafe-none` is a valid COEP token per the specification, but it does not enable cross-origin isolation; this rule rejects it intentionally to encourage more secure configurations. That preference is not asked of a response to a plain `http` target on a host other than this machine: a user agent obtains no embedder policy for a non-secure context, so `require-corp` there isolates nothing either. Nor is it asked of a response to a subresource request — one whose `Sec-Fetch-Dest` names a script, an image, a stylesheet or a `fetch()` call (`empty`) — which becomes no Document and no worker, so no browser reads the header on it; a value no browser could read is still reported there, and the message says the header has no reader instead of naming what the document gets. Nor is it asked of a response a navigation passes through, a redirect carrying `Location` or a 204 or 205, since the document's policy is made from the response the navigation ends on. The rule applies to server responses.

## Violations

- [cross_origin_embedder_policy_invalid](../violations/cross_origin_embedder_policy_invalid.md) — Cross-Origin-Embedder-Policy names no embedder policy
- [cross_origin_embedder_policy_isolation_missing](../violations/cross_origin_embedder_policy_isolation_missing.md) — A Cross-Origin-Embedder-Policy is set to the value that does not isolate
- [cross_origin_embedder_policy_report_to_malformed](../violations/cross_origin_embedder_policy_report_to_malformed.md) — An embedder policy's report-to is not a String, so it reports nowhere
- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [structured_field_parameter_duplicated](../violations/structured_field_parameter_duplicated.md) — Structured field gives one parameter key more than once on a member

## Specifications

- [MDN Cross-Origin-Embedder-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy): Cross-Origin-Embedder-Policy
- [HTML §7.1.4](https://html.spec.whatwg.org/multipage/browsers.html#cross-origin-embedder-policy): The `Cross-Origin-Embedder-Policy` header — its value is one of the three embedder policy strings `unsafe-none`, `require-corp`, `credentialless`
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [RFC 9651 §4.2.3.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.2): Parsing Parameters — a key the parameters already hold has its value overwritten by the later one

## Configuration

```toml
[rules.cross_origin_embedder_policy_valid]
enabled = true
```

## Examples

### ✅ Good (response)

```http
HTTP/1.1 200 OK
Cross-Origin-Embedder-Policy: require-corp
```

### ✅ Good (with a reporting endpoint, and surrounding whitespace tolerated)

```http
HTTP/1.1 200 OK
Cross-Origin-Embedder-Policy:  credentialless; report-to="coep"  
```

### ✅ Good (the report-only header, watching a policy before it is enforced)

```http
HTTP/1.1 200 OK
Cross-Origin-Embedder-Policy-Report-Only: require-corp; report-to="coep"
```

### ❌ Bad (the endpoint is a Token, and a browser takes it only from a String: the report-only header then does nothing at all)

```http
HTTP/1.1 200 OK
Cross-Origin-Embedder-Policy-Report-Only: require-corp; report-to=coep
```

### ❌ Bad (a token is compared as written, and a browser ignores this one)

```http
HTTP/1.1 200 OK
Cross-Origin-Embedder-Policy: Require-Corp
```

### ❌ Bad (valid but insecure value)

```http
HTTP/1.1 200 OK
Cross-Origin-Embedder-Policy: unsafe-none
```

### ✅ Good (the same value over plain http: no value of the header isolates a non-secure context)

```http
> GET http://example.com/ HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cross-Origin-Embedder-Policy: unsafe-none
```

### ✅ Good (the same value on an image's answer: no Document or worker is made from it, so no browser reads the header)

```http
> GET https://example.com/logo.png HTTP/1.1
> Host: example.com
> Sec-Fetch-Dest: image

< HTTP/1.1 200 OK
< Content-Type: image/png
< Cross-Origin-Embedder-Policy: unsafe-none
```

### ❌ Bad (comma-separated list)

```http
HTTP/1.1 200 OK
Cross-Origin-Embedder-Policy: require-corp, credentialless
```

### ❌ Bad (multiple header fields)

```http
HTTP/1.1 200 OK
Cross-Origin-Embedder-Policy: require-corp
Cross-Origin-Embedder-Policy: unsafe-none
```
