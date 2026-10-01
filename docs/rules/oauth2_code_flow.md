<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Stateful OAuth2 Authorization Code Flow

## Description

Clients MUST prevent cross-site request forgery against their redirection URI: without a binding between the authorization request and the callback, a malicious site can make the user agent deliver an authorization `code` it never asked for, and the client attaches the attacker's grant to the victim's session. RFC 6749 §10.12 named the `state` parameter as the way to do it, and RFC 9700 §2.1, which updates RFC 6749, names three: PKCE, an OpenID Connect `nonce`, and "Otherwise" a `state` that MUST be used.

So an authorization request with `response_type=code` is reported when it carries none of them: no non-empty `state`, no `code_challenge`, and no `nonce` in an OpenID Connect (`scope` containing `openid`) request. A request passing its parameters in a request object (RFC 9101's `request`, or RFC 9126's `request_uri`) is not judged, since the authorization server uses only the parameters in the object and the query does not show them.

The callback owes its `state` back only where the request sent one (RFC 6749 §4.1.2), in the exact value received: both messages carry it form-encoded, so it is compared decoded, and `%2F` and `%2f` are one value.

The lint rule observes outgoing requests from a user agent.  It records any `state` seen in authorization requests and, when a later request carries an authorization `code`, verifies that a matching `state` occurred previously. Violations are raised for a request that binds its flow to nothing, a callback that drops a `state` every request it could answer sent, and a callback whose `state` no request this client was seen to make carried.

The check does not assume the authorization request and callback share a common origin — the redirect is typically to the client's own domain while the initial request targets the identity provider — and the history it reads is scoped to the client rather than to an origin for exactly that reason. It is scoped to the client and no wider: the `state` parameter binds a callback to a request the same user agent made, so correlating across user agents would be a different sentence.

## Violations

- [oauth2_callback_state_missing](../violations/oauth2_callback_state_missing.md) — An authorization callback carries a code and no state
- [oauth2_request_state_missing](../violations/oauth2_request_state_missing.md) — An authorization request carries no state to bind against
- [oauth2_state_conflicting](../violations/oauth2_state_conflicting.md) — A callback's state matches no request that was seen

## Specifications

- [RFC 9700 §2.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1): Protecting Redirect-Based Flows — clients MUST prevent CSRF; PKCE or an OpenID Connect nonce may provide it, and otherwise a one-time CSRF token in state MUST be used (the basis for every entry in this subject)
- [RFC 6749 §4.1.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.1): Authorization Request — response_type MUST be "code"; the state parameter is RECOMMENDED
- [RFC 6749 §4.1.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2): Authorization Response — the callback carries the code, and echoes the exact state if the request had one
- [RFC 6749 §10.12](https://www.rfc-editor.org/rfc/rfc6749.html#section-10.12): Cross-Site Request Forgery — the client MUST implement CSRF protection for its redirection URI and SHOULD use the state parameter for it

## Configuration

```toml
[rules.oauth2_code_flow]
enabled = true
```

## Examples

### ✅ Good

```http
> GET /authorize?response_type=code&client_id=1&state=xyz HTTP/1.1
> Host: idp.example.com

< HTTP/1.1 302 Found
< Location: https://app.example.com/callback?code=abc&state=xyz
```

### ✅ Good (PKCE binds the flow, so no state is sent or owed back)

```http
> GET /authorize?response_type=code&client_id=1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256 HTTP/1.1
> Host: idp.example.com

< HTTP/1.1 302 Found
< Location: https://app.example.com/callback?code=abc

> GET /callback?code=abc HTTP/1.1
> Host: app.example.com
```

### ❌ Bad — request with no state, PKCE or nonce

```http
> GET /authorize?response_type=code&client_id=1 HTTP/1.1
> Host: idp.example.com
```

### ❌ Bad — callback dropping the state it was sent

```http
> GET /authorize?response_type=code&client_id=1&state=xyz HTTP/1.1
> Host: idp.example.com

< HTTP/1.1 302 Found
< Location: https://app.example.com/callback?code=abc

> GET /callback?code=abc HTTP/1.1
> Host: app.example.com
```

### ❌ Bad — unmatched state

```http
> GET /authorize?response_type=code&client_id=1&state=xyz HTTP/1.1
> Host: idp.example.com

< HTTP/1.1 302 Found
< Location: https://app.example.com/callback?code=abc&state=wrong

> GET /callback?code=abc&state=wrong HTTP/1.1
> Host: app.example.com
```
