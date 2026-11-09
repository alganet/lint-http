<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Accept-CH Members Are Tokens

## Description

Reads each member of an `Accept-CH` response header for the type RFC 8942 §3.1 gives it: "Its value MUST be an sf-list (Section 3.1 of [RFC8941]) whose members are Tokens". A member of another type — a hint written as a String, an Inner List of hints, a number — is reported, with the Token to write, since a user agent matching the members against the hints it knows finds none there.

**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s finding, and a field that does not parse is not read here. Whether a Token names a hint is read by its shape alone: Client Hints Infrastructure §3.2 keeps a member only if it is a client hints token, and every one of those is `save-data` or a `sec-ch-` name (§7.1, and the documents that add hints add prefixed ones), so a Token of neither shape — `ua-model`, `platform` — is dropped, and is reported at `warn` with the prefixed name where the member reads as one. A prefixed name no document defines is not read: that is a question about a list that grows.

**The hints sent by default.** `ua`, `ua-mobile` and `ua-platform` are dropped too, but each reads as a hint in §7.3's low-entropy table, which a user agent sends on every request with no opt-in: these are reported at `info` as redundant, with deleting the member as the repair.

**The legacy names a browser still sends.** Chromium, the engine that sends client hints, still decodes `dpr`, `width`, `viewport-width` and `device-memory` and sends the old header for each, and MDN marks each name deprecated, standardized under a `Sec-CH-` one that is now preferred: these are reported at `info` as obsolete, with the prefixed name. `rtt`, `downlink` and `ect` are not reported: no engine sends a prefixed form of the network hints, and MDN documents the opt-in by the unprefixed name, so renaming them would turn the hint off.

**The transport.** §3.1: "The opt-in MUST be ignored if delivered over non-secure transport". An `Accept-CH` answering a request whose target is a plain `http` URL to a host other than the user agent's own machine is reported, since no hint it names will be sent; an origin-form target states no scheme and is not read for this, and `http://localhost` is a secure context browsers act on the field in.

**Only a top-level navigation's answer is read by a browser.** Client Hints Infrastructure §3.2 updates the hint set from the response to a navigation and aborts unless the context is top-level, so on the answer to a request whose `Sec-Fetch-Dest` names a subresource, a frame (`iframe`, `frame`, `embed`, `object`) or a worker, nothing reads the field. A member's finding still stands there and says no browser reads the header, in place of what one would send; the transport is not asked, since the opt-in it costs is never read either.

## Violations

- [accept_ch_conflicting](../violations/accept_ch_conflicting.md) — Accept-CH is sent on a response a user agent ignores it on
- [accept_ch_member_ignored](../violations/accept_ch_member_ignored.md) — An Accept-CH member names no client hint, and a user agent drops it
- [accept_ch_member_invalid](../violations/accept_ch_member_invalid.md) — An Accept-CH member is not a Token
- [accept_ch_member_obsolete](../violations/accept_ch_member_obsolete.md) — An Accept-CH member is a hint's legacy name, standardized under a Sec-CH- one
- [accept_ch_member_redundant](../violations/accept_ch_member_redundant.md) — An Accept-CH member names no client hint, and the hint it reads as is sent by default

## Specifications

- [RFC 8942 §3.1](https://www.rfc-editor.org/rfc/rfc8942.html#section-3.1): The Accept-CH Response Header Field — its value MUST be an sf-list whose members are Tokens, each a hint the server opts in to receive
- [Client Hints Infrastructure §3.2](https://wicg.github.io/client-hints-infrastructure/#accept-ch-cache-definition): Integration with HTML: the steps that read each Accept-CH member as a field-name and keep it only if it is a client hints token
- [Client Hints Infrastructure §7.1](https://wicg.github.io/client-hints-infrastructure/#client-hints-token-definition): Client hints token: the byte-lowercase form of Save-Data or of a `Sec-CH-` hint name, the list this document and the UA Client Hints one extend, every member of it either `save-data` or prefixed
- [Client Hints Infrastructure §7.3](https://wicg.github.io/client-hints-infrastructure/#low-entropy-table): Low-entropy hint table: Save-Data, Sec-CH-UA, Sec-CH-UA-Mobile and Sec-CH-UA-Platform, the hints safe to send by default, which the request steps add to every hint set before the opted-in ones
- [MDN DPR](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/DPR): DPR — a request header marked Deprecated and Non-standard, standardized as `Sec-CH-DPR`, the name now preferred; a server opts in to it with `Accept-CH: DPR`
- [MDN Device-Memory](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Device-Memory): Device-Memory — a request header marked Deprecated, standardized as `Sec-CH-Device-Memory`, the name now preferred; a server opts in to it with `Accept-CH: Device-Memory`
- [MDN Viewport-Width](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Viewport-Width): Viewport-Width — a request header marked Deprecated, standardized as `Sec-CH-Viewport-Width`, the name now preferred; a server opts in to it with `Accept-CH: Viewport-Width`
- [MDN Width](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Width): Width — a request header marked Deprecated, standardized as `Sec-CH-Width`, the name now preferred; a server opts in to it with `Accept-CH: Width`

## Configuration

```toml
[rules.accept_ch_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-UA-Model, Sec-CH-UA-Platform-Version
```

### ❌ Bad a hint written as a String

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-UA-Platform, "Sec-CH-UA-Model"
```

### ❌ Bad an early draft's hint name, which is no client hints token

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-UA-Platform, UA-Model
```

### ❌ Bad an early draft's name for a hint a user agent sends by default

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-UA-Model, UA-Mobile
```

### ❌ Bad a legacy hint name, standardized under a Sec-CH- one

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-UA-Platform, DPR
```

### ✅ Good a network hint, which no engine sends under a Sec-CH- name

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-UA-Platform, RTT, ECT
```

### ❌ Bad hints grouped in an Inner List

```http
HTTP/1.1 200 OK
Accept-CH: (Sec-CH-UA-Platform Sec-CH-UA-Model)
```

### ❌ Bad an opt-in on a response to a plain http request, which a user agent ignores

```http
> GET http://example.com/ HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Accept-CH: Sec-CH-UA-Model
```
