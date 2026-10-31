<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Proxy-Status Members and Parameters Have Their Types

## Description

Reads each member of a `Proxy-Status` field against the types RFC 9209 gives it.

**The identifier.** §2 has each List member identify the intermediary that inserted it, and the member "MUST have a type of either String or Token". A member that is a number, a Boolean, a Byte Sequence or an Inner List is `proxy_status_member_invalid`.

**The parameters.** Two are typed with a MUST: `received-status` "MUST be an Integer" (§2.1.4) and `next-protocol` "MUST be either a Token or Byte Sequence" (§2.1.3), each its own entry at `error`. A Byte Sequence `next-protocol` that decodes to an identifier a Token can spell is reported under the same entry, since §2.1.3 has that form "MUST be used". Three are typed without one: `error` a Token (§2.1.1), `next-hop` a String or a Token (§2.1.2) and `details` a String (§2.1.5), reported as `proxy_status_parameter_invalid` at `warn`. §2.1.5's own example writes `error` as a String; the sentence defining the parameter is what is read. A parameter written with no `=` is the Boolean true, which none of the five is.

**A proxy error type's own parameters.** §2.3 defines further parameters for some types, each typed in its entry with no keyword: `rcode` a String and `info-code` an Integer for `dns_error`, `alert-id` an Integer and `alert-message` a Token or String for `tls_alert_received`, `status-code` an Integer and `status-phrase` a String for `http_request_error`, the sizes Integers and the field names Strings for the `http_response_*_size` types, and `coding` a Token for the two coding types. They are read as `error`, `next-hop` and `details` are, under `proxy_status_parameter_invalid`, and only on a member whose `error` names the type that defines them; on any other member they are parameters the recipient does not recognise.

**Why it matters though the field parses.** RFC 9651 §2.2 has a recipient ignore the entire field when a constraint its definition sets is violated, so every intermediary's report in it is lost.

**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s; a parameter neither §2.1 nor the named error type's entry defines is an extension, which §2.1 has a recipient ignore, and is not judged, nor is which proxy error type `error` names.

## Violations

- [proxy_status_error_status_conflicting](../violations/proxy_status_error_status_conflicting.md) — A Proxy-Status error type rides on another status than the one RFC 9209 recommends for it
- [proxy_status_member_invalid](../violations/proxy_status_member_invalid.md) — A Proxy-Status member identifies its intermediary with something other than a String or Token
- [proxy_status_next_protocol_invalid](../violations/proxy_status_next_protocol_invalid.md) — A Proxy-Status next-protocol is neither a Token nor a Byte Sequence
- [proxy_status_parameter_invalid](../violations/proxy_status_parameter_invalid.md) — A Proxy-Status parameter defined with no keyword is written in another type
- [proxy_status_received_status_invalid](../violations/proxy_status_received_status_invalid.md) — A Proxy-Status received-status is not an Integer

## Specifications

- [RFC 9209 §2](https://www.rfc-editor.org/rfc/rfc9209.html#section-2): The Proxy-Status HTTP Response Header Field — a List whose members each identify an intermediary, an identifier that MUST be a String or Token, the parameters error, next-hop, next-protocol, received-status and details with the type of each, and the parameters each proxy error type defines in §2.3
- [RFC 9651 §2.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-2.2): Error Handling — a field that fails parsing is ignored, and so is one whose field-specific constraints are violated, unless its definition defines other handling

## Configuration

```toml
[rules.proxy_status_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 504 Gateway Timeout
Proxy-Status: ExampleCDN; error=connection_timeout
```

### ❌ Bad a received status written as a String, where § 2.1.4 requires an Integer

```http
HTTP/1.1 502 Bad Gateway
Proxy-Status: ExampleCDN; received-status="503"
```

### ❌ Bad an intermediary identified by an Integer

```http
HTTP/1.1 502 Bad Gateway
Proxy-Status: 1; error=dns_timeout
```

### ❌ Bad an ALPN identifier written as a String

```http
HTTP/1.1 200 OK
Proxy-Status: ExampleCDN; next-protocol="h2"
```

### ❌ Bad a TLS alert's number written as a String, where § 2.3.15 has an Integer

```http
HTTP/1.1 502 Bad Gateway
Proxy-Status: ExampleCDN; error=tls_alert_received; alert-id="40"
```

### ❌ Bad a proxy error type written as a String, where § 2.1.1 has a Token

```http
HTTP/1.1 502 Bad Gateway
Proxy-Status: ExampleCDN; error="dns_timeout"
```
