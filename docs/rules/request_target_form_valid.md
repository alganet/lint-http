<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Request Target Form Valid

## Description

Reads an HTTP/1.x request-line's request-target and asks two things: which of the four forms it derives from, and whether the method it was sent with may use that form.

`request-target = origin-form / absolute-form / authority-form / asterisk-form` (RFC 9112 §3.2). A target derives from at least one of the four or from none, and "none" is reported: RFC 9110 §2.2 forbids a sender from generating a protocol element that matches no ABNF rule, and RFC 9112 §3.2 has the recipient of an invalid request-line answer 400 (Bad Request). An empty request-target is reported the same way, whatever the method — every one of the four derives at least one character.

**Two of the forms belong to one method each.** RFC 9110 §7.1 states both and closes with "These forms MUST NOT be used with other methods": the asterisk is a server-wide OPTIONS request's target, and a host and port is a CONNECT's. So `GET *` and `GET 192.0.2.1:443` are reported, and so is a CONNECT whose target is a path, a full URI, or anything else that is not a host and port. The method is compared as written, because the method token is case-sensitive (RFC 9110 §9.1) — `connect` is not CONNECT and owns neither form.

**A CONNECT's host and port are both required, and the grammar requires neither.** `authority-form = uri-host ":" port` is built from two `*`-quantified productions: `port` is `*DIGIT` (RFC 3986 §3.2.3) and `reg-name` is `*( unreserved / pct-encoded / sub-delims )`, so `example.com:`, `:443` and even `:` all derive from it. The name and the number are asked for in prose — RFC 9112 §3.2.3's "It consists of only the uri-host and port number of the tunnel destination, separated by a colon" and its sentence sending the scheme's default port when the target URI elides one, and RFC 9110 §7.1's "the host name and port number of the tunnel destination". Each missing half is reported as itself; a target with no colon at all is reported as not being a host and port.

**Some targets derive from two forms, and the finding says so rather than picking one.** `scheme` is `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` and `hier-part` admits a rootless path, so anything shaped `<scheme>:<digits>` is an `absolute-URI` as well as a `uri-host ":" port` — `example.com:443`, and `tel:8005551212` and `urn:123` exactly as much. Nothing in the request-line chooses between them, so the report states both readings: as a host and port it is a form only CONNECT may use, and as an absolute-URI it asks a proxy for a resource in a scheme named after the left half. Two recipients on one chain may route it two ways, and that is the finding. Where the left half is one no `scheme` generates — `192.0.2.1:443`, `[2001:db8::1]:443`, `:80` — there is no ambiguity and the report says outright that the form is CONNECT's.

**Whitespace is reported on its own, and so is a CR, LF or FF.** RFC 9112 §3.2 excludes whitespace from the request-target by name, one paragraph below the four forms, and gives the reason: the request-line is malformed, and a recipient is asked not to autocorrect it because it might be deliberately crafted to bypass a security filter along the request chain. The check covers the wider class because no component of any of the four forms admits a CR, LF or FF either, and because this rule reads no path characters — without it, `/pa%0Dth` sent raw would pass as an ordinary absolute path.

**An absolute-form target may not carry a userinfo.** RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in an `http` or `https` reference sent as a target URI. A capture records an origin-form target rebuilt from `Host`, copying the field's value whole, so a userinfo in the target is read as the client's own writing only where `Host` carries none; where it does, `host_userinfo_forbidden` reports the `Host` and this rule adds nothing beside it. The finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1).

**Nor may it name no host.** RFC 9110 §4.2.1 and §4.2.2 forbid a sender to generate an `http` or `https` URI with an empty host identifier, so `GET http:///p` is reported. A capture writes exactly that value when it rebuilds an origin-form target beside a `Host` that is absent, empty, repeated or invalid (RFC 9112 §3.3), so the finding is made only beside one `Host` naming a host and port, which a reconstruction would have written into the target. A target naming no authority at all (`GET http:/h.example/p`) fails the two schemes' own grammars; a reconstruction always writes the `//`, so that one is reported whatever `Host` says.

**What this rule does not decide.**

- **Whether origin-form or absolute-form was the right choice.** §3.2.1 requires the absolute path and query when the request goes directly to an origin server, and §3.2.2 requires the full target URI when it goes to a proxy — and no captured message says which the client believed it was addressing. Both are therefore accepted from every method other than CONNECT. §3.2.2's "A server MUST accept the absolute-form in requests even though most HTTP/1.1 clients will only send the absolute-form to a proxy" is why that silence is the right answer rather than a tolerance.
- **What is inside a path, query or scheme.** A leading `/` is the whole of the origin-form test here; `request_target_no_fragment` and `request_uri_percent_encoding_valid` read the characters. A scheme is checked for being a scheme, not for being one anybody serves.
- **Anything sent over HTTP/2 or HTTP/3.** Those versions carry the request target's components in pseudo-header fields, where the asterisk is a `:path` value (RFC 9113 §8.3.1, RFC 9114 §4.3.1) and a CONNECT's destination is an `:authority` with no `:path` at all. A capture of such a request holds the target URI its transport reassembled, not a request-target, so an asterisk arrives inside an authority and measuring it against these productions would report the reassembly rather than the sender. `http2_pseudo_headers_valid` and `http3_pseudo_headers_valid` are the rules that read pseudo-header fields, and the second of them asks §7.1's question about the asterisk in its own version's terms.
- **A CONNECT this proxy itself handled.** A CONNECT request is answered by the tunnel and never becomes a transaction here, so the CONNECT findings above are reachable only in a capture recorded elsewhere and read back in.

## Violations

- [authority_tunnel_host_empty](../violations/authority_tunnel_host_empty.md) — A CONNECT's destination names a port and no host
- [authority_tunnel_port_empty](../violations/authority_tunnel_port_empty.md) — A CONNECT's destination ends at the colon with no port
- [authority_tunnel_port_invalid](../violations/authority_tunnel_port_invalid.md) — A CONNECT's destination names a port no transport has
- [request_target_asterisk_forbidden](../violations/request_target_asterisk_forbidden.md) — The asterisk target is sent with a method other than OPTIONS
- [request_target_authority_form_forbidden](../violations/request_target_authority_form_forbidden.md) — The host-and-port target is sent with a method other than CONNECT
- [request_target_connect_form_invalid](../violations/request_target_connect_form_invalid.md) — A CONNECT's request-target is not a host and port
- [request_target_empty](../violations/request_target_empty.md) — A request-line carries no request-target
- [request_target_form_ambiguous](../violations/request_target_form_ambiguous.md) — A request-target derives from two of the four forms at once
- [request_target_malformed](../violations/request_target_malformed.md) — A request-target derives from none of the four forms
- [request_target_whitespace_forbidden](../violations/request_target_whitespace_forbidden.md) — A request-target carries whitespace
- [uri_authority_missing](../violations/uri_authority_missing.md) — An http or https reference names no authority
- [uri_host_empty](../violations/uri_host_empty.md) — An http or https reference names no host
- [uri_userinfo_forbidden](../violations/uri_userinfo_forbidden.md) — An http or https reference carries a userinfo

## Specifications

- [RFC 9112 §3.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2): Request Target — `request-target = origin-form / absolute-form / authority-form / asterisk-form`, no whitespace allowed in any of them, the recipient's SHOULD to answer 400 rather than autocorrect, and why: a request-line like that might be crafted to bypass a filter along the chain
- [RFC 9112 §3.2.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.3): authority-form — `authority-form = uri-host ":" port`, the MUST that a CONNECT send only the host and port of the tunnel destination as its request-target, and the form being used for CONNECT requests only
- [RFC 9112 §3.2.4](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.4): asterisk-form: the server-wide OPTIONS request's target
- [RFC 9110 §7.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.1): Determining the Target Resource — the two method-specific forms, the MUST NOT that keeps each to its method, and the reconstruction being specific to each major protocol version
- [RFC 9110 §2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2): Conformance — a sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules
- [RFC 9110 §9.3.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6): CONNECT — the host and port number of the tunnel destination, the absence of a default port, and the server's MUST to reject an empty or invalid one. This is where the port requirements come from; the grammar states none.
- [RFC 6335 §6](https://www.rfc-editor.org/rfc/rfc6335.html#section-6): Port Number Ranges — the 16-bit namespace that bounds a CONNECT's port above, and the reserved edge values that are why `0` is not reported
- [RFC 9110 §4.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1): http URI Scheme — a TCP connection and no more, `http-URI = "http" "://" authority path-abempty [ "?" query ]`, the default port, and the MUST NOT against an empty host identifier with the recipient's MUST to reject one
- [RFC 9110 §4.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2): https URI Scheme — what "secured" means for a resource named by one and the client's MUST to secure its requests for it, the same shape as the http scheme with TLS and port 443, and the MUST NOT against an empty host identifier
- [RFC 9110 §4.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4): Deprecation of userinfo in http(s) URIs — a sender MUST NOT generate the subcomponent and its "@" in an http or https reference sent as a target URI or a field value, and a recipient SHOULD treat its presence as an error, since it is likely there to obscure the authority

## Configuration

```toml
[rules.request_target_form_valid]
enabled = true
```

## Examples

### ✅ Good Request

```http
OPTIONS * HTTP/1.1
CONNECT www.example.com:80 HTTP/1.1
GET /where?q=now HTTP/1.1
GET http://www.example.org/pub/WWW/TheProject.html HTTP/1.1
```

### ❌ Bad Request

```http
GET * HTTP/1.1
GET 192.0.2.1:443 HTTP/1.1
GET example.com:443 HTTP/1.1
CONNECT /not-a-host-and-port HTTP/1.1
CONNECT www.example.com: HTTP/1.1
```

### ❌ Bad Nothing where the element goes: every one of the four forms derives at least one character

```http
GET  HTTP/1.1
```

### ❌ Bad `port` is `*DIGIT` and bounds nothing, so the grammar admits a number the transport has no room for

```http
CONNECT example.com:70000 HTTP/1.1
```

### ❌ Bad A space a user agent failed to encode out of a hypertext reference, which a recipient is asked not to autocorrect

```http
GET /a path with spaces HTTP/1.1
```
