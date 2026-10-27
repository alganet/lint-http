<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# HSTS Host Redirects Plain HTTP to HTTPS

## Description

Reads the answer to a request made over `http` to a host that has already sent this client an HSTS policy over `https`. RFC 6797 §7.2 has such a host answer with a permanent redirect, such as `301`, whose `Location` is an `https` URI. A user agent holding the policy never sends the request, since it rewrites the URI itself; the client that does is one with no policy yet, or one whose policy expired, and the redirect is how it reaches `https` and reads the policy.

**Anything else is reported at `warn`**, from the SHOULD: content served over `http`, an error status, a `302` or `307`, and a permanent redirect whose `Location` is not `https`. The finding names what was sent. §7.2's note gives the reasons the sentence is not a MUST, the risk of server-side redirects and sites whose third-party parts break when redirected, and the finding does not weigh them for the deployment.

**The host is known from the same client's history**: an earlier `https` response from the same host carrying a `Strict-Transport-Security` whose first line states a `max-age` above zero. A host never seen over `https`, one whose last policy was `max-age=0`, a host written as an IP address, which §8.1.1 has a user agent never note as an HSTS host, and a request whose transport the capture does not state are not asked.

## Violations

- [strict_transport_security_redirect_missing](../violations/strict_transport_security_redirect_missing.md) — An HSTS host answers plain http without a permanent redirect to https

## Specifications

- [RFC 6797 §7.2](https://www.rfc-editor.org/rfc/rfc6797.html#section-7.2): HTTP Request Type

## Configuration

```toml
[rules.strict_transport_security_redirect_present]
enabled = true
```

## Examples

### ✅ Good (the request in the clear is sent to https permanently)

```http
GET https://example.com/ HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000

GET http://example.com/ HTTP/1.1
Host: example.com

HTTP/1.1 301 Moved Permanently
Location: https://example.com/
```

### ❌ Bad (the page is served over http to a client with no policy)

```http
GET https://example.com/ HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000

GET http://example.com/ HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Content-Type: text/html
```
