<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Reporting-Endpoints URL Valid

## Description

Reads the URL each `Reporting-Endpoints` member declares, which is where a user agent sends the origin's reports.

**Each member is a String naming a potentially trustworthy URL.** The Reporting API §3.2: "The entry value MUST be a string", and "the URL that the member's value represents MUST be potentially trustworthy" — "Non-secure endpoints will be ignored." A member that is a Token, a bare key or an Inner List, and one naming an `http` URL to a host other than the user agent's own machine (which Secure Contexts trusts over any scheme), are each reported: the user agent skips the endpoint, and the reports naming it go nowhere. A relative reference resolves against the response, whose own trustworthiness §3.3 asks before any member is read.

**An `http` or `https` endpoint may not carry a userinfo.** The Reporting API defines each endpoint as "a String Item, which is interpreted as a URI-reference", so the member's string is a reference generated in a field value, and RFC 9110 §4.2.4 forbids a sender to generate the userinfo subcomponent and its `@` in one. A network-path reference (`//user@host/r`) takes the response's scheme and is read the same way; a reference under another scheme is outside the sentence. The finding names the member's key and withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1). A member naming no host — `https:///r` — is reported too, under RFC 9110 §4.2.1 and §4.2.2, which forbid a sender to generate an `http` or `https` URI with an empty host identifier; one URL may draw both findings. A member naming no authority at all (`https:/r`) fails the two schemes' own grammars and is reported as that.

**Each endpoint is written in the URI alphabet.** The string is a `URI-reference`, so it is read as every other reference field's value is: a character RFC 3986 §2 gives no place (`{`, `|`, a space), a `%` not followed by two hex digits (§2.1), a square bracket anywhere but around an IP-literal host (§3.2.2), and a second `#` inside the fragment (§3.5) are each reported, with any password withheld from the finding.

**What this rule does not decide.** Whether the field parses as a Dictionary is `structured_headers_valid`'s finding, and a field that does not parse declares no endpoint here either.

## Violations

- [percent_encoding_digits_missing](../violations/percent_encoding_digits_missing.md) — Percent-encoding stops before its two hexadecimal digits
- [percent_encoding_malformed](../violations/percent_encoding_malformed.md) — Percent-encoding is not two hexadecimal digits
- [reporting_endpoints_member_invalid](../violations/reporting_endpoints_member_invalid.md) — A Reporting-Endpoints member is not a String
- [reporting_endpoints_url_forbidden](../violations/reporting_endpoints_url_forbidden.md) — A Reporting-Endpoints endpoint names a URL that is not potentially trustworthy
- [uri_authority_missing](../violations/uri_authority_missing.md) — An http or https reference names no authority
- [uri_bracket_forbidden](../violations/uri_bracket_forbidden.md) — Path, query or fragment holds a square bracket
- [uri_character_forbidden](../violations/uri_character_forbidden.md) — Value holds a character no URI is written with
- [uri_fragment_character_forbidden](../violations/uri_fragment_character_forbidden.md) — A fragment holds a number sign of its own
- [uri_host_empty](../violations/uri_host_empty.md) — An http or https reference names no host
- [uri_userinfo_forbidden](../violations/uri_userinfo_forbidden.md) — An http or https reference carries a userinfo

## Specifications

- [Reporting API §3.2](https://www.w3.org/TR/reporting-1/#header): `Reporting-Endpoints` — a Dictionary whose every member is an endpoint, defined by a String Item interpreted as a URI-reference; the entry value MUST be a string, and the URL it represents MUST be potentially trustworthy
- [RFC 9110 §4.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1): http URI Scheme — a TCP connection and no more, `http-URI = "http" "://" authority path-abempty [ "?" query ]`, the default port, and the MUST NOT against an empty host identifier with the recipient's MUST to reject one
- [RFC 9110 §4.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2): https URI Scheme — what "secured" means for a resource named by one and the client's MUST to secure its requests for it, the same shape as the http scheme with TLS and port 443, and the MUST NOT against an empty host identifier
- [RFC 9110 §4.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4): Deprecation of userinfo in http(s) URIs — a sender MUST NOT generate the subcomponent and its "@" in an http or https reference sent as a target URI or a field value, and a recipient SHOULD treat its presence as an error, since it is likely there to obscure the authority
- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed
- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes
- [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2): Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere
- [RFC 3986 §3.5](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.5): Fragment: indicated by a number sign and terminated by the end of the URI; separated from the rest of the URI before a dereference and resolved solely by the user agent

## Configuration

```toml
[rules.reporting_endpoints_url_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Reporting-Endpoints: csp="https://reports.example/csp", default="/reports"
```

### ❌ Bad an `https` endpoint may not carry a userinfo, and every report sent there carries the credential

```http
HTTP/1.1 200 OK
Reporting-Endpoints: default="https://collector:s3cret@reports.example/r"
```

### ❌ Bad an endpoint written as a Token, which a user agent skips

```http
HTTP/1.1 200 OK
Reporting-Endpoints: default=reports
```

### ❌ Bad an endpoint over plain http, which a user agent ignores

```http
HTTP/1.1 200 OK
Reporting-Endpoints: default="http://reports.example/r"
```

### ❌ Bad a brace is no character a URI is written with, so the endpoint names no URL until it is percent-encoded

```http
HTTP/1.1 200 OK
Reporting-Endpoints: default="https://reports.example/r?x={1}"
```
