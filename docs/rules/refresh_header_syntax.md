<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Refresh header syntax

## Description

Validate the syntax of the `Refresh` response header. Long treated as non-standard, it is now specified by the HTML Standard (§ 7.8), which says it is the HTTP equivalent of a `meta` element with `http-equiv="refresh"` and *takes the same value*. That value has exactly two conforming forms: a delay in seconds on its own, or a delay followed by `;`, one or more spaces, `URL=` (in any case), and a valid URL string that does not begin with a quote. This rule reports a value matching neither, and, at `info`, a `URL=` with nothing after it: the empty string is a valid URL string and refreshes the document itself, so the value conforms and only the target it may have meant is missing.

Where the verdicts come from, since § 7.8 states no requirement of its own: the `must` is the authoring conformance requirement written for the `meta` pragma's content attribute, and "takes the same value" is the sentence that carries it to the field. The URL is judged against the WHATWG URL Standard's alphabet — its *URL units* — rather than RFC 3986's, so a non-ASCII octet is a URL code point here, and a relative reference such as `1http://x` is a conforming URL rather than a malformed scheme.

Only the URL's alphabet is checked. Whether its components are in a legal order, and whether its host parses, are the URL parser's questions and are not asked.

**An `http` or `https` URL may not carry a userinfo.** RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in such a reference sent as a field value, and tells a recipient to treat one as an error, since it is likely there to obscure where the refresh navigates. The URL is the one HTML's processing model navigates to, so a value the authoring requirement refuses — `0;url=…`, a quoted URL — is still read, and a network-path URL takes the document's scheme. The finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1). An `http` or `https` URL naming no host — `0; url=https:///next` — is reported too, under RFC 9110 §4.2.1 and §4.2.2, which forbid a sender to generate one with an empty host identifier; one naming no authority at all (`0; url=https:/next`) fails the two schemes' own grammars.

More than one `Refresh` field line is reported on its own terms: HTML records that it has no specification for that case, so the finding is an interoperability report rather than a violation of a stated requirement, and nothing further is measured — the string a recipient parses is the combination of the lines, not any one of them. The userinfo is the exception, read on each line: §4.2.4 is about the reference the sender generated, and each line holds one.

**On the answer to a subresource request** the header is not read, since the response becomes no Document, and an empty `URL=` there says so in place of the refresh it would cause.

## Violations

- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [refresh_url_empty](../violations/refresh_url_empty.md) — A Refresh value writes URL= with no URL
- [refresh_url_malformed](../violations/refresh_url_malformed.md) — A Refresh URL is not a valid URL string
- [refresh_value_malformed](../violations/refresh_value_malformed.md) — A Refresh value is neither of the two forms
- [uri_authority_missing](../violations/uri_authority_missing.md) — An http or https reference names no authority
- [uri_host_empty](../violations/uri_host_empty.md) — An http or https reference names no host
- [uri_userinfo_forbidden](../violations/uri_userinfo_forbidden.md) — An http or https reference carries a userinfo

## Specifications

- [HTML Speculative Loading §7.8](https://html.spec.whatwg.org/multipage/speculative-loading.html#the-refresh-header): The `Refresh` header. Three sentences: it is the `meta` pragma's HTTP equivalent, it takes the same value, and its processing model is elsewhere. It states no requirement of its own
- [HTML Semantics §4.2.5.3](https://html.spec.whatwg.org/multipage/semantics.html#attr-meta-http-equiv-refresh): Refresh state: the shared declarative refresh steps, and the authoring conformance requirement this subject enforces — the only sentence in HTML that says what a conforming value looks like
- [HTML Document Lifecycle §7.5.1](https://html.spec.whatwg.org/multipage/document-lifecycle.html#initialise-the-document-object): Create and initialize a Document object: the field is isomorphic-decoded before parsing, and a note records that multiple field lines are unspecified
- [URL §4.3](https://url.spec.whatwg.org/#url-writing): URL writing: valid URL string, URL code points and URL units — the alphabet the `URL=` value is judged against, which is not RFC 3986's
- [MDN Refresh](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Refresh): `Refresh` header, with browser support notes
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [RFC 9110 §4.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1): http URI Scheme — a TCP connection and no more, `http-URI = "http" "://" authority path-abempty [ "?" query ]`, the default port, and the MUST NOT against an empty host identifier with the recipient's MUST to reject one
- [RFC 9110 §4.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2): https URI Scheme — what "secured" means for a resource named by one and the client's MUST to secure its requests for it, the same shape as the http scheme with TLS and port 443, and the MUST NOT against an empty host identifier
- [RFC 9110 §4.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4): Deprecation of userinfo in http(s) URIs — a sender MUST NOT generate the subcomponent and its "@" in an http or https reference sent as a target URI or a field value, and a recipient SHOULD treat its presence as an error, since it is likely there to obscure the authority

## Configuration

```toml
[rules.refresh_header_syntax]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Refresh: 5

HTTP/1.1 200 OK
Refresh: 10; url=/new

HTTP/1.1 200 OK
Refresh: 0; URL=/report?from=a,b;to=c
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Refresh: bad

HTTP/1.1 200 OK
Refresh: +5

HTTP/1.1 200 OK
Refresh: 10;url=/new

HTTP/1.1 200 OK
Refresh: 5; url=

HTTP/1.1 200 OK
Refresh: 5; url="/new"

HTTP/1.1 200 OK
Refresh: 5; foo=bar

HTTP/1.1 200 OK
Refresh: 5, 10
```
