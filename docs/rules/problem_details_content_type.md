<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Problem Details Content Type

## Description

Reports an error response (4xx or 5xx) whose `Content-Type` is one of the three **generic** JSON or XML media types — `application/json`, `application/xml`, `text/xml` — as a candidate for problem details, the format RFC 9457 defines to carry machine-readable details of an error as `application/problem+json` or `application/problem+xml`. RFC 9457 obsoletes RFC 7807.

**The finding is advisory: no RFC requires problem details.** RFC 9457 says they "can be used with any HTTP status code, but they most naturally fit the semantics of 4xx and 5xx responses", which is where this rule looks, and it twice says that a sender with a format of its own should keep it: §1 notes that where the response is still a representation of a resource "it's often preferable to describe the relevant details in that application's format", and §4 that problem details are "intended to avoid the necessity of establishing new 'fault' or 'error' document formats, not to replace existing domain-specific formats". A finding means this error response carries no error format at all, not that its sender did anything wrong.

That is why the reported set stops at the three generic media types. A subtype ending in `+json` or `+xml` (`application/hal+json`, `application/vnd.api+json`) names a specific format, so the sender has the one RFC 9457 prefers and the rule says nothing. Five protocols that ride on HTTP fix the format of their errors under a generic type, and name themselves where a reader can see it. An OAuth 2.0 token request names its protocol in the `grant_type` its form-encoded content carries (RFC 6749 §4.1.3), and §5.2 fixes the error that answers it: an `error` member, with its siblings, in an `application/json` object. An OData service MUST name its protocol in `OData-Version` on every response, and OData JSON Format §21.1 fixes the error body. A JSON-RPC 2.0 response names its protocol in a `jsonrpc` member of exactly "2.0" and carries its error in an `error` member (§5), and a batch is an array of them (§6). An XML document names its format in its document element: RFC 4918 §16's top-level `error` element in the "DAV:" namespace, which a WebDAV server SHOULD use and serves as `application/xml`, and SOAP 1.1 §6.2's `Envelope` holding a fault, which a SOAP 1.1 server MUST send on a 500 as `text/xml`. An error in any of the five is not reported: problem details in its place would break the sentence its client reads errors by. All but OData are read from the captured octets, so content under a content coding, or beside a response to HEAD, is not read and the advice stands. It also says nothing about a `Content-Type` it cannot parse, which is `content_type_valid`'s finding, nor about a response carrying no `Content-Type` at all, which is `content_type_present`'s. A response carrying **two** `Content-Type` field lines is declined for a third reason: RFC 9110 §8.3 says recipients often act on the last syntactically valid member, so which media type the peer reads is not knowable, and `content_type_valid` reports the duplication itself.

## Violations

- [problem_details_missing](../violations/problem_details_missing.md) — An error response carries a generic media type and no error format

## Specifications

- [RFC 9457 §1](https://www.rfc-editor.org/rfc/rfc9457.html#section-1): Which status codes problem details suit, and the two sentences saying an application-specific format is often the better answer — between them the reason this finding is advice and not a defect
- [RFC 9457 §3](https://www.rfc-editor.org/rfc/rfc9457.html#section-3): The problem details JSON object, and the media type that identifies it: `application/problem+json`
- [RFC 9457 §B](https://www.rfc-editor.org/rfc/rfc9457.html#appendix-B): The equivalent XML format and its media type, `application/problem+xml` — the second value this rule accepts is defined in an appendix, not in the body of the document
- [RFC 9110 §8.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3): The field this rule reads: that it is a singleton and what recipients do when it is sent twice (the reason a duplicated field line is declined), and, in §8.3.1, that its type and subtype tokens are case-insensitive
- [RFC 4918 §16](https://www.rfc-editor.org/rfc/rfc4918.html#section-16): WebDAV's error format: a top-level `error` element in the "DAV:" namespace, which a server SHOULD use for the conditions the document defines, served as `application/xml` (§8.2) -- the reason an error body in that format is not advised
- [SOAP 1.1 §6.2](https://www.w3.org/TR/2000/NOTE-SOAP-20000508/#_Toc478383529): A SOAP 1.1 error is a 500 carrying a SOAP Fault in an `Envelope`, served as `text/xml` (§6) -- the reason an error body in that format is not advised
- [OData JSON Format §21.1](https://docs.oasis-open.org/odata/odata-json-format/v4.01/odata-json-format-v4.01.html#sec_ErrorResponse): OData's JSON error body, a single object with one `error` member, which Protocol §9.4 defers to and Protocol §8.1.5 names by the `OData-Version` field every OData response carries -- the reason an OData error is not advised
- [JSON-RPC 2.0 §5](https://www.jsonrpc.org/specification#response_object): A JSON-RPC server MUST reply with a Response object, named by a `jsonrpc` member of exactly "2.0" and carrying an `error` member on error -- the reason a JSON-RPC error is not advised

## Configuration

```toml
[rules.problem_details_content_type]
enabled = true
```

## Examples

### ✅ Good problem details, in the media type that names them

```http
HTTP/1.1 400 Bad Request
Content-Type: application/problem+json

{"type":"https://example.com/probs/out-of-credit","title":"You do not have enough credit","status":400}
```

### ✅ Good an application's own error format — RFC 9457 §4 says to keep it

```http
HTTP/1.1 422 Unprocessable Content
Content-Type: application/vnd.api+json

{"errors":[{"status":"422","title":"must be a positive integer"}]}
```

### ✅ Good WebDAV's own error format, which RFC 4918 §16 asks a server to use

```http
HTTP/1.1 403 Forbidden
Content-Type: application/xml; charset="utf-8"

<?xml version="1.0" encoding="utf-8" ?>
<D:error xmlns:D="DAV:"><D:need-privileges/></D:error>
```

### ❌ Bad the content is problem details; the media type does not say so

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/json

{"type":"https://example.com/probs/internal","title":"Internal error","status":500}
```
