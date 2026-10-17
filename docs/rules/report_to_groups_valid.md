<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Report-To Endpoint Groups

## Description

This rule reads the `Report-To` response header — the named endpoint groups an origin declares as the destination for its CSP violation reports, network errors and deprecation reports — and reports two things about it.

**No specification defines the field any more.** The W3C Reporting API once did; the document at that URL now defines `Reporting-Endpoints` and no longer contains the string `Report-To` at all. So there is no current specification to read the field against and no superseded one that says what replaced it, and MDN's page — which marks the field Deprecated and Non-standard and says in as many words that `Reporting-Endpoints` replaced it — is the document this rule cites. That is the footing `x_xss_protection_value_valid` already stands on: a field deployments send in quantity and no standards document defines.

**The finding is a move, not a deletion — and the destination depends on what else the response carries.** The group names declared here are exactly the names a `Content-Security-Policy` `report-to` directive and a `NEL` policy's `report_to` member point at, so an origin that simply drops the field loses the reporting it still has. `Reporting-Endpoints` serves the first of those two: it declares *endpoints*, a name against a single URL, where this field declares *endpoint groups*, and a `NEL` policy sends its reports to an endpoint group. Network Error Logging names no field other than this one to declare a group in — the document does not contain the string `Reporting-Endpoints`, and its own worked example writes `Report-To` and `NEL` in the same response. So the message reads the response first: it names `Reporting-Endpoints` as where the `Content-Security-Policy` groups go, and where a `NEL` is beside the field it says the field stays.

**The syntax is `NEL`'s syntax.** MDN writes the value as one or more endpoint-group definitions "defined as a JSON array that omits the surrounding `[` and `]` markers", which is HTTP-JFV §4: combine the field lines, add the brackets back, run a JSON parser. A value that does not survive that is `report_to_malformed`, and it costs the origin every group in the field rather than the malformed one — the array is one JSON document, so a parser that refuses it declares nothing.

**Joining the lines is not a nicety.** A response declaring two groups commonly writes them on two field lines — major CDNs do — and a rule reading only the first line would report half a well-formed array as a broken one. The lines are joined before anything parses them, as HTTP-JFV §4's own first step requires and RFC 9110 §5.3 licenses.

**The delimiter is what real origins get wrong, and they get it wrong twice.** JSON writes a string with DQUOTE, so `{'group':'default','max_age':3600}` is refused entire — and an origin whose templating wrote `Report-To` with apostrophes wrote its `NEL` the same way. `nel_malformed` reports that one. Both findings are needed for either to be actionable: repairing the policy alone leaves it naming a group that a still-unparseable `Report-To` never declared.

**Members are not read.** MDN names `group`, `max_age` and `endpoints` and marks none of them required, and the draft that did state requirements is a snapshot the W3C has replaced. An entry claiming a member is REQUIRED would rest on no document in force, so the reading stops at the parse — with one exception that is not about the members' presence: an endpoint's `url` is where reports are sent, and an `http` or `https` one carrying a userinfo is reported, because RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in a reference sent as a field value. The finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1). One naming no host is reported too, under RFC 9110 §4.2.1 and §4.2.2, and one naming no authority at all, which those sections' grammars refuse.

## Violations

- [json_number_invalid](../violations/json_number_invalid.md) — A JSON number is past a double's range
- [report_to_malformed](../violations/report_to_malformed.md) — Report-To does not parse, so none of the endpoint groups it declares exist
- [report_to_obsolete](../violations/report_to_obsolete.md) — A response declares its endpoint groups in a field that has been replaced
- [uri_authority_missing](../violations/uri_authority_missing.md) — An http or https reference names no authority
- [uri_host_empty](../violations/uri_host_empty.md) — An http or https reference names no host
- [uri_userinfo_forbidden](../violations/uri_userinfo_forbidden.md) — An http or https reference carries a userinfo

## Specifications

- [MDN Report-To](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Report-To): Report-To — a response header marked Deprecated and Non-standard, replaced by `Reporting-Endpoints`, whose value is one or more endpoint-group definitions written as a JSON array with the surrounding brackets omitted
- [Network Error Logging §4.1.1](https://www.w3.org/TR/network-error-logging/#the-report_to-member): The report_to member — REQUIRED to register a NEL policy, OPTIONAL to remove one, and a MUST that its value is a string
- [draft-reschke-http-jfv-07 §2](https://datatracker.ietf.org/doc/html/draft-reschke-http-jfv-07#section-2): Syntax — `json-field-value = #json-field-item`, the comma-separated list of JSON texts that a field deferring to this draft carries
- [draft-reschke-http-jfv-07 §4](https://datatracker.ietf.org/doc/html/draft-reschke-http-jfv-07#section-4): Recipient Requirements — combine the field lines, add a leading "[" and a trailing "]", run a JSON parser; pinned to -07 because the unversioned draft is now a stub with no § 4 in it
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Why several field lines are one value here: HTTP-JFV § 4 combines them before parsing, which is this section's list rule
- [RFC 9110 §4.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1): http URI Scheme — a TCP connection and no more, `http-URI = "http" "://" authority path-abempty [ "?" query ]`, the default port, and the MUST NOT against an empty host identifier with the recipient's MUST to reject one
- [RFC 9110 §4.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2): https URI Scheme — what "secured" means for a resource named by one and the client's MUST to secure its requests for it, the same shape as the http scheme with TLS and port 443, and the MUST NOT against an empty host identifier
- [RFC 9110 §4.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4): Deprecation of userinfo in http(s) URIs — a sender MUST NOT generate the subcomponent and its "@" in an http or https reference sent as a target URI or a field value, and a recipient SHOULD treat its presence as an error, since it is likely there to obscure the authority
- [RFC 8259 §6](https://www.rfc-editor.org/rfc/rfc8259.html#section-6): Numbers — the grammar admits any magnitude, implementations may limit range and precision, and a number past IEEE 754 double's range is named as an interoperability problem

## Configuration

```toml
[rules.report_to_groups_valid]
enabled = true
```

## Examples

### ✅ Good (the field the groups move to)

```http
HTTP/1.1 200 OK
Reporting-Endpoints: csp-endpoint="https://example.com/csp-reports"
```

### ❌ Bad (a well-formed value, in a field that has been replaced)

```http
HTTP/1.1 200 OK
Report-To: {"group":"csp-endpoint","max_age":10886400,"endpoints":[{"url":"https://example.com/csp-reports"}]}
```

### ❌ Bad (NEL beside it sends to an endpoint group, so the field stays)

```http
HTTP/1.1 200 OK
Report-To: {"group":"network-errors","max_age":2592000,"endpoints":[{"url":"https://example.com/upload-reports"}]}
NEL: {"report_to":"network-errors","max_age":2592000}
```

### ❌ Bad (JSON writes a string with DQUOTE, so no group is declared at all)

```http
HTTP/1.1 200 OK
Report-To: {'group':'default','max_age':3600,'endpoints':[{'url':'https://example.com/reports'}]}
```

### ❌ Bad (two groups on two field lines are one array, and it parses)

```http
HTTP/1.1 200 OK
Report-To: {"group":"a","max_age":3600,"endpoints":[{"url":"https://example.com/a"}]}
Report-To: {"group":"b","max_age":3600,"endpoints":[{"url":"https://example.com/b"}]}
```
