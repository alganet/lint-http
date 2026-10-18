<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# access_control_wildcard_ignored

A CORS `*` is written beside credentials, for which it is no wildcard

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [Fetch §3.3.4](https://fetch.spec.whatwg.org/#http-new-header-syntax): `Access-Control-Allow-Credentials` value ABNF — one literal, byte case-sensitive, among the CORS header productions
- [Fetch §4.8](https://fetch.spec.whatwg.org/#cors-preflight-fetch): CORS-preflight fetch — a `*` in the allowed methods or headers matches only when the request's credentials mode is not "include"
- [Fetch §4.1](https://fetch.spec.whatwg.org/#main-fetch): Main fetch — `Access-Control-Expose-Headers: *` exposes every header only when the request's credentials mode is not "include"

## Configuration

```toml
[violations.access_control_wildcard_ignored]
# A CORS `*` is written beside credentials, for which it is no wildcard
severity = "warn"
```

## Reported By

- [access_control_allow_credentials_when_origin](../rules/access_control_allow_credentials_when_origin.md)
