<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_type_destination_conflicting

A script or stylesheet load is answered with a type it refuses

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [Fetch §3.6.1](https://fetch.spec.whatwg.org/#should-response-to-request-be-blocked-due-to-nosniff?): Should response to request be blocked due to nosniff? — a script-like destination refused anything but a JavaScript MIME type, a style destination anything but `text/css`
- [Fetch §2.10](https://fetch.spec.whatwg.org/#should-response-to-request-be-blocked-due-to-mime-type?): Should response to request be blocked due to its MIME type? — a script-like destination refused `audio/*`, `image/*`, `video/*` and `text/csv`

## Configuration

```toml
[violations.content_type_destination_conflicting]
# A script or stylesheet load is answered with a type it refuses
severity = "error"
```

## Reported By

- [content_type_and_destination_consistent](../rules/content_type_and_destination_consistent.md)
