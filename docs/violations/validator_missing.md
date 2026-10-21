<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# validator_missing

A response gives a later request nothing to validate against

## Message

Response 200 carries neither ETag nor Last-Modified, so no later request can be conditional on it: a cache holding it fetches it in full again once it is stale, and a client changing the resource cannot ask the server to refuse if someone else changed it first; send either validator wherever its value can be determined

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 9110 §8.8.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.2.1): Generation: an origin server SHOULD send Last-Modified for any selected representation whose last modification date can be reasonably and consistently determined
- [RFC 9110 §8.8.3.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.3.1): Generation: an origin server SHOULD send an ETag for any selected representation for which detection of changes can be reasonably and consistently determined

## Configuration

```toml
[violations.validator_missing]
# A response gives a later request nothing to validate against
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [etag_or_last_modified_present](../rules/etag_or_last_modified_present.md)
