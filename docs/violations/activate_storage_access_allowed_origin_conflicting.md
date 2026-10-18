<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# activate_storage_access_allowed_origin_conflicting

An allowed-origin names another origin than the request's, so nothing is retried

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [Storage Access Headers §4.2](https://privacycg.github.io/storage-access-headers/#activate-storage-access-header): Storage Access Headers (Privacy CG) — `Activate-Storage-Access`: an sf-token, `load` or `retry`, with an `allowed-origin` parameter the retry check requires

## Configuration

```toml
[violations.activate_storage_access_allowed_origin_conflicting]
# An allowed-origin names another origin than the request's, so nothing is retried
severity = "warn"
```

## Reported By

- [activate_storage_access_valid](../rules/activate_storage_access_valid.md)
