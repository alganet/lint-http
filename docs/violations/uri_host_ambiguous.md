<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# uri_host_ambiguous

A reference's host is read as a name by RFC 3986 and as another IPv4 address by a browser

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [URL §3.5](https://url.spec.whatwg.org/#host-parsing): Host parsing — a host that ends in a number is parsed as an IPv4 address, whose parts may be octal or hexadecimal and fewer than four, and which fails past 255 per part or past four parts

## Configuration

```toml
[violations.uri_host_ambiguous]
# A reference's host is read as a name by RFC 3986 and as another IPv4 address by a browser
severity = "warn"
```

## Reported By

- [location_header_uri_valid](../rules/location_header_uri_valid.md)
