<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# html_charset_forbidden

An HTML page is labelled with a charset other than utf-8

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [HTML Semantics §4.2.5.4](https://html.spec.whatwg.org/multipage/semantics.html#charset): Specifying the document's character encoding: a declaration, where there is one, names "utf-8", and the page is UTF-8 whether or not there is one

## Configuration

```toml
[violations.html_charset_forbidden]
# An HTML page is labelled with a charset other than utf-8
severity = "error"
```

## Reported By

- [media_type_charset_valid](../rules/media_type_charset_valid.md)
