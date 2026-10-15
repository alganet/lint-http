<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# html_charset_forbidden

An HTML page is labelled with a charset other than utf-8

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [HTML Semantics §4.2.5.4](https://html.spec.whatwg.org/multipage/semantics.html#charset): Specifying the document's character encoding: a declaration, where there is one, names "utf-8", and the page is UTF-8 whether or not there is one

## Configuration

```toml
[violations.html_charset_forbidden]
# An HTML page is labelled with a charset other than utf-8
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [media_type_charset_valid](../rules/media_type_charset_valid.md)
