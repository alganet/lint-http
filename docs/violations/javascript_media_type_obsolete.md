<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# javascript_media_type_obsolete

A response labels JavaScript with a type other than text/javascript

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [HTML Scripting §4.12.1.2](https://html.spec.whatwg.org/multipage/scripting.html#scriptingLanguages): Scripting languages: servers should use text/javascript for JavaScript resources, should not use other JavaScript MIME types, and must not use non-JavaScript MIME types

## Configuration

```toml
[violations.javascript_media_type_obsolete]
# A response labels JavaScript with a type other than text/javascript
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [content_type_registered](../rules/content_type_registered.md)
