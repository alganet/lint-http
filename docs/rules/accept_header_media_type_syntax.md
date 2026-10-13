<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Message Accept Header Media Type Syntax

## Description

Check that an `Accept` header reads as `#( media-range [ weight ] )`: each member a `media-range` — `*/*`, `type/*`, or `type/subtype`, both halves `token` — optionally followed by media type parameters and then a weight. A `q` value must be a `qvalue`: `0` to `1` with at most three digits after the decimal point.

**A bare `*` is reported**, and so is a wildcard type with a concrete subtype (`*/json`) — but for different reasons, and only the second is about the asterisk. A `*` holds no `/`, so it is no `type/subtype` pair at all and is refused for the same reason `text` is. `*/json` *does* derive: `type` is a `token` and `*` is a `tchar`, so the ABNF produces it. What refuses it is that §12.5.1 gives the asterisk exactly two jobs — all media types, or all subtypes of one type — and this is neither, so it names no set a recipient could match against. `content_type_valid` takes a stronger position on the same character, because a `Content-Type` states *the* media type of a representation and any wildcard there names nothing.

**A parameter after the weight is reported.** `Accept = #( media-range [ weight ] )` puts the weight last and the media-range is what carries the parameters, so `text/html;q=0.5;charset=utf-8` derives from nothing in this grammar. RFC 9110 removed the `accept-ext` production that used to allow it and states the consequence as a SHOULD on senders. Finding the `q` itself is unaffected: it is looked for among all the parameters and its name matched case-insensitively, because §12.5.1 tells recipients to process it regardless of ordering. This rule reports what a sender did; it does not pretend not to understand it.

**A second `q` is not one of those parameters.** §12.5.1 records that the media type registry disallows a parameter named `q`, and the sentence above it has a recipient read any parameter of that name as the weight wherever it sits — so `text/html;q=0.5;q=0.8` holds two weights and no parameter at all, and `[ weight ]` brackets one. It draws the duplicate-weight entry the other four fields carrying a weight already use. Reported as a parameter past the weight, it sent the sender after an extension grammar they were not writing.

**Both directions are read.** A request's `Accept` states a preference; a response's, per §12.5.1, says what a subsequent request to the same resource should prefer. Each field line is validated on its own rather than recombined, so an unbalanced quote in one line cannot swallow the members of the next.

**Quoting that never closes is reported here** rather than declined. The rules that consume `Accept` — `accept_and_content_type_negotiation` among them — decline to judge a member list they cannot read; this rule is the one that owns a malformed `Accept`, so declining would leave the defect with no reporter.

**Whitespace inside a media-range is reported**, as the `token` defect it is. The OWS these grammars allow sits around list elements and around the `;` before a parameter, never between a type and its subtype, so `text /html` is malformed — and the shared reader hands back the two halves exactly as written, so the space arrives inside the `type` and the character scan names it. This rule used to run a whitespace check of its own in front of the parse, from when that reader trimmed each half and the space vanished before anything could see it.

**Whitespace beside an `=` is reported, and the parameter's name is what chooses the sentence.** RFC 9110 §5.6.6 forbids it inside a `parameter`, in the production and again in prose, so `text/plain;charset = utf-8` draws `parameter_equals_whitespace_forbidden`. A `q` is not a parameter of the media-range but the member's `weight`, whose production prints both of its `OWS` before the literal `"q="` and nothing optional inside it, so `q =0.5` draws `weight_equals_whitespace_forbidden`. The same three characters, two sentences. The parameter half used to be trimmed here and published as a known leniency.

**An empty list element is reported, and a field line holding no element at all is not.** §5.6.1.2 expands `#element` with every position bracketed and tells a recipient to ignore what that admits; §5.6.1.1 expands the same construct for a sender with nothing bracketed, and forbids generating an empty element outright. So `text/html, , text/plain` is a comma the sender may not write, while a bare `Accept:` is the zero-element list the construct does generate. This rule used to skip the first as well, on the recipient's expansion.

## Violations

- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element
- [media_range_parameter_forbidden](../violations/media_range_parameter_forbidden.md) — Accept member writes a parameter after the weight
- [media_range_wildcard_invalid](../violations/media_range_wildcard_invalid.md) — A wildcard type is written beside a concrete subtype
- [media_type_empty](../violations/media_type_empty.md) — Media type is written with nothing in it
- [media_type_malformed](../violations/media_type_malformed.md) — Media type is not a type/subtype pair
- [parameter_equals_missing](../violations/parameter_equals_missing.md) — Parameter is written without its '='
- [parameter_equals_whitespace_forbidden](../violations/parameter_equals_whitespace_forbidden.md) — Parameter writes whitespace beside its '='
- [parameter_value_empty](../violations/parameter_value_empty.md) — Parameter is written with no value after its '='
- [quoted_pair_malformed](../violations/quoted_pair_malformed.md) — Escape is not a quoted-pair
- [quoted_string_control_character_forbidden](../violations/quoted_string_control_character_forbidden.md) — Quoted-string holds a control character
- [quoted_string_delimiter_missing](../violations/quoted_string_delimiter_missing.md) — Quoted-string is missing one of its DQUOTEs
- [quoted_string_quote_escape_missing](../violations/quoted_string_quote_escape_missing.md) — Quoted-string holds an unescaped DQUOTE
- [quoted_string_trailing_character_forbidden](../violations/quoted_string_trailing_character_forbidden.md) — Quoted-string is followed by something after its closing DQUOTE
- [qvalue_malformed](../violations/qvalue_malformed.md) — Weight is not a qvalue
- [token_character_forbidden](../violations/token_character_forbidden.md) — Token holds a character outside tchar
- [token_empty](../violations/token_empty.md) — Token is written with no characters in it
- [token_whitespace_or_control_forbidden](../violations/token_whitespace_or_control_forbidden.md) — Token holds whitespace or a control character
- [weight_duplicated](../violations/weight_duplicated.md) — Member carries more than one weight
- [weight_equals_whitespace_forbidden](../violations/weight_equals_whitespace_forbidden.md) — Whitespace is written beside the weight's '='

## Specifications

- [RFC 9110 §12.5.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.1): Accept: the `#( media-range [ weight ] )` list, the three shapes a `media-range` takes and what the asterisk ranges over, and the removal of the extension parameters that once followed the weight
- [RFC 9110 §12.4.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.4.2): Quality Values — `weight = OWS ";" OWS "q=" qvalue`, the `qvalue` production and its three-digit fraction, the case-insensitive `q` parameter name, and what a weight of zero means
- [RFC 9110 §8.3.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.1): Media Type: `media-type = type "/" subtype parameters`, both halves `token` and both case-insensitive, and the "ought to be registered with IANA" guidance — guidance rather than a requirement, and not something this crate verifies
- [RFC 9110 §5.6.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.6): Parameters — `parameters = *( OWS ";" OWS [ parameter ] )`, the `name=value` pair inside it with neither half optional, and the bracketing that leaves a trailing `;` conforming
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §5.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4): `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE` — the two delimiters, the class between them, and the backslash escape
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element
- [RFC 9110 §5.6.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.2): Recipient Requirements for lists: the bracketing that makes an empty list element something a recipient may ignore, and the meaning of a field value that holds no element at all

## Configuration

```toml
[rules.accept_header_media_type_syntax]
enabled = true
```

## Examples

### ✅ Good

```http
Accept: text/html
```

### ✅ Good (a media type parameter, then the weight)

```http
Accept: text/*;q=0.8, application/json;charset=utf-8;q=0.9
```

### ✅ Good (a comma inside a quoted value is not a separator)

```http
Accept: text/html;foo="a,b", */*;q=0.1
```

### ❌ Bad (the asterisk names a type or a subtype, not a pair)

```http
Accept: *
```

### ❌ Bad (a wildcard type ranges over nothing without a wildcard subtype)

```http
Accept: */json
```

### ❌ Bad (no subtype)

```http
Accept: text; q=0.8
```

### ❌ Bad (a qvalue has at most three digits after the point)

```http
Accept: text/html; q=1.0000
```

### ❌ Bad (the weight closes a media-range)

```http
Accept: text/html; q=0.5; charset=utf-8
```

### ❌ Bad (a second "q" is a second weight, not a parameter)

```http
Accept: text/html; q=0.5; q=0.8
```

### ❌ Bad (a parameter is a name, an "=", and a value)

```http
Accept: text/html; charset
```

### ❌ Bad (the quoting never closes)

```http
Accept: text/html; foo="unterminated
```
