<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Message Language Tag Format Valid

## Description

Check the language tags in `Content-Language` and the language ranges in `Accept-Language` for the syntax problems that are unambiguous: a non-alphanumeric character, whitespace, an empty subtag, a leading or trailing hyphen, a subtag longer than eight characters, and a first subtag holding anything but letters. Common forms pass — `en`, `en-US`, `zh-Hant`, `sr-Latn-RS`, `es-419`, and private-use tags like `x-custom`.

**The two fields do not use the same production, and RFC 9110 §8.5.1 says so outright:** "Accept-Language uses the broader `language-range` production defined in Section 12.5.4, whereas Content-Language uses the `language-tag` production defined below." A range is RFC 4647 §2.1; a tag is RFC 5646 §2.1. This rule's specifications used to claim that Accept-Language uses RFC 5646 tags, which is the opposite of what §8.5.1 says.

**One validator serves both, and it checks only what the two productions agree on.** That is deliberate. RFC 4647 is explicit that a basic language range carries no well-formedness requirement at all — an ill-formed one "will probably not match anything", which is a statement about matching rather than a licence to reject it. So that floor is all `Accept-Language` is held to. **A `Content-Language` is read a second time, against RFC 5646 §2.1's positional grammar**: a language of two to eight letters (a two- or three-letter one may carry up to three extlangs), then at most one script, at most one region, any variants, extensions each opened by a singleton with a subtag after it, and private use, in that order; or a private-use tag, or a grandfathered one. So `en-US-Latn` (script after region), `e` (a one-letter language), `en-US-GB` (two regions) and `en-a` (a singleton with nothing after it) are reported there as `language_tag_malformed`, and are conforming ranges in `Accept-Language`.

**`*` is skipped in Accept-Language and reported in Content-Language.** It is one of the two alternatives of `language-range` and is not a `language-tag`; `Content-Language = #language-tag` has no wildcard. The asymmetry belongs to the two grammars, not to this rule.

**Weights are not read here.** In `Accept-Language` everything from the first `;` onward is stripped and left to `accept_language_weight_valid`; in `Content-Language` there is no `;` in the grammar, so one reaches the validator and is reported as the invalid character it is.

**An octet outside visible US-ASCII is reported, not skipped.** Neither production has a quoted-string in it, so no such octet is ever legal here — and refusing to decode the value used to make the whole field line vanish, hiding any other defect on it.

**Every field line of both fields is read**, since each is a list whose members may be spread across lines.

**An empty list element is reported, and a field line holding no element at all is not.** §5.6.1.2 expands `#element` with every position bracketed and tells a recipient to ignore what that admits; §5.6.1.1 expands the same construct for a sender with nothing bracketed, and forbids generating an empty element. So `Accept-Language: en,,de` and `Content-Language: en,` are commas the sender may not write, while a bare `Content-Language:` is the zero-element list `#language-tag` does generate. The empty *tag* is a different finding and stays one: `;q=0.5` is a member the sender wrote with a weight and no range in front of it.

## Violations

- [language_tag_character_forbidden](../violations/language_tag_character_forbidden.md) — Language tag holds a character outside letters, digits and hyphen
- [language_tag_edge_hyphen_forbidden](../violations/language_tag_edge_hyphen_forbidden.md) — Language tag starts or ends with a hyphen
- [language_tag_empty](../violations/language_tag_empty.md) — Language tag is empty
- [language_tag_leading_letter_missing](../violations/language_tag_leading_letter_missing.md) — Language tag's first subtag is not letters alone
- [language_tag_malformed](../violations/language_tag_malformed.md) — Language tag's subtags are in an order RFC 5646 does not write
- [language_tag_subtag_duplicated](../violations/language_tag_subtag_duplicated.md) — Language tag repeats a variant or a singleton
- [language_tag_subtag_empty](../violations/language_tag_subtag_empty.md) — Language tag has an empty subtag
- [language_tag_subtag_length_invalid](../violations/language_tag_subtag_length_invalid.md) — Language subtag is longer than eight characters
- [language_tag_whitespace_or_control_forbidden](../violations/language_tag_whitespace_or_control_forbidden.md) — Language tag holds whitespace or a control character
- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element

## Specifications

- [RFC 9110 §8.5.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.5.1): Language Tags: the sentence that assigns a different production to each of the two fields — `language-range` for Accept-Language, `language-tag` for Content-Language
- [RFC 5646 §2.1](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.1): Syntax: the `Language-Tag` production, wherever a field or a parameter carries one. Its prose properties are enforced; its subtag ordering and length classes are not
- [RFC 5646 §2.2.5](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.5): Variant subtags: the same variant MUST NOT appear twice in a tag (`de-DE-1901-1901` is the RFC's own invalid example)
- [RFC 5646 §2.2.6](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.6): Extension subtags: each singleton MUST appear at most once outside private use (`en-a-bbb-a-ccc` is the RFC's own invalid example)
- [RFC 4647 §2.1](https://www.rfc-editor.org/rfc/rfc4647.html#section-2.1): Basic Language Range: the production Accept-Language carries, including the `*` alternative and the statement that a range needs no well-formedness at all
- [RFC 9110 §8.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.5): Content-Language: `#language-tag` — a list of tags, with no wildcard and no weight in it
- [RFC 9110 §12.5.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.4): Accept-Language: where the `language-range` production is pulled in by reference. The weight beside it is `accept_language_weight_valid`'s subject
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element

## Configuration

```toml
[rules.language_tag_syntax]
enabled = true
```

## Examples

### ✅ Good

```http
Accept-Language: en, fr-CA;q=0.8
Content-Language: en-US
```

### ✅ Good (the wildcard is a language-range, and digits are fine after the first subtag)

```http
Accept-Language: *, es-419
Content-Language: mi, en
```

### ❌ Bad (an underscore is not a subtag separator)

```http
Accept-Language: en_US
```

### ❌ Bad (a subtag is at most eight characters)

```http
Content-Language: en-TooLongSubtag123
```

### ❌ Bad (neither a tag nor a range may begin with a digit)

```http
Accept-Language: 123-US
```

### ❌ Bad (Content-Language has no wildcard alternative)

```http
Content-Language: *
```

### ❌ Bad (a second region, which RFC 5646's langtag has no place for)

```http
Content-Language: en-US-GB
```

### ❌ Bad (a variant used twice: RFC 5646's own example of a tag that is not valid)

```http
Content-Language: de-DE-1901-1901
```
