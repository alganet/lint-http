<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Permissions Policy Directives Valid

## Description

Reports a `Permissions-Policy` response header carrying something a browser will not enforce. Neither specification calls any of this "invalid" — both define **ignore** semantics — so the finding is that the server wrote a policy that will not take effect, at one of two scopes — or, for a `report-to` parameter that is not a Token, a policy that takes effect and reports nowhere: §9.2 reads the parameter only if it is a Token, and the directive beside it is enforced as written.

**The whole field, or one directive.** A Structured Fields parse failure discards everything: RFC 9651 §4.2, "If parsing fails, either the entire field value MUST be ignored … or alternatively the complete HTTP message MUST be treated as malformed", and field specifications are explicitly not allowed to loosen that. So one uppercase letter in a member name costs every directive in the header. A value that parses but is not an allowlist costs only its own directive — §5.2, "Member Values of any other form will cause the entire Dictionary Member to be ignored". The messages say which, and so does their number: a parse failure is reported alone because nothing else in the field survived it, while every directive that parsed and will be ignored is reported beside the others like it. A member with no `=` at all belongs to the second group — §4.2.2 reads a bare key as the Boolean true, which parses, so the cost is that one directive; and the `=` that decides this is the one in the member's *head*, so `geolocation;report-to="x"` is a bare member with a parameter and not a member whose allowlist is a String. Where a member has both — an allowlist §5.2 would drop and something §4.2 cannot parse — the parse failure is what is reported, because it is what is true of the header: `geolocation=SELF;Q=1` does not leave one directive unenforced, it leaves the whole policy unenforced.

**Member names are SF keys, not §5.1 feature-identifiers.** The Permissions Policy spec serializes a policy directive twice: §5.1 for the HTML `allow` attribute, where `feature-identifier = 1*( ALPHA / DIGIT / "-" )`, and §5.2 for this header, where the value is an `sf-dictionary`. This rule reads the header, so a member name is an SF key: lowercase only, beginning with a letter or `*`, and permitting `_`, `.` and `*`. It used to apply §5.1's production here, which accepted `Geolocation=(self)` and rejected `a_b=(self)`.

**Allowlist values are a closed list.** §5.2 permits a String, the Token `*`, the Token `self`, or an Inner List of those — nothing else. Tokens keep their case, so `SELF` is not `self`. Inside an inner list two questions are kept apart: an item that **derives** and is not one of those forms is reported at `info` — §5.2 says unknown ones are ignored and the member is processed without them, which costs one origin rather than the directive, and an origin written as a Token is one the policy does not grant — while an item that derives from no structured type at all is RFC 9651 §4.2's failure and takes the whole field. `(self 42)` is enforced as `(self)`; `(1abc)` discards every directive in the header. Space against a parenthesis is neither: §4.2.1.2 discards leading SP before asking whether the list has ended, so `( self )` is the same list as `(self)`.

**Field lines are joined before parsing**, as RFC 9651 §4.2 requires — a Dictionary may have its members spread across lines, so judging a line on its own describes a message nobody sent. A member repeated across the joined value loses all but its last allowlist (§4.2.2), which is not an error and not visible in the header, so it is reported.

**A Document's policy.** On the answer to a subresource request (a `Sec-Fetch-Dest` naming a script, an image, `empty` or another of Fetch's subresource destinations) the response becomes no Document and no browser applies the header, so each finding keeps what the value does wrong and says no browser reads the header there, in place of what would be enforced.

**Unknown feature names are not reported.** §5.2 says a member naming no supported feature is ignored, and RFC 9651 §3.2 says recipients MUST ignore members with unknown keys — so a name this rule does not recognise is not a defect, and there is no allowlist of features here.

## Violations

- [permissions_policy_allowlist_invalid](../violations/permissions_policy_allowlist_invalid.md) — A directive's allowlist is none of the permitted forms
- [permissions_policy_allowlist_item_ignored](../violations/permissions_policy_allowlist_item_ignored.md) — A Permissions-Policy allowlist holds an item a browser ignores
- [permissions_policy_report_to_malformed](../violations/permissions_policy_report_to_malformed.md) — A directive's report-to parameter is not a Token
- [structured_field_character_forbidden](../violations/structured_field_character_forbidden.md) — Structured field holds an octet outside US-ASCII
- [structured_field_empty](../violations/structured_field_empty.md) — Structured field is written with nothing on it
- [structured_field_inner_list_malformed](../violations/structured_field_inner_list_malformed.md) — Structured field Inner List has no closing parenthesis
- [structured_field_key_duplicated](../violations/structured_field_key_duplicated.md) — Structured field gives one Dictionary key more than once
- [structured_field_key_malformed](../violations/structured_field_key_malformed.md) — Structured field key is not a key production
- [structured_field_member_empty](../violations/structured_field_member_empty.md) — Structured field writes a separator with nothing after it to separate
- [structured_field_value_empty](../violations/structured_field_value_empty.md) — Structured field writes a value slot with nothing in it
- [structured_field_value_malformed](../violations/structured_field_value_malformed.md) — Structured field value is none of the bare item types

## Specifications

- [Permissions Policy](https://w3c.github.io/webappsec-permissions-policy/#structured-header-serialization): §5.2 Structured header serialization — the production this subject answers for. Not §5.1, which is the HTML attribute and has a feature-identifier grammar of its own
- [RFC 9651 §3.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-3.2): Dictionaries — keys cannot contain uppercase, unknown members are ignored by recipients, members may be spread across field lines, and an empty Dictionary is spelled by leaving the field out
- [RFC 9651 §4.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2): Parsing — the algorithm a recipient runs over a joined field value, the `field_type` it is given, the ASCII conversion it does before choosing one, and the two answers it offers when parsing fails
- [RFC 9651 §4.2.1.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.1.2): Parsing an Inner List — space-separated Items between a `(` and a `)`, and the failure when the closing parenthesis never arrives
- [RFC 9651 §4.2.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.2): Parsing a Dictionary: a member is a key and, optionally, an `=` and a value — a bare key carries the Boolean true rather than being a member without one — and the loop fails on a comma with nothing after it
- [RFC 9651 §4.2.3.1](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.1): Parsing a Bare Item — seven types chosen by the value's first character, and a single step for a value that is none of them
- [RFC 9651 §4.2.3.3](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.3): Parsing a Key: a `key` opens with `lcalpha` or `*` and continues with `lcalpha`, DIGIT, `_`, `-`, `.` or `*` — the production every Dictionary member name and every parameter name is written in, and the one an uppercase letter fails

## Configuration

```toml
[rules.permissions_policy_directives_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Permissions-Policy: geolocation=(self "https://example.com"), fullscreen=(), payment=("https://pay.example");report-to=endpoint
```

### ✅ Good (underscores and dots are ordinary SF key characters)

```http
HTTP/1.1 200 OK
Permissions-Policy: ch-ua_full.version=*
```

### ❌ Bad (uppercase in a member name discards the whole field)

```http
HTTP/1.1 200 OK
Permissions-Policy: Geolocation=(self), camera=()
```

### ❌ Bad (a bare token is not an allowlist)

```http
HTTP/1.1 200 OK
Permissions-Policy: geolocation=SELF
```

### ❌ Bad (a bare member name has no allowlist at all)

```http
HTTP/1.1 200 OK
Permissions-Policy: geolocation
```

### ❌ Bad (a parameter's "=" is not the member's: this is still a bare member name, carrying a parameter)

```http
HTTP/1.1 200 OK
Permissions-Policy: geolocation;report-to="endpoint"
```

### ❌ Bad (an uppercase parameter key fails §4.2.3.3, so the whole policy is discarded and not just this directive)

```http
HTTP/1.1 200 OK
Permissions-Policy: geolocation=SELF;Q=1
```

### ❌ Bad (report-to must be a Token)

```http
HTTP/1.1 200 OK
Permissions-Policy: geolocation=(self);report-to="endpoint"
```

### ✅ Good (§4.2.1.2 discards leading SP before asking whether the list has ended, so space against a parenthesis changes nothing)

```http
HTTP/1.1 200 OK
Permissions-Policy: geolocation=( self )
```

### ❌ Bad (an item that derives and is not an origin, 'self' or '*' is dropped while the allowlist stands)

```http
HTTP/1.1 200 OK
Permissions-Policy: camera=(self 42)
```

### ❌ Bad (an Integer followed by characters that are neither SP nor ")" fails parsing, which discards every directive in the field)

```http
HTTP/1.1 200 OK
Permissions-Policy: geolocation=(1abc), camera=()
```
