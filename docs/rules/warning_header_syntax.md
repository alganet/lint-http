<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Warning Header Syntax

## Description

Parses the `Warning` field of a request and of a response — every field line of one section joined into the single list they are — against the grammar that defines it: `Warning = 1#warning-value`, where `warning-value = warn-code SP warn-agent SP warn-text [ SP warn-date ]`, `warn-code = 3DIGIT`, `warn-agent = ( uri-host [ ":" port ] ) / pseudonym`, `warn-text = quoted-string` and `warn-date = DQUOTE HTTP-date DQUOTE`. RFC 9110 §2.2 is what makes a value outside that grammar a finding.

**The field is obsolete, and its presence is reported at `info`.** RFC 9111 §5.5 obsoletes `Warning` and §8.1 registers it with the status `obsoleted`. §5.5 holds no BCP 14 keyword — neither does §5.4, which deprecates `Pragma` one section earlier and is reported — so the finding states what the specification did rather than a requirement broken, which is what `Strength::Unstated` is for. It is raised on the field's presence, once per direction, whatever the value derives from: a sender told only that a `warn-text` wants DQUOTEs around it would repair a field it should instead remove. What §5.5 does not carry is a grammar: the last document to state one is RFC 7234 §5.5, which RFC 9111 obsoleted, so this rule names both documents rather than pretending the current one still defines a syntax. The leaf productions RFC 7234 imported from RFC 7230 and RFC 7231 are read from RFC 9110 instead, where each of them survived under its own name: `token` and `quoted-string` (§5.6.2, §5.6.4), `OWS` (§5.6.3), `pseudonym` (§7.6.3), `uri-host` and `port` (§4.1, reaching RFC 3986 §3.2.2 and §3.2.3), and `HTTP-date` (§5.6.7).

Four consequences of that grammar are worth stating.

- **The separators are single spaces.** The production writes `SP` between the parts and `OWS` nowhere inside a member, so `214 example.net  "text"` is not two spaces' worth of slack — it is a member whose `warn-agent` is empty and whose `warn-text` begins with a letter. `reg-name` is `*( unreserved / pct-encoded / sub-delims )`, so a `uri-host` of no characters is one and an empty `warn-agent` between the two spaces is accepted rather than reported.
- **A `warn-agent` is a host and optional port, or a token.** `user@example.com`, `a^b`, `{a}` and `[not-an-address]` derive from neither alternative and are reported; `a|b^c` and `%zz` are `token`s and are not, because the second alternative does not have to agree with the first about what a character means. Which alternative a value failing both is reported against is decided by what it holds: a colon or an opening `[` commits it to the host, the alternative that carries a port and an IP literal, and anything else is read as the pseudonym — so `anderson/1.3.37` is a token holding `/`, as `Via` reads the same octets, and `cache/a.example:80` is a host holding one. A bracketed IPv6 literal *is* generated here, unlike in `Via`, whose identical `( uri-host [ ":" port ] ) / pseudonym` RFC 9110 §B.2 narrowed to a bare pseudonym; RFC 7234's copy was never narrowed. A port is `*DIGIT` — no range and no minimum — so `:0`, `:99999` and a colon with no digits after it are all syntax-conforming.
- **A `warn-date` is an `HTTP-date`, and a sender may only write one of its three formats.** RFC 9110 §5.6.7 requires IMF-fixdate, so the two obsolete formats are reported as themselves rather than accepted or called "not a date". The DQUOTEs sit directly against the date, so whitespace inside them is reported too: SP is `qdtext`, which makes `" Wed, 21 Oct 2015 07:28:00 GMT "` a well-formed quoted-string holding something that is not an `HTTP-date`.
- **`1#` has a floor and `#` does not.** A `Warning` field value carrying no member at all — an empty value, or one that is nothing but commas — is reported, because at least one non-empty element is required (RFC 9110 §5.6.1.2 prints `""`, `","` and `",   ,"` as the invalid values of exactly this construct). An empty member *between* two real ones is a separate finding, RFC 9110 §5.6.1.1's sender MUST NOT, and a member a line writes empty at its end is one of those: the lines of one section are one list. A line holding nothing beside a full one is a list of no members, and the comma §5.2 puts between them is the recipient's.

**What this rule does not decide.**

- **Which `warn-code` was used.** `warn-code = 3DIGIT` is the whole of the syntax. The codes are an IANA registry with its own registration procedure, and RFC 7234 §5.5's own list is seven of them, so an unregistered three-digit code is not a syntax finding.
- **Whether a `1xx` code was allowed to be there.** §5.5 lets a cache generate one only when validating a stored response, and requires a cache to delete it after validation — both are statements about what the sender is and what it just did, and no captured message says either.
- **Whether a `1xx` code needed a `warn-date`.** §5.5's MUST applies when the message is going "to a recipient known to implement only HTTP/1.0". A capture records the version each message *arrived under*, which is its sender's conformance (RFC 9110 §2.5) — it never records the recipient's, so the antecedent has no representation here.
- **Whether a `warn-date` agrees with `Date`.** §5.5's requirement there is on a recipient that uses, evaluates or displays the field, and it is to exclude the warning-value; nothing in it makes the disagreement the sender's defect.
- **Repeated codes, and where a field line sits.** §5.5 permits multiple warnings with the same `warn-code` differing only in `warn-text`, so duplicates are not counted; and its MUST to append new field lines after existing ones distinguishes fields this message arrived with from fields its sender added, which a capture does not record.
- **A `warn-agent` holding a comma.** `,` is a `sub-delim` and so a `reg-name` character, and it is also the list's separator: nothing in the field value tells the two apart. The separator wins here, which is what a list parser does, and the halves are then judged as members.

## Violations

- [http_date_calendar_invalid](../violations/http_date_calendar_invalid.md) — Timestamp names a day, time or year outside the bounds RFC 5322 gives it
- [http_date_day_name_conflicting](../violations/http_date_day_name_conflicting.md) — Timestamp names a weekday its own date does not fall on
- [http_date_empty](../violations/http_date_empty.md) — A date field is written with no timestamp on it
- [http_date_malformed](../violations/http_date_malformed.md) — Timestamp derives from no HTTP-date format
- [http_date_obsolete](../violations/http_date_obsolete.md) — Timestamp is written in an obsolete date format
- [http_date_whitespace_forbidden](../violations/http_date_whitespace_forbidden.md) — Timestamp is padded with whitespace the grammar does not print
- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element
- [list_member_missing](../violations/list_member_missing.md) — List with a one-element floor holds no element
- [percent_encoding_digits_missing](../violations/percent_encoding_digits_missing.md) — Percent-encoding stops before its two hexadecimal digits
- [percent_encoding_malformed](../violations/percent_encoding_malformed.md) — Percent-encoding is not two hexadecimal digits
- [quoted_pair_malformed](../violations/quoted_pair_malformed.md) — Escape is not a quoted-pair
- [quoted_string_control_character_forbidden](../violations/quoted_string_control_character_forbidden.md) — Quoted-string holds a control character
- [quoted_string_delimiter_missing](../violations/quoted_string_delimiter_missing.md) — Quoted-string is missing one of its DQUOTEs
- [quoted_string_leading_character_forbidden](../violations/quoted_string_leading_character_forbidden.md) — Quoted-string has something before its opening DQUOTE
- [quoted_string_quote_escape_missing](../violations/quoted_string_quote_escape_missing.md) — Quoted-string holds an unescaped DQUOTE
- [quoted_string_trailing_character_forbidden](../violations/quoted_string_trailing_character_forbidden.md) — Quoted-string is followed by something after its closing DQUOTE
- [token_character_forbidden](../violations/token_character_forbidden.md) — Token holds a character outside tchar
- [token_whitespace_or_control_forbidden](../violations/token_whitespace_or_control_forbidden.md) — Token holds whitespace or a control character
- [uri_host_bracket_forbidden](../violations/uri_host_bracket_forbidden.md) — Host holds a square bracket outside an IP literal
- [uri_host_character_forbidden](../violations/uri_host_character_forbidden.md) — Host holds a character outside the registered-name alphabet
- [uri_host_closing_bracket_missing](../violations/uri_host_closing_bracket_missing.md) — Host opens an IP literal and never closes it
- [uri_host_ip_literal_delimiter_missing](../violations/uri_host_ip_literal_delimiter_missing.md) — An IPv6 address is written without the brackets that mark it
- [uri_host_ip_literal_malformed](../violations/uri_host_ip_literal_malformed.md) — Host is written as an IP literal and is not one
- [uri_host_trailing_character_forbidden](../violations/uri_host_trailing_character_forbidden.md) — Host carries something after the bracket that closes its IP literal
- [uri_port_character_forbidden](../violations/uri_port_character_forbidden.md) — Port holds a character that is not a digit
- [warning_agent_missing](../violations/warning_agent_missing.md) — Warning member names no warn-agent
- [warning_code_malformed](../violations/warning_code_malformed.md) — Warning member's warn-code is not three digits
- [warning_member_malformed](../violations/warning_member_malformed.md) — Warning member does not derive where the production continues it
- [warning_obsolete](../violations/warning_obsolete.md) — A message carries a field this specification obsoletes
- [warning_text_missing](../violations/warning_text_missing.md) — Warning member carries no warn-text

## Specifications

- [RFC 7234 §5.5](https://www.rfc-editor.org/rfc/rfc7234.html#section-5.5): The last statement of the `Warning` grammar, and the requirements about warn-codes and warn-dates that go with it. Obsoleted by RFC 9111, which removed the field rather than restating it — so this is where the productions are read from, and RFC 9111 §5.5 is where the field's status is read from
- [RFC 9111 §5.5](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.5): Where `Warning` is obsoleted, and where the field's status is read from. The section states no requirement and keeps none of RFC 7234 § 5.5's grammar — it says the field was used, that this specification obsoletes it, and where the information it carried can be found instead
- [RFC 9110 §2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2): The sender MUST NOT behind every finding here: a value that derives from none of §5.5's productions is a protocol element matching no ABNF rule
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element
- [RFC 9110 §5.6.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.2): The values a `1#element` production does not generate — the empty value among them — beside the recipient's instruction to ignore empty elements
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §5.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4): `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE` — the two delimiters, the class between them, and the backslash escape
- [RFC 9110 §5.6.7](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.7): Date/Time Formats — `HTTP-date = IMF-fixdate / obs-date`, the recipient's MUST to accept all three, and the sender's MUST to generate only the first
- [RFC 9110 §7.6.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.3): `pseudonym = token`, the second alternative of `warn-agent`. RFC 7234 imported the name from RFC 7230 §5.7.1; this is where it lives now
- [RFC 9110 §B.2](https://www.rfc-editor.org/rfc/rfc9110.html#appendix-B.2): Why `Via` and `Warning` no longer agree: RFC 9110 removed `uri-host` from `received-by`, and RFC 7234's `warn-agent` — the same production — was never touched, so a bracketed IPv6 literal is a finding there and not here
- [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2): Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere
- [RFC 3986 §3.2.3](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.3): Port — `port = *DIGIT`, which has no lower bound, no upper bound, and admits the empty string
- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes
- [RFC 5322 §3.3](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.3): Date and Time Specification — the semantics § 5.6.7 borrows, including the requirement that a date-time be semantically valid

## Configuration

```toml
[rules.warning_header_syntax]
enabled = true
```

## Examples

### ❌ Bad RFC 9111 §5.5 obsoletes the field, so a well-formed value is still reported

```http
HTTP/1.1 200 OK
Warning: 110 - "Response is stale"
```

### ❌ Bad A warn-agent that is a uri-host and a port: the member derives, and the field is obsolete anyway

```http
HTTP/1.1 200 OK
Warning: 214 example.com:80 "Transformation applied"
```

### ❌ Bad The exchange RFC 7234 §5.5 itself prints for the 1xx warn-date requirement, which RFC 9111 §5.5 obsoletes along with the field

```http
HTTP/1.1 200 OK
Date: Sat, 25 Aug 2012 23:34:45 GMT
Warning: 112 - "network down" "Sat, 25 Aug 2012 23:34:45 GMT"
```

### ❌ Bad A warn-agent of no characters, which `reg-name = *( ... )` generates: nothing here fails the grammar and the field is still obsolete

```http
HTTP/1.1 200 OK
Warning: 214  "Transformation applied"
```

### ❌ Bad A 1# list needs one non-empty member, and §5.6.1.2 prints this value as invalid

```http
HTTP/1.1 200 OK
Warning: ,
```

### ❌ Bad A warn-code is three digits

```http
HTTP/1.1 200 OK
Warning: 21a host "text"
```

### ❌ Bad A warn-text is a quoted-string

```http
HTTP/1.1 200 OK
Warning: 214 host text
```

### ❌ Bad "@" is the userinfo delimiter: no uri-host holds one, and it is not a tchar

```http
HTTP/1.1 200 OK
Warning: 214 user@example.com "text"
```

### ❌ Bad A warn-date that is not an HTTP-date at all

```http
HTTP/1.1 200 OK
Warning: 214 host "x" "not-a-date"
```

### ❌ Bad An RFC 850 date parses, and §5.6.7 lets a sender generate only IMF-fixdate

```http
HTTP/1.1 200 OK
Warning: 214 host "x" "Saturday, 25-Aug-12 23:34:45 GMT"
```
