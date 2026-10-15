<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Server Alt-Svc Header Syntax

## Description

Read an `Alt-Svc` response header field against the grammar RFC 7838 §3 prints for it:

```
Alt-Svc       = clear / 1#alt-value
clear         = %s"clear"; "clear", case-sensitive
alt-value     = alternative *( OWS ";" OWS parameter )
alternative   = protocol-id "=" alt-authority
protocol-id   = token ; percent-encoded ALPN protocol name
alt-authority = quoted-string ; containing [ uri-host ] ":" port
parameter     = token "=" ( token / quoted-string )
```

**The alt-authority is a `quoted-string`, and the DQUOTEs are the production.** Every example in RFC 7838 carries them, and the section says why: *"Note that the "quoted-string" syntax needs to be used because ":" is not an allowed character in "token"."* An unquoted `h2=example.com:443` is reported. Inside the quotes the content is asked for in prose rather than ABNF — *"an OPTIONAL uri-host …, a colon (":"), and a port number"* — so the host may be absent and the colon and the number may not.

**`clear` is the whole field value or it is nothing.** The top production is an alternation, so a value holding the keyword beside an alternative derives from neither half; RFC 7838 §3 calls that *"an invalid reply"* in its own parenthetical. The keyword written twice -- an origin's line and an intermediary's, joined -- has no alternative beside it and is not that reply: a recipient invalidates what both lines asked for. A comma beside it is reported as the empty element it writes. The keyword is `%s"clear"`, a case-sensitive string, so `CLEAR` is not it and is read as an `alt-value` instead.

**A `protocol-id` is a percent-encoded ALPN protocol name, and three sentences constrain the spelling** — octets no `token` admits MUST be percent-encoded (including `%` itself, as `%25`), octets that *are* valid token characters MUST NOT be, and the hex digits MUST be uppercase. A `token` admits `%`, so a character scan sees none of these. They exist so that *"recipients can apply simple string comparison to match protocol identifiers"*, which two spellings of one name would defeat.

**A port above 65535 is reported; `0` is not.** The bound is not the grammar's — `port` is `*DIGIT` — but that an ALPN protocol name identifies a suite carried over a transport whose port registry is sixteen bits wide (RFC 6335 §6). `0` sits inside that namespace as a reserved edge value, and no sentence here makes a reserved port an invalid one.

**Parameters are read as `token "=" ( token / quoted-string )` and not looked up.** *"Unknown parameters MUST be ignored"*, so a name this rule does not recognise is not a defect. **The two §3.1 defines are the exceptions**, and both are read on whatever alternative carries them: `persist` prints a syntax that is the single literal `"1"` and requires clients to ignore any other value, and `ma` carries a `delta-seconds` — `1*DIGIT` (RFC 9111 §1.2.2), **the production and not an integer type**. So `ma=+5` is reported although every standard-library parser reads it as 5, while a run of digits longer than 64 bits is a conforming value §1.2.2 has a cache clamp rather than refuse and falls to the ceiling below instead of being called malformed. `ma=0` is fresh for zero seconds — stale as it arrives — and `ma=""` is a well-formed `quoted-string` that states no lifetime, which is a different finding from the bare `ma=` that derives from neither half of the value production.

**The ceiling is a heuristic and is the one number here with no sentence behind it.** RFC 7838 places no upper bound on `ma`; one year (31 536 000 seconds) is this linter's guess at where a value stops being a policy and starts being a typo.

**Neither name is folded.** RFC 7838 states no case-insensitivity for a parameter name and §3 has a client ignore a name it does not know, so `MA=0` and `Persist=2` invalidate nothing and reporting them would describe something that does not happen.

**Whitespace beside an `=` is reported.** RFC 7838 writes `OWS` in exactly one place — around the semicolon before a parameter — and the `#rule` it imports writes it around the commas. Both are gone by the time a half is read, so whitespace still touching an `=` is admitted by nothing. This is the opposite of a `BWS`, which is whitespace a grammar prints in order to tolerate.

**What this rule declines.** RFC 7838 §3 says that over HTTP/2 *"servers SHOULD instead send an ALTSVC frame"*, and the next sentence says *"Alt-Svc header fields remain valid in responses delivered over HTTP/2"*. The frame is not in a capture, HTTP/3 has no such frame at all and RFC 9114 §3.1.1 has an HTTP/3 server use this field, so the SHOULD is not reported. Nothing here reads *which* protocol a well-spelled `protocol-id` names — `alt_svc_protocol_registered` decodes it back into its ALPN protocol name and asks that against a configured list.

## Violations

- [alt_svc_alternative_equals_missing](../violations/alt_svc_alternative_equals_missing.md) — Alt-Svc alternative has no '=' between its protocol-id and its alt-authority
- [alt_svc_authority_character_forbidden](../violations/alt_svc_authority_character_forbidden.md) — Alt-Svc alt-authority holds an octet no production of it admits
- [alt_svc_authority_empty](../violations/alt_svc_authority_empty.md) — Alt-Svc alternative is written with no alt-authority after its '='
- [alt_svc_clear_conflicting](../violations/alt_svc_clear_conflicting.md) — Alt-Svc carries the clear keyword beside an alternative service
- [alt_svc_equals_whitespace_forbidden](../violations/alt_svc_equals_whitespace_forbidden.md) — Alt-Svc writes whitespace beside an '=' its grammar prints bare
- [alt_svc_ma_invalid](../violations/alt_svc_ma_invalid.md) — Alt-Svc states a freshness lifetime that cannot be what was meant
- [alt_svc_parameter_duplicated](../violations/alt_svc_parameter_duplicated.md) — Alt-Svc alternative writes ma or persist more than once
- [alt_svc_parameter_empty](../violations/alt_svc_parameter_empty.md) — Alt-Svc writes a semicolon with no parameter behind it
- [alt_svc_parameter_equals_missing](../violations/alt_svc_parameter_equals_missing.md) — Alt-Svc parameter has no '=' and no value
- [alt_svc_parameter_value_empty](../violations/alt_svc_parameter_value_empty.md) — Alt-Svc parameter is written with no value after its '='
- [alt_svc_persist_invalid](../violations/alt_svc_persist_invalid.md) — Alt-Svc sets persist to a value the parameter does not define
- [alt_svc_port_empty](../violations/alt_svc_port_empty.md) — Alt-Svc alt-authority ends at the colon with no port
- [alt_svc_port_invalid](../violations/alt_svc_port_invalid.md) — Alt-Svc alt-authority names a port no transport has
- [alt_svc_port_missing](../violations/alt_svc_port_missing.md) — Alt-Svc alt-authority names no port
- [alt_svc_protocol_id_invalid](../violations/alt_svc_protocol_id_invalid.md) — Alt-Svc protocol-id is not the one spelling this field allows for its ALPN name
- [delta_seconds_character_forbidden](../violations/delta_seconds_character_forbidden.md) — A time in seconds holds an octet DIGIT does not admit
- [delta_seconds_empty](../violations/delta_seconds_empty.md) — A time in seconds is stated with no digits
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
- [token_empty](../violations/token_empty.md) — Token is written with no characters in it
- [token_whitespace_or_control_forbidden](../violations/token_whitespace_or_control_forbidden.md) — Token holds whitespace or a control character
- [uri_host_bracket_forbidden](../violations/uri_host_bracket_forbidden.md) — Host holds a square bracket outside an IP literal
- [uri_host_character_forbidden](../violations/uri_host_character_forbidden.md) — Host holds a character outside the registered-name alphabet
- [uri_host_closing_bracket_missing](../violations/uri_host_closing_bracket_missing.md) — Host opens an IP literal and never closes it
- [uri_host_ip_literal_delimiter_missing](../violations/uri_host_ip_literal_delimiter_missing.md) — An IPv6 address is written without the brackets that mark it
- [uri_host_ip_literal_malformed](../violations/uri_host_ip_literal_malformed.md) — Host is written as an IP literal and is not one
- [uri_host_trailing_character_forbidden](../violations/uri_host_trailing_character_forbidden.md) — Host carries something after the bracket that closes its IP literal
- [uri_port_character_forbidden](../violations/uri_port_character_forbidden.md) — Port holds a character that is not a digit

## Specifications

- [RFC 7838 §3](https://www.rfc-editor.org/rfc/rfc7838.html#section-3): The Alt-Svc HTTP Header Field: `Alt-Svc = clear / 1#alt-value` and the productions under it, the case-sensitive `clear` keyword, the three percent-encoding constraints on a `protocol-id`, and the prose requiring a colon and a port inside the `alt-authority`
- [RFC 7838 §3.1](https://www.rfc-editor.org/rfc/rfc7838.html#section-3.1): Caching Alt-Svc Header Field Values: the `ma` parameter's delta-seconds value states how long the alternative is considered fresh, and `persist` has exactly one defined value — `"1"` — with clients required to ignore any other
- [RFC 7838 §1.1](https://www.rfc-editor.org/rfc/rfc7838.html#section-1.1): Notational Conventions: the field's terminals — `OWS`, `port`, `quoted-string`, `token`, `uri-host` — and the `#rule` extension are imported from RFC 7230, whose §3.2.3, §2.7, §3.2.6 and §7 are carried unchanged by RFC 9110 §5.6.3, §4.1, §5.6.4, §5.6.2 and §5.6.1
- [RFC 7838 §8](https://www.rfc-editor.org/rfc/rfc7838.html#section-8): Internationalization Considerations: an internationalized domain name in this field is written as A-labels, which is what makes an octet at or above %x80 inside an `alt-authority` a defect with a remedy rather than only an octet no production admits
- [RFC 7838 §2](https://www.rfc-editor.org/rfc/rfc7838.html#section-2): Alternative Services Concepts: an alternative service is an ALPN protocol name, an RFC 3986 host and an RFC 3986 port, and the protocol name implies the transport the port is registered in
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element
- [RFC 9110 §5.6.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.2): The values a `1#element` production does not generate — the empty value among them — beside the recipient's instruction to ignore empty elements
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §5.6.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.3): Whitespace: `OWS`, which this field's grammar prints around its semicolon and around the list's commas — and, by printing it in exactly those two places, nowhere else. The four productions the grammar is otherwise built from are the subsections listed beside this one, each named by the defect it answers for
- [RFC 9110 §5.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4): `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE` — the two delimiters, the class between them, and the backslash escape
- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes
- [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2): Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere
- [RFC 3986 §3.2.3](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.3): Port — `port = *DIGIT`, which has no lower bound, no upper bound, and admits the empty string
- [RFC 6335 §6](https://www.rfc-editor.org/rfc/rfc6335.html#section-6): Port Number Ranges: the sixteen-bit namespace that bounds the port, and the reserved edge values that are not thereby invalid
- [RFC 9111 §1.2.2](https://www.rfc-editor.org/rfc/rfc9111.html#section-1.2.2): `delta-seconds = 1*DIGIT` — the production every field carrying a time in seconds writes its value in, and the clamp that makes an over-long run of digits conforming

## Configuration

```toml
[rules.alt_svc_header_syntax]
enabled = true
```

## Examples

### ✅ Good

```http
Alt-Svc: h2=":443"; ma=2592000
Alt-Svc: h2="new.example.org:80"
Alt-Svc: h2="alt.example.com:8000", h2=":443"
Alt-Svc: h2="[::1]:443"; persist=1
Alt-Svc: clear
Alt-Svc: w%3Dx%3Ay#z=":443"
Alt-Svc: h2=":443"; MA=0
```

### ❌ Bad

```http
Alt-Svc: h2=example.com:443       # alt-authority is a quoted-string
Alt-Svc: h2="example.com"         # the colon and the port are not optional
Alt-Svc: h2="example.com:"        # the delimiter and no port number
Alt-Svc: h2="example.com:notaport" # port is *DIGIT
Alt-Svc: h2="exämple.com:443"      # the authority is US-ASCII; an IDN is A-labels
Alt-Svc: h2="2001:db8::1:443"      # an IPv6 literal is bracketed
Alt-Svc: h2=":99999"              # a port registry is sixteen bits wide
Alt-Svc: h2example.com:443        # no '=' in the alternative
Alt-Svc: h2=; ma=60               # an '=' with no alt-authority after it
Alt-Svc: h@=":443"                # '@' is no tchar
Alt-Svc: x%3dy=":443"             # hex digits are uppercase
Alt-Svc: %68%32=":443"            # a tchar is not percent-encoded
Alt-Svc: clear, h2=":443"         # clear beside an alternative
Alt-Svc: clear; ma=0              # the keyword takes no parameters
Alt-Svc: h2 = ":443"              # no OWS beside the '='
Alt-Svc: h2=":443";;ma=3600       # a repetition with no parameter in it
Alt-Svc: h2=":443"; ma            # a parameter is a name, an '=' and a value
Alt-Svc: h2=":443"; persist=2     # persist's only value is "1"
Alt-Svc: h2=":443"; ma=0          # fresh for zero seconds
Alt-Svc: h2=":443"; ma=+5         # 1*DIGIT writes no sign
Alt-Svc: h2=":443"; ma=""         # a quoted-string stating no lifetime
Alt-Svc: h3=":443"; ma=0; ma=86400 # two lifetimes; a client keeps the last
Alt-Svc: ,                        # empty list element
```
