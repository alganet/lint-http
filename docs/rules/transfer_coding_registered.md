<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Transfer Coding Registered

## Description

Validate `Transfer-Encoding` and `TE` header values: transfer-coding names must be syntactically valid `token`s and must appear in the configured `allowed` list. The `TE` header's `trailers` member is not a coding name and is skipped.

**The rule is named after a registry it does not read.** Nothing here fetches IANA's HTTP Transfer Coding registry; names are compared against the configured `allowed` list, whose shipped default is the six names RFC 9112 defines: `chunked` (§7.1) and §7.2's compression codings, `compress`, `x-compress`, `deflate`, `gzip` and `x-gzip`. The two `x-` names are §7.2's own — it lists "compress (and x-compress)" and "gzip (and x-gzip)" — and the content codings they point to have a recipient consider each equivalent to the coding it aliases, so a recipient that understands `gzip` understands `x-gzip`, and the `501` below is not what either one earns. The registry marks both Deprecated, which is a note to a registrant rather than a sentence binding a sender. `identity` (withdrawn) is left out, so using it is reported. `trailers` is registered as reserved and never reaches the comparison. Widen or narrow the list to suit; an unregistered name is a configuration question, because RFC 9112 §7.3 puts registration behind IETF Review and no linter can stand in for that.

**The strongest thing RFC 9112 §7 says about registration is "ought to"** — not MUST, not SHOULD. An unrecognised coding is therefore reported for its consequence rather than for disobedience: §6.1, "A server that receives a request message with a transfer coding it does not understand SHOULD respond with 501 (Not Implemented)."

**Every field line of both fields is read**, since each is a list whose members may be spread across lines — and for `Transfer-Encoding` a second field line is the shape request smuggling arrives in, so reading only the first is the one omission this rule cannot afford. Values are decoded from the raw octets: an octet outside visible US-ASCII is not a `tchar`, so where a coding name belongs it is reported rather than used as a reason to skip the line.

**Members are split on commas that are not inside a quoted-string.** `transfer-parameter = token BWS "=" BWS ( token / quoted-string )`, so `chunked;ext="a,b"` is one coding carrying one parameter, not two members. Quoting that never closes leaves the members undelimitable. In `Transfer-Encoding` it is reported here rather than passed over, because no other rule reports a malformed `Transfer-Encoding`; in `TE` it is `te_header_valid`'s finding, since that rule owns the field's syntax, and the line is passed over.

**`chunked` is reported in `TE` and only there.** RFC 9112 §7.4: "A client MUST NOT send the chunked transfer coding name in TE; chunked is always acceptable for HTTP/1.1 recipients." It is a registered coding, so the registry check waves it through; this is the one place where a recognised name is still the wrong name. In `Transfer-Encoding` it is the ordinary case.

**A parameter on a coding that defines none is reported.** RFC 9112 §7.2 defines `compress`, `x-compress`, `deflate`, `gzip` and `x-gzip`, states that they "do not define any parameters", and says their presence "SHOULD be treated as an error". §7.1 says the same of `chunked` in its own two sentences, so all six are covered. The `q` in `TE: deflate;q=0.5` is exempt — the grammar puts the `weight` outside `transfer-coding` and §7.3 calls it a pseudo-parameter — but `Transfer-Encoding` has no weight in its grammar, so a `q` there is an ordinary parameter. A coding you add to `allowed` is not reached: its parameters answer to whatever registered it.

**Each `Transfer-Encoding` parameter is read against its production**, whatever the coding: a segment with no `=`, an empty or non-`token` name, whitespace beside the `=` (`BWS`, which a sender must not generate), and a value that is neither a `token` nor a `quoted-string` are each reported, through the reader `te_header_valid` reads `TE`'s parameters with.

**An empty `Transfer-Encoding` list element is reported, and a field line holding no element at all is not.** §5.6.1.2 expands `#element` with every position bracketed and tells a recipient to ignore what that admits; §5.6.1.1 expands the same construct for a sender with nothing bracketed and forbids generating one. So `chunked,,gzip` is a comma the sender may not write, while a bare `Transfer-Encoding:` is the zero-element list `#transfer-coding` generates — and `TE:` is the spelling §7.4 gives a meaning of its own. `TE`'s empty *member* is silent here as well, because `te_header_valid` owns that field's syntax and reports the same comma.

**HTTP/1.x only.** Transfer codings are HTTP/1.1's. HTTP/2 carries content in DATA frames and *"The chunked transfer encoding defined in Section 7.1 of [HTTP/1.1] cannot be used in HTTP/2"* (RFC 9113 §8.1); it forbids `Transfer-Encoding` and lets `TE` hold nothing but `trailers` (§8.2.2). HTTP/3 defines no transfer codings, and *"the Transfer-Encoding header field MUST NOT be used"* (RFC 9114 §4.1). `no_connection_specific_fields` reports the field, and every `TE` member other than `trailers`, on both; which coding a forbidden member names, and how it is spelt, is not a question the version leaves its sender. Each message is read against the version it travelled under.

## Violations

- [bws_forbidden](../violations/bws_forbidden.md) — Whitespace written where the grammar admits BWS
- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element
- [parameter_equals_missing](../violations/parameter_equals_missing.md) — Parameter is written without its '='
- [parameter_value_empty](../violations/parameter_value_empty.md) — Parameter is written with no value after its '='
- [quoted_pair_malformed](../violations/quoted_pair_malformed.md) — Escape is not a quoted-pair
- [quoted_string_control_character_forbidden](../violations/quoted_string_control_character_forbidden.md) — Quoted-string holds a control character
- [quoted_string_delimiter_missing](../violations/quoted_string_delimiter_missing.md) — Quoted-string is missing one of its DQUOTEs
- [quoted_string_quote_escape_missing](../violations/quoted_string_quote_escape_missing.md) — Quoted-string holds an unescaped DQUOTE
- [quoted_string_trailing_character_forbidden](../violations/quoted_string_trailing_character_forbidden.md) — Quoted-string is followed by something after its closing DQUOTE
- [te_chunked_forbidden](../violations/te_chunked_forbidden.md) — TE names the chunked coding, which cannot be declined
- [token_character_forbidden](../violations/token_character_forbidden.md) — Token holds a character outside tchar
- [token_empty](../violations/token_empty.md) — Token is written with no characters in it
- [token_whitespace_or_control_forbidden](../violations/token_whitespace_or_control_forbidden.md) — Token holds whitespace or a control character
- [transfer_coding_parameter_forbidden](../violations/transfer_coding_parameter_forbidden.md) — A coding that defines no parameters carries one
- [transfer_coding_parameter_missing](../violations/transfer_coding_parameter_missing.md) — A coding writes a ';' with no parameter after it
- [transfer_coding_unregistered](../violations/transfer_coding_unregistered.md) — Transfer coding is not one the deployment recognises

## Specifications

- [RFC 9112 §6.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1): Transfer-Encoding = #transfer-coding, and the 501 a recipient owes a coding it does not understand
- [RFC 9112 §7](https://www.rfc-editor.org/rfc/rfc9112.html#section-7): Transfer Codings — names are case-insensitive and ought to be registered; §7.3 puts registration behind IETF Review, which is why an unrecognised name is a configuration question
- [RFC 9112 §7.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1): Chunked, which likewise defines no parameters
- [RFC 9112 §7.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.2): The compression transfer codings, and the sentence saying they define no parameters and that a parameter's presence SHOULD be treated as an error
- [RFC 9112 §7.4](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.4): TE — the codings a client will accept, the `q` pseudo-parameter that ranks them, and the MUST NOT on naming `chunked`
- [RFC 9110 §10.1.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.4): TE, and the grammar both fields share — including the quoted-string a transfer-parameter may carry
- [RFC 9110 §A](https://www.rfc-editor.org/rfc/rfc9110.html#appendix-A): The collected grammar, where the list construct is expanded for a sender and `t-codings` is written out — the alternation that gives the `trailers` keyword neither a parameter nor a weight
- [RFC 9110 §5.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4): `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE` — the two delimiters, the class between them, and the backslash escape
- [IANA HTTP Parameters](https://www.iana.org/assignments/http-parameters/http-parameters.xhtml#transfer-coding): The registry this rule is named after and does not read: names are checked against the configured 'allowed' list instead
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element
- [RFC 9110 §5.6.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.6): Parameters — `parameters = *( OWS ";" OWS [ parameter ] )`, the `name=value` pair inside it with neither half optional, and the bracketing that leaves a trailing `;` conforming
- [RFC 9110 §5.6.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.3): Whitespace — `BWS` is printed where a grammar allows optional whitespace for historical reasons only, with a MUST NOT on the sender and a matching MUST on the recipient to remove it before interpreting the element
- [RFC 9113 §8.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1): HTTP/2 carries content in DATA frames, and chunked cannot be used in it
- [RFC 9113 §8.2.2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.2): Connection-Specific Header Fields — HTTP/2's prohibition, and the one sentence of the two that closes the list of names
- [RFC 9114 §4.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1): HTTP/3 defines no transfer codings and the Transfer-Encoding field must not be used
- [RFC 9114 §4.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2): HTTP Fields — HTTP/3's prohibition, which enumerates nothing and defers to RFC 9110 §7.6.1

## Configuration

```toml
[rules.transfer_coding_registered]
enabled = true
# The six names RFC 9112 defines: chunked (7.1) and the compression codings
# (7.2), which name x-compress and x-gzip beside compress and gzip. The registry
# also holds identity (withdrawn in an erratum to RFC 2616), left out so that
# using it is reported. "trailers" is registered as reserved and is not a coding
# name.
allowed = ["chunked", "compress", "x-compress", "deflate", "gzip", "x-gzip"]
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Transfer-Encoding: chunked

0
```

### ✅ Good (TE request)

```http
GET / HTTP/1.1
Host: example.com
TE: trailers
```

### ✅ Good (TE ranks a coding; the q is a weight, not a parameter)

```http
GET / HTTP/1.1
Host: example.com
TE: trailers, deflate;q=0.5
```

### ✅ Good (x-gzip is the other name § 7.2 gives gzip)

```http
GET / HTTP/1.1
Host: example.com
TE: trailers, x-gzip;q=0.5
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Transfer-Encoding: x-custom
```

### ❌ Bad (a transfer-parameter's value is a token or a quoted-string, and x"y" is neither)

```http
HTTP/1.1 200 OK
Transfer-Encoding: x-custom;level=x"y", chunked
```

### ❌ Bad (chunked is always acceptable, so TE cannot name it)

```http
GET / HTTP/1.1
Host: example.com
TE: chunked;q=0.8
```

### ❌ Bad (gzip defines no parameters)

```http
HTTP/1.1 200 OK
Transfer-Encoding: gzip;level=9, chunked
```
