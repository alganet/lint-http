<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Client Request URI Percent Encoding Valid

## Description

Reads the characters of the request target and asks whether it is properly percent-encoded — percent-encoding being the one mechanism a URI has for carrying an octet whose character is outside the set a URI may be written with (RFC 3986 §2.1).

**Every `%` opens a triplet.** `pct-encoded = "%" HEXDIG HEXDIG`, and the percent character has no second role: it is *"the indicator for percent-encoded octets"*, so one meant as data is written `%25` (RFC 3986 §2.4). A `%` at the end of the value, or one followed by anything that is not two hexadecimal digits, therefore derives from no production. The two are reported as themselves — a run that stops short and a run with a non-hex character are different mistakes — and both matter to the recipient rather than only to the sender: *"Once produced, a URI is always in its percent-encoded form"*, so what follows a `%` is read as an encoding whatever was meant by it, and §2.4 warns that octets decoded before their components are separated can be taken for delimiters.

**Every other character has to be one a URI is composed from.** A URI is written with *"digits, letters, and a few graphic symbols"* (RFC 3986 §2), and the notation's terminals are US-ASCII codepoints — so `{`, `}`, `|`, `\`, `^`, `` ` ``, `<`, `>`, `"`, a space and every non-ASCII character are outside the alphabet, whatever component they sit in. Each is an octet §2.1 asks to be percent-encoded, and writing it raw is the same defect as a malformed triplet seen from the other side: `/café/` is reported and `/caf%C3%A9/` is not. Both branches rest on RFC 9110 §2.2's *"A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules"*, which reaches a URI production because §4.1 adopts the generic syntax's rules by name for the HTTP elements that carry one.

**The rule is not version-gated.** An HTTP/1.x capture records the request-target from the request-line; HTTP/2 and HTTP/3 send no request-line, and what is recorded is the target URI their transport reassembled from pseudo-header fields, whose `:path` is the path and query parts of that same target URI (RFC 9113 §8.3.1, RFC 9114 §4.3.1). The characters are the same productions' characters either way, and RFC 9110 §7.1's *"request target"* is the name that covers all three.

**Hexadecimal case is not part of the check, and that is a decision.** RFC 3986 §2.1 recommends uppercase — *"For consistency, URI producers and normalizers should use uppercase hexadecimal digits for all percent-encodings"* — and the sentence immediately before it is why the recommendation is not a finding: the digits are *"equivalent"*, and two URIs differing only in that case are the same URI. The notation says it from the other direction, a quoted string in an ABNF rule being case-insensitive (RFC 5234 §2.3), so `%2f` derives from `HEXDIG` exactly as `%2F` does. RFC 3986 states no BCP 14 requirement anywhere in the document; reporting a lowercase digit would be enforcing a preference as a rule.

**What this rule can and cannot see.** A malformed triplet survives the proxy's own capture path intact — the URI parser it builds `tx.request.uri` with accepts `%`, `%2`, `%2G` and `%zz` without complaint — so these findings are reachable on live traffic, unlike a fragment, which that same parser removes before a transaction exists. The character half is reachable in part: `{`, `}`, `|`, `\`, `^`, `"` and non-ASCII characters all reach a capture, while `<`, `>`, `` ` `` and a space are refused before one is written and arrive only in a capture recorded elsewhere and read back through the `lint-captures` subcommand. A test pins that boundary.

**A square bracket is read by where it sits.** The alphabet measured is the union of every component's, and `[` and `]` are in it because the host productions use them for an IP-literal — *"the only place where square bracket characters are allowed in the URI syntax"* (RFC 3986 §3.2.2). In the path and the query of an origin-form or absolute-form target, which `pchar` and `query` write without either, they are reported as `uri_bracket_forbidden`: `/a[b]c` and `/?gpp=[GPP]` are data that `%5B` and `%5D` carry, and a browser sends them raw because the URL Standard encodes neither. An authority-form target is all host, so `CONNECT [2001:db8::1]:443` is not read for them.

**What this rule does not decide.** Whether any other character sits in a component that admits it. The generic syntax writes several alphabets: `pchar` admits `:` and `@`, `query` adds `/` and `?`, `reg-name` has neither (RFC 3986 §3.3, §3.4, §3.2.2), and this rule does not split the target any further than the brackets need. What it reports is a character that no component admits, which is a finding wherever it sits. Which of the four forms an HTTP/1.x request-target derives from, and whether the method may use that form, is `request_target_form_valid` — which also reports whitespace in a request-line's target on a sentence of its own (RFC 9112 §3.2 excludes whitespace from the request-target by name and asks a recipient not to autocorrect it), so a space in an HTTP/1.x target draws two findings saying two different things about it. Whether the target carries a fragment is `request_target_no_fragment`. Whether an encoded octet *should* have been left decoded — RFC 3986 §6.2.2.2's normalization of a percent-encoded unreserved character — is nobody's finding: the two spellings identify the same resource.

**A target a redirect handed is the server's.** RFC 9110 §15.4 has a user agent redirect to the URI a `Location` references, and a browser's URL parser leaves a `%` that opens no triplet, or a `{`, where it found them, so the target it sends is the server's reference as written. That defect is reported on the `Location`. A target that is the reference a 3xx whose request left before this one did may have handed it is not read here, since a user agent follows a `Location` when the header section arrives and does not wait for the body: resolved against the request it answered, its path and query compared after RFC 3986 §6.2.2's normalization and its authority in RFC 9110 §4.2.3's normal form, since a user agent drops a default port. One that differs in anything else is the client's own.

## Violations

- [percent_encoding_digits_missing](../violations/percent_encoding_digits_missing.md) — Percent-encoding stops before its two hexadecimal digits
- [percent_encoding_malformed](../violations/percent_encoding_malformed.md) — Percent-encoding is not two hexadecimal digits
- [uri_bracket_forbidden](../violations/uri_bracket_forbidden.md) — Path, query or fragment holds a square bracket
- [uri_character_forbidden](../violations/uri_character_forbidden.md) — Value holds a character no URI is written with

## Specifications

- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes
- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed
- [RFC 3986 §2.4](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.4): When to Encode or Decode: a URI on the wire is already in its percent-encoded form, a '%' meant as data is written %25, and octets decoded before their components are separated can be taken for delimiters
- [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2): Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere
- [RFC 9110 §4.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.1): URI References: the generic syntax's productions are adopted by name for the HTTP elements that carry a URI
- [RFC 9110 §2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2): The sender MUST NOT that a value matching no production breaks
- [RFC 9110 §7.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.1): Determining the Target Resource: the components sent are collectively the request target on every major protocol version
- [RFC 5234 §2.3](https://www.rfc-editor.org/rfc/rfc5234.html#section-2.3): ABNF strings are case insensitive, which is why a lowercase hexadecimal digit derives from HEXDIG

## Configuration

```toml
[rules.request_uri_percent_encoding_valid]
enabled = true
```

## Examples

### ✅ Good Request

```http
GET /path%20with%20spaces HTTP/1.1
Host: example.com
```

### ✅ Good (characters outside the URI alphabet, encoded)

```http
GET /caf%C3%A9/menu?q=100%25 HTTP/1.1
Host: example.com
```

### ✅ Good (a redirect's target, as the Location handed it)

```http
> GET https://a.example.com/sync HTTP/1.1
> Host: a.example.com

< HTTP/1.1 302 Found
< Location: https://b.example.com/k.gif?ttl=%%TTL%%

> GET https://b.example.com/k.gif?ttl=%%TTL%% HTTP/1.1
> Host: b.example.com
```

### ❌ Bad (a triplet that stops short, or is not two hex digits)

```http
GET /path%2 HTTP/1.1
GET /path%GG HTTP/1.1
GET /100% HTTP/1.1
```

### ❌ Bad (characters no URI is composed from, written raw)

```http
GET /café/menu HTTP/1.1
GET /path/{id} HTTP/1.1
GET /a|b HTTP/1.1
```

### ❌ Bad (a square bracket past the host, where it is data)

```http
GET /pixel?gpp=[GPP] HTTP/1.1
GET /a[b]c HTTP/1.1
```

### ✅ Good (a square bracket around an IP-literal host, the one place it belongs)

```http
GET http://[2001:db8::1]/pixel?gpp=%5BGPP%5D HTTP/1.1
Host: [2001:db8::1]
```
