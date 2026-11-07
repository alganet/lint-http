<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Link Header Valid

## Description

Parses the `Link` field of a request and of a response — every field line of one section joined into the single list they are — against the grammar RFC 8288 §3 writes for it: `Link = #link-value`, `link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )` and `link-param = token BWS [ "=" BWS ( token / quoted-string ) ]`. On top of the grammar it reports the three requirements the document states about a member: that `rel` is present, that `rel` and the four attributes §3.4.1 bounds appear at most once, and that each relation type derives from one of the two productions §3.3 offers. A `rev` parameter is `link_rev_obsolete`, which §3.3 deprecates, and its value is read against the same grammar, since the section prints one ABNF for `rel` and `rev`. Two of §3.4.1's per-attribute value grammars are measured after unquoting, through the imports §1.1 makes by name: `hreflang` against RFC 5646's `Language-Tag` and `type` against RFC 6838 §4.2's `type-name "/" subtype-name`.

**A `type` value is measured against `restricted-name`, not `token`, and it has no parameters.** §3.4.1's ABNF for the value ends at the subtype-name, so `type="text/html;charset=utf-8"` derives from nothing — the `;` is an octet `restricted-name-chars` does not admit, not the start of a parameters group — and `restricted-name` opens on a letter or digit, so `type="*/*"` is a finding here where `Accept`'s own grammar makes the same characters a media range. The hint itself binds nothing: the document says in as many words that it does not override `Content-Type`, and this rule reads the value's grammar, never the response it points at.

**The `hreflang` check is RFC 5646's `Language-Tag`.** The shared floor enforces alphanumeric subtags, hyphen-separated, at most eight characters, a first subtag of letters, and the positional grammar is read past it: a language, then at most one script and one region, variants, extensions and private use, in that order (`language_tag_malformed`), as for `Content-Language`. Every occurrence is judged: repeating the attribute is conforming (it is §3.4.1's way of saying several languages are available), and each repetition still owes the production.

**A relation type may be a URI, and that is the document's own example.** `relation-type = reg-rel-type / ext-rel-type`, where `ext-rel-type = URI` — so `Link: </>; rel="http://example.net/foo"`, printed in §3.5, derives from the grammar. Measuring a relation type against `tchar` reports every extension relation type there is, because a URI holds `:` and `/` and a `token` holds neither. `reg-rel-type` is narrower than `token` in the other direction — `LOALPHA *( LOALPHA / DIGIT / "." / "-" )` admits no capital and no `_` — so the two productions are checked as the alternation they are, and a value matching neither is named against both.

**A link-param may have no value.** The `=` and the word after it are inside the optional group, so `Link: <https://example.com/>; rel=next; nofollow` is a conforming member. What the document does require is a *word* once the `=` is written, which is why `rel=` is still reported.

**Commas inside a member are data.** A `URI-Reference` admits `,` as a `sub-delim` and a `quoted-string` admits it as `qdtext`; §3.3 says so in as many words when it requires an extension relation type to be quoted if it holds one. The members are therefore cut at the commas outside both `<>` and `""`, and `Link: </a,b>; rel=next` is one link and not two malformed ones.

**What §3.4.1's `as` findings rest on, and where.** No RFC requires an `as` parameter of anything: `preload` and `as` are HTML's, and the sentences that make their pairing observable are in the HTML Standard's *Processing `Link` headers* algorithm, which runs over a **response**'s header list and returns early when `attribs["as"]` does not exist — or when its value translates to null. So the member is not malformed — it is discarded by the recipient it was written for, and both findings say that rather than inventing a requirement. On a request neither is reported at all, because that algorithm never sees one.

**An `as` value is measured against HTML's six preload destinations, not Fetch's table.** *Translate a preload destination* refuses membership before Fetch's *translate a potential destination* is ever consulted, so the set is `fetch`, `font`, `image`, `script`, `style`, `track` — and `as=document`, a Fetch destination, is discarded like any other non-member, while `as=fetch` conforms. The match ignores case. The neighbouring steps of the same algorithm say *"an ASCII case-insensitive match"* about `crossorigin` and `fetchpriority` and this one does not, and this rule once read that contrast as a case-sensitive set; every engine folds the value on this path, as it does for the element's `as`, an enumerated attribute, so `as=Font` preloads a font. A repeated `as` is not reported and only the first is judged: RFC 8288's parsing algorithm deduplicates only the four attributes §3.4.1 bounds, and the map read HTML performs takes the first entry.

**A repeated `rel` is read by its first occurrence and judged by all of them.** §3.3 bounds the parameter and says what a recipient does with the rest, and Appendix B.2 step 9 spells that out: the relation types come from the *first* tuple named `rel`. So a member whose first `rel` says `preload` is a preload however a later one is spelled, and one whose first says `next` asks for no preload at all. The value's own grammar does not narrow that way — RFC 9110 §2.2 binds the sender to the ABNF for every element it generated — so every occurrence is measured against `relation-type *( 1*SP relation-type )`, the way a repeated `type` and a repeated `hreflang` already are.

**RFC 8297 requires nothing of a `Link` in a 103.** Its five modals are two MUST NOTs and a SHOULD NOT addressed to the client about what it does with fields it received, plus two MAYs handed to the server; none of them is about this field's content. The status-gated check this replaces asked a 103's members for a `rel` and let every other response omit it — a narrower rendering of §3.3's MUST, which is stated once for every link-value there is.

**A target or an `anchor` that is an `http` or `https` reference may not carry a userinfo.** RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in such a reference sent as a field value, and tells a recipient to treat one as an error. A network-path reference (`//user@host/p`) takes the target URI's scheme and is read the same way, and the finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1).

**What this rule does not decide.**

- **What a `media` value holds.** §1.1 imports its production — `media-query-list` — from the dated 2012 CSS3 Media Queries Recommendation: a grammar in CSS's formalism rather than ABNF, from a document this catalogue does not read, whose own error handling folds a query it cannot parse to `not all` rather than refusing it. Measuring a value against the pinned 2012 grammar would adjudicate a drift this catalogue has not audited — the Media Queries syntax senders write today derives range forms the 2012 document does not print — and a floor loose enough to sidestep the drift would measure nothing. §3.4.1's one MUST about the value (quote it if it holds a `;` or `,`) needs no rule, because the serialisation enforces it itself: unquoted, those characters are this field's own delimiters, so the value never arrives as one value to ask about.
- **Where a relative `URI-Reference` resolves.** §3.1 and §3.2 make that a parser's MUST and it needs a base the field does not carry.
- **`rev`.** §3.3 deprecates it in a sentence holding no BCP 14 keyword at all, so nothing there makes writing it a defect.
- **Whether the target exists, or the relation type is registered.** §2.1.1.2 registers relation types under Specification Required and §2.1.2 hands every unregistered name to the URI form, so an unrecognised lowercase name is an extension the registry has not been asked about — not a finding.

## Violations

- [bws_forbidden](../violations/bws_forbidden.md) — Whitespace written where the grammar admits BWS
- [ext_value_charset_forbidden](../violations/ext_value_charset_forbidden.md) — An extended parameter value names a character encoding reserved for future use
- [ext_value_malformed](../violations/ext_value_malformed.md) — An extended parameter value is no ext-value
- [ext_value_utf8_invalid](../violations/ext_value_utf8_invalid.md) — An extended parameter value's percent-escapes decode to no UTF-8
- [language_tag_character_forbidden](../violations/language_tag_character_forbidden.md) — Language tag holds a character outside letters, digits and hyphen
- [language_tag_edge_hyphen_forbidden](../violations/language_tag_edge_hyphen_forbidden.md) — Language tag starts or ends with a hyphen
- [language_tag_empty](../violations/language_tag_empty.md) — Language tag is empty
- [language_tag_leading_letter_missing](../violations/language_tag_leading_letter_missing.md) — Language tag's first subtag is not letters alone
- [language_tag_malformed](../violations/language_tag_malformed.md) — Language tag's subtags are in an order RFC 5646 does not write
- [language_tag_subtag_duplicated](../violations/language_tag_subtag_duplicated.md) — Language tag repeats a variant or a singleton
- [language_tag_subtag_empty](../violations/language_tag_subtag_empty.md) — Language tag has an empty subtag
- [language_tag_subtag_length_invalid](../violations/language_tag_subtag_length_invalid.md) — Language subtag is longer than eight characters
- [language_tag_whitespace_or_control_forbidden](../violations/language_tag_whitespace_or_control_forbidden.md) — Language tag holds whitespace or a control character
- [link_attribute_duplicated](../violations/link_attribute_duplicated.md) — Link member writes one of the bounded attributes more than once
- [link_member_malformed](../violations/link_member_malformed.md) — Link member carries content the production does not continue with
- [link_param_empty](../violations/link_param_empty.md) — Link member writes a semicolon with no link-param behind it
- [link_param_value_empty](../violations/link_param_value_empty.md) — Link parameter writes an '=' with no value after it
- [link_preload_as_invalid](../violations/link_preload_as_invalid.md) — A response's preload link names no preload destination in its as
- [link_preload_as_missing](../violations/link_preload_as_missing.md) — A response's preload link carries no as parameter
- [link_rel_duplicated](../violations/link_rel_duplicated.md) — Link member writes rel more than once
- [link_rel_empty](../violations/link_rel_empty.md) — Link member writes a rel with no relation type in it
- [link_rel_malformed](../violations/link_rel_malformed.md) — Link rel value opens or closes on a space
- [link_rel_missing](../violations/link_rel_missing.md) — Link member carries no rel parameter
- [link_relation_type_malformed](../violations/link_relation_type_malformed.md) — Link names a relation type that is neither registered-shaped nor a URI
- [link_rev_obsolete](../violations/link_rev_obsolete.md) — A Link member carries the rev parameter its specification deprecates
- [link_target_delimiter_missing](../violations/link_target_delimiter_missing.md) — Link member's target is not inside angle brackets
- [link_type_malformed](../violations/link_type_malformed.md) — Link type attribute does not derive from type-name "/" subtype-name
- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element
- [percent_encoding_digits_missing](../violations/percent_encoding_digits_missing.md) — Percent-encoding stops before its two hexadecimal digits
- [percent_encoding_malformed](../violations/percent_encoding_malformed.md) — Percent-encoding is not two hexadecimal digits
- [quoted_pair_malformed](../violations/quoted_pair_malformed.md) — Escape is not a quoted-pair
- [quoted_string_control_character_forbidden](../violations/quoted_string_control_character_forbidden.md) — Quoted-string holds a control character
- [quoted_string_delimiter_missing](../violations/quoted_string_delimiter_missing.md) — Quoted-string is missing one of its DQUOTEs
- [quoted_string_quote_escape_missing](../violations/quoted_string_quote_escape_missing.md) — Quoted-string holds an unescaped DQUOTE
- [quoted_string_trailing_character_forbidden](../violations/quoted_string_trailing_character_forbidden.md) — Quoted-string is followed by something after its closing DQUOTE
- [token_character_forbidden](../violations/token_character_forbidden.md) — Token holds a character outside tchar
- [token_empty](../violations/token_empty.md) — Token is written with no characters in it
- [token_whitespace_or_control_forbidden](../violations/token_whitespace_or_control_forbidden.md) — Token holds whitespace or a control character
- [uri_authority_missing](../violations/uri_authority_missing.md) — An http or https reference names no authority
- [uri_bracket_forbidden](../violations/uri_bracket_forbidden.md) — Path, query or fragment holds a square bracket
- [uri_character_forbidden](../violations/uri_character_forbidden.md) — Value holds a character no URI is written with
- [uri_fragment_character_forbidden](../violations/uri_fragment_character_forbidden.md) — A fragment holds a number sign of its own
- [uri_host_bracket_forbidden](../violations/uri_host_bracket_forbidden.md) — Host holds a square bracket outside an IP literal
- [uri_host_character_forbidden](../violations/uri_host_character_forbidden.md) — Host holds a character outside the registered-name alphabet
- [uri_host_closing_bracket_missing](../violations/uri_host_closing_bracket_missing.md) — Host opens an IP literal and never closes it
- [uri_host_empty](../violations/uri_host_empty.md) — An http or https reference names no host
- [uri_host_ip_literal_delimiter_missing](../violations/uri_host_ip_literal_delimiter_missing.md) — An IPv6 address is written without the brackets that mark it
- [uri_host_ip_literal_malformed](../violations/uri_host_ip_literal_malformed.md) — Host is written as an IP literal and is not one
- [uri_host_trailing_character_forbidden](../violations/uri_host_trailing_character_forbidden.md) — Host carries something after the bracket that closes its IP literal
- [uri_port_character_forbidden](../violations/uri_port_character_forbidden.md) — Port holds a character that is not a digit
- [uri_scheme_character_forbidden](../violations/uri_scheme_character_forbidden.md) — URI scheme holds a character outside letters, digits, '+', '-' and '.'
- [uri_scheme_empty](../violations/uri_scheme_empty.md) — URI scheme is empty
- [uri_scheme_leading_letter_missing](../violations/uri_scheme_leading_letter_missing.md) — URI scheme does not begin with a letter
- [uri_userinfo_character_forbidden](../violations/uri_userinfo_character_forbidden.md) — An authority holds an '@' its userinfo does not admit
- [uri_userinfo_forbidden](../violations/uri_userinfo_forbidden.md) — An http or https reference carries a userinfo

## Specifications

- [RFC 8288 §3](https://www.rfc-editor.org/rfc/rfc8288.html#section-3): The serialisation: `Link = #link-value`, the angle-bracketed `URI-Reference`, and `link-param = token BWS [ "=" BWS ( token / quoted-string ) ]` — whose optional group is what makes a valueless parameter conforming. Also the sentence equating the token and quoted-string forms, which is why a value is judged after unquoting
- [RFC 8288 §3.1](https://www.rfc-editor.org/rfc/rfc8288.html#section-3.1): The link target: one IRI converted to a `URI-Reference` and written inside angle brackets. The conversion is why an octet no URI admits is a finding rather than an encoding question
- [RFC 8288 §3.3](https://www.rfc-editor.org/rfc/rfc8288.html#section-3.3): `rel` MUST be present and MUST NOT appear more than once; its value is `relation-type *( 1*SP relation-type )`; `relation-type = reg-rel-type / ext-rel-type` with `ext-rel-type = URI`, required to be absolute. The section that makes a URI-shaped relation type conforming and a capital letter in a registered one not
- [RFC 8288 §3.4.1](https://www.rfc-editor.org/rfc/rfc8288.html#section-3.4.1): The four serialisation-defined attributes this document bounds to one occurrence — `media`, `title`, `title*`, `type` — each in its own MUST NOT. `hreflang` is the one it deliberately leaves unbounded, saying that repeating it means several languages are available. Also the per-attribute value ABNFs: `Language-Tag` for `hreflang`, `type-name "/" subtype-name` for `type`, and `media-query-list` for `media` — the first two measured here, the third declined for the reasons the description gives
- [RFC 8288 §3.4.2](https://www.rfc-editor.org/rfc/rfc8288.html#section-3.4.2): Every other `link-param` is an extension target attribute, and such an attribute may be defined in the RFC 8187 encoding — the section names `example` and `example*` as the pair. What says the asterisk reading is not a `title*` special case
- [RFC 8288 §B.2](https://www.rfc-editor.org/rfc/rfc8288.html#appendix-B.2): The field's own algorithm for parsing a link-value, whose step 9 takes the relation types from the *first* tuple named `rel`. §3.3 says occurrences after the first are ignored; this is the same sentence written as the operation, and it is what decides which occurrence the preload pair reads
- [RFC 8288 §B.3](https://www.rfc-editor.org/rfc/rfc8288.html#appendix-B.3): The field's own parameter-parsing algorithm, whose step 7.5 decodes the value of any parameter whose name ends in an asterisk according to RFC 8187. The sentence that makes the `ext-value` this field's reading of the name rather than a convention
- [RFC 8187 §3.2.1](https://www.rfc-editor.org/rfc/rfc8187.html#section-3.2.1): `ext-value = charset "'" [ language ] "'" value-chars` — the charset that may not be empty, the language that may be, and the `value-chars` made of `pct-encoded` and `attr-char`. Obsoletes RFC 5987, which older references named; the production is unchanged
- [RFC 8288 §2.1.1](https://www.rfc-editor.org/rfc/rfc8288.html#section-2.1.1): Registered relation type names conform to `reg-rel-type` and are compared case-insensitively — the sentence behind folding case when asking whether a relation type is `preload`
- [RFC 8288 §2.1.2](https://www.rfc-editor.org/rfc/rfc8288.html#section-2.1.2): Extension relation types are URIs that uniquely identify the relation, compared as strings. Why a value matching no registered spelling is measured as a URI rather than reported
- [RFC 8288 §2.2](https://www.rfc-editor.org/rfc/rfc8288.html#section-2.2): Target attribute names are compared case-insensitively — the MUST behind recognising `rel`, `as` and the bounded four whatever case they were written in. Its `SHOULD NOT include "%", "'", or "*"` is advice about portability across serialisations and is not enforced here: §3.4.1 of this same document defines `title*`
- [RFC 8288 §1.1](https://www.rfc-editor.org/rfc/rfc8288.html#section-1.1): Which document's notation governs: the `#rule`, `token`, `quoted-string`, `BWS`, `OWS` and `LOALPHA` are imported rather than redefined, so the shared helpers that transcribe them are the right readers here. Its second list imports the value productions by name — `URI` and `URI-Reference` from RFC 3986, `type-name` and `subtype-name` from RFC 6838, `Language-Tag` from RFC 5646, and `media-query-list` from the 2012 CSS3 Media Queries Recommendation, which is why a `media` value is the one this rule does not measure
- [RFC 8288 §1.2](https://www.rfc-editor.org/rfc/rfc8288.html#section-1.2): The bridge to a modal: this document states no requirement of its own that a value match its ABNF, it adopts the core specification's conformance section — which is RFC 9110 §2.2 in the document now in force
- [RFC 9110 §2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2): The sender MUST NOT behind every grammar finding here: a member deriving from none of §3's productions is a protocol element matching no ABNF rule
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §5.6.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.3): Whitespace — `BWS` is printed where a grammar allows optional whitespace for historical reasons only, with a MUST NOT on the sender and a matching MUST on the recipient to remove it before interpreting the element
- [RFC 9110 §5.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4): `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE` — the two delimiters, the class between them, and the backslash escape
- [RFC 9110 §5.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.2): Repeated `Link` field lines are one list. RFC 8288 §3.5 shows the same thing from the other side, printing a two-member field value and the two field lines it is equivalent to
- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed
- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes
- [RFC 3986 §3](https://www.rfc-editor.org/rfc/rfc3986.html#section-3): `URI` — the production `ext-rel-type` is, and the reason a relation type with a scheme is read as one instead of being measured against `tchar`. `URI-Reference` (§4.1) is the target's
- [RFC 3986 §3.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.1): Scheme — `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, the name before the first colon
- [RFC 3986 §3.5](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.5): Fragment: indicated by a number sign and terminated by the end of the URI; separated from the rest of the URI before a dereference and resolved solely by the user agent
- [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2): Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere
- [RFC 3986 §3.2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.1): User Information — `userinfo = *( unreserved / pct-encoded / sub-delims / ":" )`, followed by the one `@` that delimits it from the host
- [RFC 3986 §3.2.3](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.3): Port — `port = *DIGIT`, which has no lower bound, no upper bound, and admits the empty string
- [RFC 9110 §4.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1): http URI Scheme — a TCP connection and no more, `http-URI = "http" "://" authority path-abempty [ "?" query ]`, the default port, and the MUST NOT against an empty host identifier with the recipient's MUST to reject one
- [RFC 9110 §4.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2): https URI Scheme — what "secured" means for a resource named by one and the client's MUST to secure its requests for it, the same shape as the http scheme with TLS and port 443, and the MUST NOT against an empty host identifier
- [RFC 9110 §4.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4): Deprecation of userinfo in http(s) URIs — a sender MUST NOT generate the subcomponent and its "@" in an http or https reference sent as a target URI or a field value, and a recipient SHOULD treat its presence as an error, since it is likely there to obscure the authority
- [RFC 5646 §2.1](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.1): Syntax: the `Language-Tag` production, wherever a field or a parameter carries one. Its prose properties are enforced; its subtag ordering and length classes are not
- [RFC 5646 §2.2.5](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.5): Variant subtags: the same variant MUST NOT appear twice in a tag (`de-DE-1901-1901` is the RFC's own invalid example)
- [RFC 5646 §2.2.6](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.6): Extension subtags: each singleton MUST appear at most once outside private use (`en-a-bbb-a-ccc` is the RFC's own invalid example)
- [RFC 6838 §4.2](https://www.rfc-editor.org/rfc/rfc6838.html#section-4.2): Naming Requirements: `restricted-name`, the production behind both halves of a `type` value. It opens on a letter or digit and closes at 127 characters, and §3.4.1's ABNF for the value ends at the subtype-name, so there is no parameters group and no wildcard here
- [HTML Semantics §4.2.4.4](https://html.spec.whatwg.org/multipage/semantics.html#processing-link-headers): *Processing `Link` headers* — the algorithm that reads this field out of a **response** and, for `rel=preload`, returns early when `as` does not exist or names no preload destination. The only published sentences pairing the two, and the reason both findings are worded as a member being discarded rather than as a MUST
- [HTML Links §4.6.8.20](https://html.spec.whatwg.org/multipage/links.html#link-type-preload): Where the `preload` keyword itself is defined, and where it says the resource is fetched *according to the preload destination given by the `as` attribute*. The old reference here named a retired W3C Preload specification in its note while pointing at this page
- [HTML Links §4.6.8.20](https://html.spec.whatwg.org/multipage/links.html#preload-destination): *Preload destination* — the six strings the header path admits — and *translate a preload destination*, which returns null for anything else before Fetch's own translation is consulted. The reason the table here holds six values and not Fetch's twenty
- [RFC 8297 §2](https://www.rfc-editor.org/rfc/rfc8297.html#section-2): Early Hints. Named because a check here used to be gated on the 103 status and rest on this document: it states nothing about a `Link` member's content, and its modals are addressed to the client

## Configuration

```toml
[rules.link_header_valid]
enabled = true
```

## Examples

### ✅ Good Response

```http
HTTP/1.1 200 OK
Link: <https://example.com/style.css>; rel=preload; as=style
Link: <https://example.com/page2>; rel="next"; title="Next page"
```

### ✅ Good (an extension relation type is a URI — RFC 8288 §3.5's own example)

```http
HTTP/1.1 200 OK
Link: </>; rel="http://example.net/foo"
```

### ✅ Good (the optional group makes a valueless parameter conforming)

```http
HTTP/1.1 200 OK
Link: <https://example.com/>; rel=next; nofollow
```

### ✅ Good (a comma inside the target is a sub-delim, not a separator)

```http
HTTP/1.1 200 OK
Link: </a,b>; rel=next, </c>; rel=prev
```

### ✅ Good Request

```http
POST /uploads HTTP/1.1
Host: example.com
Link: <https://example.com/types/photo>; rel="type"
```

### ❌ Bad rev is deprecated

```http
HTTP/1.1 200 OK
Link: <https://example.com/1>; rel=next; rev=prev
```

### ❌ Bad (no angle brackets around the target)

```http
HTTP/1.1 200 OK
Link: https://example.com/style.css; rel=preload; as=style
```

### ❌ Bad (§3.3 requires rel in every link-value)

```http
HTTP/1.1 200 OK
Link: <https://example.com/>; title="Home"
```

### ❌ Bad (neither a reg-rel-type nor an absolute URI)

```http
HTTP/1.1 200 OK
Link: <https://example.com/>; rel=Next
```

### ❌ Bad (rel twice in one link-value)

```http
HTTP/1.1 200 OK
Link: <https://example.com/>; rel=next; rel=prev
```

### ❌ Bad (the first rel is the one a parser reads, so this member is a preload with no as)

```http
HTTP/1.1 200 OK
Link: <https://example.com/script.js>; rel=preload; rel=next
```

### ❌ Bad (and every occurrence still owes the value's grammar, wherever it stands)

```http
HTTP/1.1 200 OK
Link: <https://example.com/>; rel=Bad; rel=next
```

### ❌ Bad (BWS beside the "=")

```http
HTTP/1.1 200 OK
Link: <https://example.com/>; rel = next
```

### ❌ Bad (the HTML processing model drops a preload with no as)

```http
HTTP/1.1 103 Early Hints
Link: <https://example.com/script.js>; rel=preload
```

### ❌ Bad (as=document is a Fetch destination, but not one of HTML's six preload destinations)

```http
HTTP/1.1 200 OK
Link: <https://example.com/next>; rel=preload; as=document
```

### ❌ Bad (an invalid character in a parameter name)

```http
HTTP/1.1 200 OK
Link: <https://example.com/>; rel=next; bad@=1
```

### ✅ Good (hreflang and type values, measured after unquoting)

```http
HTTP/1.1 200 OK
Link: <https://example.com/de>; rel=alternate; hreflang=de; type="text/html"
```

### ❌ Bad (an hreflang value that is not a Language-Tag)

```http
HTTP/1.1 200 OK
Link: <https://example.com/>; rel=alternate; hreflang=en_US
```

### ❌ Bad (a type value with no subtype-name after a '/')

```http
HTTP/1.1 200 OK
Link: <https://example.com/>; rel=alternate; type=text
```

### ✅ Good (§3.5's own ext-value: a charset, a language and percent-encoded UTF-8)

```http
HTTP/1.1 200 OK
Link: </TheBook/chapter2>; rel="previous"; title*=UTF-8'de'letztes%20Kapitel
```

### ❌ Bad (a title* whose percent-escape is not hexadecimal)

```http
HTTP/1.1 200 OK
Link: </a>; rel=next; title*=UTF-8''%zz
```

### ❌ Bad (any name ending in '*' owes an ext-value, not just title*)

```http
HTTP/1.1 200 OK
Link: </a>; rel=next; example*=UTF-8x
```

### ❌ Bad (a well-formed ext-value in an encoding a producer may not use)

```http
HTTP/1.1 200 OK
Link: </a>; rel=next; title*=iso-8859-1'en'%A3%20rates
```

### ❌ Bad (a title* whose language between the quotes is no Language-Tag)

```http
HTTP/1.1 200 OK
Link: </a>; rel=next; title*=UTF-8'en_US'x
```
