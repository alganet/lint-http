// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::{list_values_as_written, trim_ows};
use crate::helpers::list::split_semicolons_respecting_quotes;
use crate::helpers::scheme::validate_scheme_name;
use crate::helpers::shown::{describe_char, shown_in_finding};
use crate::helpers::uri::find_non_uri_char;
use crate::helpers::word::parse_token_bws_word;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::bws::{BWS_FORBIDDEN, RFC_9110_5_6_3};
use crate::violations::ext_value::{
    EXT_VALUE_CHARSET_FORBIDDEN, EXT_VALUE_MALFORMED, EXT_VALUE_UTF8_INVALID, RFC_8187_3_2_1,
};
use crate::violations::language::{
    tag_defect, LANGUAGE_TAG_CHARACTER_FORBIDDEN, LANGUAGE_TAG_EDGE_HYPHEN_FORBIDDEN,
    LANGUAGE_TAG_EMPTY, LANGUAGE_TAG_LEADING_LETTER_MISSING, LANGUAGE_TAG_MALFORMED,
    LANGUAGE_TAG_SUBTAG_DUPLICATED, LANGUAGE_TAG_SUBTAG_EMPTY, LANGUAGE_TAG_SUBTAG_LENGTH_INVALID,
    LANGUAGE_TAG_WHITESPACE_OR_CONTROL_FORBIDDEN, RFC_5646_2_1, RFC_5646_2_2_5, RFC_5646_2_2_6,
};
use crate::violations::link::{
    HTML_SEMANTICS_4_2_4_4, LINK_ATTRIBUTE_DUPLICATED, LINK_MEMBER_MALFORMED, LINK_PARAM_EMPTY,
    LINK_PARAM_VALUE_EMPTY, LINK_PRELOAD_AS_INVALID, LINK_PRELOAD_AS_MISSING,
    LINK_RELATION_TYPE_MALFORMED, LINK_REL_DUPLICATED, LINK_REL_EMPTY, LINK_REL_MALFORMED,
    LINK_REL_MISSING, LINK_REV_OBSOLETE, LINK_TARGET_DELIMITER_MISSING, LINK_TYPE_MALFORMED,
    RFC_8288_3, RFC_8288_3_3, RFC_8288_3_4_1,
};
use crate::violations::list::{LIST_MEMBER_EMPTY, RFC_9110_5_6_1_1};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::{
    QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN, QUOTED_STRING_DELIMITER_MISSING,
    QUOTED_STRING_QUOTE_ESCAPE_MISSING, QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN, RFC_9110_5_6_4,
};
use crate::violations::request_target::RFC_3986_3_5;
use crate::violations::token::{
    token_bws_word_defect, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::uri::{
    reference_authority as host_and_port_defect, scheme_name, PERCENT_ENCODING_DIGITS_MISSING,
    PERCENT_ENCODING_MALFORMED, RFC_3986_2, RFC_3986_2_1, RFC_3986_3_1, RFC_3986_3_2_1,
    RFC_3986_3_2_2, RFC_3986_3_2_3, RFC_9110_4_2_1, RFC_9110_4_2_2, RFC_9110_4_2_4,
    URI_BRACKET_FORBIDDEN, URI_CHARACTER_FORBIDDEN, URI_FRAGMENT_CHARACTER_FORBIDDEN,
    URI_HOST_BRACKET_FORBIDDEN, URI_HOST_CHARACTER_FORBIDDEN, URI_HOST_CLOSING_BRACKET_MISSING,
    URI_HOST_EMPTY, URI_HOST_IP_LITERAL_DELIMITER_MISSING, URI_HOST_IP_LITERAL_MALFORMED,
    URI_HOST_TRAILING_CHARACTER_FORBIDDEN, URI_PORT_CHARACTER_FORBIDDEN,
    URI_SCHEME_CHARACTER_FORBIDDEN, URI_SCHEME_EMPTY, URI_SCHEME_LEADING_LETTER_MISSING,
    URI_USERINFO_CHARACTER_FORBIDDEN, URI_USERINFO_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct LinkHeaderValid;

/// Every production this field is assembled from, and every statement its own
/// serialisation makes.
///
/// `Link = #link-value` with `link-value = "<" URI-Reference ">" *( OWS ";"
/// OWS link-param )` and `link-param = token BWS [ "=" BWS ( token /
/// quoted-string ) ]`: § 1.1's import list says in as many words that the
/// `#rule`, the `token`, the `quoted-string` and the `BWS` are RFC 9110's and
/// the `URI-Reference` is RFC 3986's, so an octet a parameter name may not
/// hold answers here with the id an `Upgrade`, a `Via` or a `Content-Type`
/// parameter answers with. The two per-attribute value grammars § 3.4.1 prints
/// are imported the same way: an `hreflang` is RFC 5646's `Language-Tag`, the
/// same production `Content-Language` carries.
///
/// What is this document's own is everything the *serialisation* says about how
/// those parts go together, and four of it are written: the angle brackets as
/// one entry for two delimiters, a member continuing with something the
/// production does not, a `;` owing a parameter, and an `=` written with no
/// value after it. **The `;` is the entry to read twice** — § 5.6.1.1's
/// sentence about empty elements is about the `#` construct's commas, and this
/// repetition is RFC 8288's own, so the two separators of one field answer to
/// two documents.
///
/// **The `rel` family is written too**: the parameter absent, present and
/// saying nothing, arranged around a space the production admits nowhere, or
/// naming a relation type that derives from neither of § 3.3's alternatives.
/// The last of those is reached only where the value has no `:`, because a
/// colon commits it to the URI half and every octet after that is
/// `uri`'s to judge.
///
/// **The rest of it is written too, and two of the entries are a split worth
/// knowing.** A parameter written twice is § 3.3's sentence for `rel` and
/// § 3.4.1's four for the other bounded attributes, so it is two ids rather
/// than one entry naming two sections — the site always knows which parameter
/// it read, and an entry naming both would carry a citation onto no finding.
/// A `type` that is not `type-name "/" subtype-name` is this attribute's rather
/// than `media_type`'s, since the production here prints two names and a slash
/// and no parameters after them. And the two `preload` findings are HTML's
/// algorithm rather than any RFC's: the member is discarded before anything is
/// fetched, which is why both are worded as a discard and why they are the only
/// entries in the subject that depend on the direction.
///
/// **The last of the host ids are the mapper's closure, not this rule's reach.**
/// `violations::uri::uri_host` can answer with any of them, and `severity_for`
/// resolves a def by identity against this list — an id missing from it keeps
/// the finding and silently drops the operator's `[violations.<id>]`, so the
/// closure is what is declared. `uri_host_character_forbidden` is the one no
/// input here can produce: every octet that would raise it is refused by the
/// value's own alphabet check first, or splits the authority instead (`:` a
/// port, `@` a userinfo, `/` `?` `#` the component's end, `[` and `]` the
/// bracket arm). It is declared anyway, and this is the note saying the list is
/// a claim about the mapper rather than about the values that reach it.
static DECLARED: &[&ViolationDef] = &[
    &LINK_TARGET_DELIMITER_MISSING,
    &LINK_REL_MISSING,
    &LINK_REL_EMPTY,
    &LINK_REL_MALFORMED,
    &LINK_RELATION_TYPE_MALFORMED,
    &LINK_REV_OBSOLETE,
    &LINK_REL_DUPLICATED,
    &LINK_ATTRIBUTE_DUPLICATED,
    &LINK_TYPE_MALFORMED,
    &LINK_PRELOAD_AS_MISSING,
    &LINK_PRELOAD_AS_INVALID,
    &LINK_MEMBER_MALFORMED,
    &LINK_PARAM_EMPTY,
    &LINK_PARAM_VALUE_EMPTY,
    &LIST_MEMBER_EMPTY,
    &TOKEN_EMPTY,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &BWS_FORBIDDEN,
    &URI_CHARACTER_FORBIDDEN,
    &PERCENT_ENCODING_DIGITS_MISSING,
    &PERCENT_ENCODING_MALFORMED,
    &URI_BRACKET_FORBIDDEN,
    &URI_FRAGMENT_CHARACTER_FORBIDDEN,
    &URI_SCHEME_EMPTY,
    &URI_SCHEME_LEADING_LETTER_MISSING,
    &URI_SCHEME_CHARACTER_FORBIDDEN,
    &URI_HOST_EMPTY,
    &crate::violations::uri::URI_AUTHORITY_MISSING,
    &URI_HOST_CLOSING_BRACKET_MISSING,
    &URI_HOST_TRAILING_CHARACTER_FORBIDDEN,
    &URI_HOST_IP_LITERAL_DELIMITER_MISSING,
    &URI_HOST_IP_LITERAL_MALFORMED,
    &URI_HOST_BRACKET_FORBIDDEN,
    &URI_HOST_CHARACTER_FORBIDDEN,
    &URI_PORT_CHARACTER_FORBIDDEN,
    &URI_USERINFO_CHARACTER_FORBIDDEN,
    &URI_USERINFO_FORBIDDEN,
    &LANGUAGE_TAG_EMPTY,
    &LANGUAGE_TAG_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &LANGUAGE_TAG_CHARACTER_FORBIDDEN,
    &LANGUAGE_TAG_EDGE_HYPHEN_FORBIDDEN,
    &LANGUAGE_TAG_LEADING_LETTER_MISSING,
    &LANGUAGE_TAG_SUBTAG_EMPTY,
    &LANGUAGE_TAG_SUBTAG_LENGTH_INVALID,
    &LANGUAGE_TAG_MALFORMED,
    &LANGUAGE_TAG_SUBTAG_DUPLICATED,
    &EXT_VALUE_MALFORMED,
    &EXT_VALUE_CHARSET_FORBIDDEN,
    &EXT_VALUE_UTF8_INVALID,
];

/// One finding from the reading, and the entry it reports as.
///
/// The shape `expect_header_valid` settled — **without the `Option` now**.
/// Every character question this field asks answers with a borrowed
/// production's id, and everything the serialisation says for itself answers
/// with the `link` subject's, which is what a field assembled out of five other
/// documents' productions looks like once the assembly has a name too.
struct Defect {
    def: &'static ViolationDef,
    message: String,
}

impl Defect {
    /// A defect the catalogue names.
    fn named(def: &'static ViolationDef, message: String) -> Self {
        Self { def, message }
    }

    /// The same defect with its message read from further out — the member it
    /// was in, the direction the field travelled in.
    fn in_context(self, context: impl FnOnce(String) -> String) -> Self {
        Self {
            def: self.def,
            message: context(self.message),
        }
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_8288_3_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8288",
    section: Some("3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-3.1",
    note: "The link target: one IRI converted to a `URI-Reference` and written inside \
           angle brackets. The conversion is why an octet no URI admits is a finding \
           rather than an encoding question",
};
const RFC_8288_2_1_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8288",
    section: Some("2.1.1"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-2.1.1",
    note: "Registered relation type names conform to `reg-rel-type` and are compared \
           case-insensitively — the sentence behind folding case when asking whether \
           a relation type is `preload`",
};
const RFC_8288_2_1_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8288",
    section: Some("2.1.2"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-2.1.2",
    note: "Extension relation types are URIs that uniquely identify the relation, \
           compared as strings. Why a value matching no registered spelling is \
           measured as a URI rather than reported",
};
const RFC_8288_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8288",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-2.2",
    note: "Target attribute names are compared case-insensitively — the MUST behind \
           recognising `rel`, `as` and the bounded four whatever case they were \
           written in. Its `SHOULD NOT include \"%\", \"'\", or \"*\"` is advice \
           about portability across serialisations and is not enforced here: §3.4.1 \
           of this same document defines `title*`",
};
const RFC_8288_1_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8288",
    section: Some("1.1"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-1.1",
    note: "Which document's notation governs: the `#rule`, `token`, `quoted-string`, \
           `BWS`, `OWS` and `LOALPHA` are imported rather than redefined, so the \
           shared helpers that transcribe them are the right readers here. Its \
           second list imports the value productions by name — `URI` and \
           `URI-Reference` from RFC 3986, `type-name` and `subtype-name` from \
           RFC 6838, `Language-Tag` from RFC 5646, and `media-query-list` from the \
           2012 CSS3 Media Queries Recommendation, which is why a `media` value is \
           the one this rule does not measure",
};
const RFC_8288_1_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8288",
    section: Some("1.2"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-1.2",
    note: "The bridge to a modal: this document states no requirement of its own that \
           a value match its ABNF, it adopts the core specification's conformance \
           section — which is RFC 9110 §2.2 in the document now in force",
};
const RFC_8288_3_4_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8288",
    section: Some("3.4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-3.4.2",
    note: "Every other `link-param` is an extension target attribute, and such an \
           attribute may be defined in the RFC 8187 encoding — the section names \
           `example` and `example*` as the pair. What says the asterisk reading is \
           not a `title*` special case",
};
const RFC_8288_B_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8288",
    section: Some("B.2"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#appendix-B.2",
    note: "The field's own algorithm for parsing a link-value, whose step 9 takes the \
           relation types from the *first* tuple named `rel`. §3.3 says occurrences \
           after the first are ignored; this is the same sentence written as the \
           operation, and it is what decides which occurrence the preload pair reads",
};
const RFC_8288_B_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8288",
    section: Some("B.3"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#appendix-B.3",
    note: "The field's own parameter-parsing algorithm, whose step 7.5 decodes the \
           value of any parameter whose name ends in an asterisk according to \
           RFC 8187. The sentence that makes the `ext-value` this field's reading \
           of the name rather than a convention",
};
const RFC_9110_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2",
    note: "The sender MUST NOT behind every grammar finding here: a member deriving \
           from none of §3's productions is a protocol element matching no ABNF rule",
};
const RFC_9110_5_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.2",
    note: "Repeated `Link` field lines are one list. RFC 8288 §3.5 shows the same \
           thing from the other side, printing a two-member field value and the two \
           field lines it is equivalent to",
};
const RFC_3986_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-3",
    note: "`URI` — the production `ext-rel-type` is, and the reason a relation type \
           with a scheme is read as one instead of being measured against `tchar`. \
           `URI-Reference` (§4.1) is the target's",
};
const RFC_6838_4_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6838",
    section: Some("4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc6838.html#section-4.2",
    note: "Naming Requirements: `restricted-name`, the production behind both \
           halves of a `type` value. It opens on a letter or digit and closes at \
           127 characters, and §3.4.1's ABNF for the value ends at the \
           subtype-name, so there is no parameters group and no wildcard here",
};
const HTML_LINKS_4_6_8_20: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "HTML Links",
    section: Some("4.6.8.20"),
    url: "https://html.spec.whatwg.org/multipage/links.html#link-type-preload",
    note: "Where the `preload` keyword itself is defined, and where it says the \
           resource is fetched *according to the preload destination given by the \
           `as` attribute*. The old reference here named a retired W3C Preload \
           specification in its note while pointing at this page",
};
const HTML_LINKS_4_6_8_20_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "HTML Links",
    section: Some("4.6.8.20"),
    url: "https://html.spec.whatwg.org/multipage/links.html#preload-destination",
    note: "*Preload destination* — the six strings the header path admits — and \
           *translate a preload destination*, which returns null for anything else \
           before Fetch's own translation is consulted. The reason the table here \
           holds six values and not Fetch's twenty",
};
const RFC_8297_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8297",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc8297.html#section-2",
    note: "Early Hints. Named because a check here used to be gated on the 103 status \
           and rest on this document: it states nothing about a `Link` member's \
           content, and its modals are addressed to the client",
};

impl RuleMeta for LinkHeaderValid {
    fn id(&self) -> &'static str {
        "link_header_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Parses the `Link` field of a request and of a response — every field line of one section \
         joined into the single list they are — against the grammar RFC 8288 §3 writes for it: \
         `Link = #link-value`, `link-value = \"<\" URI-Reference \">\" *( OWS \";\" OWS \
         link-param )` and `link-param = token BWS [ \"=\" BWS ( token / quoted-string ) ]`. On \
         top of the grammar it reports the three requirements the document states about a member: \
         that `rel` is present, that `rel` and the four attributes §3.4.1 bounds appear at most \
         once, and that each relation type derives from one of the two productions §3.3 offers. \
         A `rev` parameter is `link_rev_obsolete`, which §3.3 deprecates, and its value is read \
         against the same grammar, since the section prints one ABNF for `rel` and `rev`. \
         Two of §3.4.1's per-attribute value grammars are measured after unquoting, through the \
         imports §1.1 makes by name: `hreflang` against RFC 5646's `Language-Tag` and `type` \
         against RFC 6838 §4.2's `type-name \"/\" subtype-name`.\
         \n\n\
         **A `type` value is measured against `restricted-name`, not `token`, and it has no \
         parameters.** §3.4.1's ABNF for the value ends at the subtype-name, so \
         `type=\"text/html;charset=utf-8\"` derives from nothing — the `;` is an octet \
         `restricted-name-chars` does not admit, not the start of a parameters group — and \
         `restricted-name` opens on a letter or digit, so `type=\"*/*\"` is a finding here where \
         `Accept`'s own grammar makes the same characters a media range. The hint itself binds \
         nothing: the document says in as many words that it does not override `Content-Type`, \
         and this rule reads the value's grammar, never the response it points at.\
         \n\n\
         **The `hreflang` check is RFC 5646's `Language-Tag`.** The shared floor enforces \
         alphanumeric subtags, hyphen-separated, at most eight characters, a first subtag of \
         letters, and the positional grammar is read past it: a language, then at most one \
         script and one region, variants, extensions and private use, in that order \
         (`language_tag_malformed`), as for `Content-Language`. Every \
         occurrence is judged: repeating the attribute is conforming (it is §3.4.1's way of \
         saying several languages are available), and each repetition still owes the production.\
         \n\n\
         **A relation type may be a URI, and that is the document's own example.** \
         `relation-type = reg-rel-type / ext-rel-type`, where `ext-rel-type = URI` — so \
         `Link: </>; rel=\"http://example.net/foo\"`, printed in §3.5, derives from the grammar. \
         Measuring a relation type against `tchar` reports every extension relation type there \
         is, because a URI holds `:` and `/` and a `token` holds neither. `reg-rel-type` is \
         narrower than `token` in the other direction — `LOALPHA *( LOALPHA / DIGIT / \".\" / \
         \"-\" )` admits no capital and no `_` — so the two productions are checked as the \
         alternation they are, and a value matching neither is named against both.\
         \n\n\
         **A link-param may have no value.** The `=` and the word after it are inside the \
         optional group, so `Link: <https://example.com/>; rel=next; nofollow` is a conforming \
         member. What the document does require is a *word* once the `=` is written, which is why \
         `rel=` is still reported.\
         \n\n\
         **Commas inside a member are data.** A `URI-Reference` admits `,` as a `sub-delim` and a \
         `quoted-string` admits it as `qdtext`; §3.3 says so in as many words when it requires an \
         extension relation type to be quoted if it holds one. The members are therefore cut at \
         the commas outside both `<>` and `\"\"`, and `Link: </a,b>; rel=next` is one link and not \
         two malformed ones.\
         \n\n\
         **What §3.4.1's `as` findings rest on, and where.** No RFC requires an `as` parameter of \
         anything: `preload` and `as` are HTML's, and the sentences that make their pairing \
         observable are in the HTML Standard's *Processing `Link` headers* algorithm, which runs \
         over a **response**'s header list and returns early when `attribs[\"as\"]` does not \
         exist — or when its value translates to null. So the member is not malformed — it is \
         discarded by the recipient it was written for, and both findings say that rather than \
         inventing a requirement. On a request neither is reported at all, because that \
         algorithm never sees one.\
         \n\n\
         **An `as` value is measured against HTML's six preload destinations, not Fetch's \
         table.** *Translate a preload destination* refuses membership before Fetch's *translate \
         a potential destination* is ever consulted, so the set is `fetch`, `font`, `image`, \
         `script`, `style`, `track` — and `as=document`, a Fetch destination, is discarded like \
         any other non-member, while `as=fetch` conforms. The match ignores case. The \
         neighbouring steps of the same algorithm say *\"an ASCII case-insensitive match\"* about \
         `crossorigin` and `fetchpriority` and this one does not, and this rule once read that \
         contrast as a case-sensitive set; every engine folds the value on this path, as it does \
         for the element's `as`, an enumerated attribute, so `as=Font` preloads a font. A \
         repeated `as` is not \
         reported and only the first is judged: RFC 8288's parsing algorithm deduplicates only \
         the four attributes §3.4.1 bounds, and the map read HTML performs takes the first \
         entry.\
         \n\n\
         **A repeated `rel` is read by its first occurrence and judged by all of them.** §3.3 \
         bounds the parameter and says what a recipient does with the rest, and Appendix B.2 \
         step 9 spells that out: the relation types come from the *first* tuple named `rel`. So \
         a member whose first `rel` says `preload` is a preload however a later one is spelled, \
         and one whose first says `next` asks for no preload at all. The value's own grammar \
         does not narrow that way — RFC 9110 §2.2 binds the sender to the ABNF for every element \
         it generated — so every occurrence is measured against \
         `relation-type *( 1*SP relation-type )`, the way a repeated `type` and a repeated \
         `hreflang` already are.\
         \n\n\
         **RFC 8297 requires nothing of a `Link` in a 103.** Its five modals are two MUST NOTs \
         and a SHOULD NOT addressed to the client about what it does with fields it received, \
         plus two MAYs handed to the server; none of them is about this field's content. The \
         status-gated check this replaces asked a 103's members for a `rel` and let every other \
         response omit it — a narrower rendering of §3.3's MUST, which is stated once for every \
         link-value there is.\
         \n\n\
         **A target or an `anchor` that is an `http` or `https` reference may not carry a \
         userinfo.** RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` \
         in such a reference sent as a field value, and tells a recipient to treat one as an \
         error. A network-path reference (`//user@host/p`) takes the target URI's scheme and is \
         read the same way, and the finding withholds whatever follows the userinfo's first \
         colon (RFC 3986 §3.2.1).\
         \n\n\
         **What this rule does not decide.**\
         \n\n\
         - **What a `media` value holds.** §1.1 imports its production — `media-query-list` — \
         from the dated 2012 CSS3 Media Queries Recommendation: a grammar in CSS's formalism \
         rather than ABNF, from a document this catalogue does not read, whose own error \
         handling folds a query it cannot parse to `not all` rather than refusing it. Measuring \
         a value against the pinned 2012 grammar would adjudicate a drift this catalogue has not \
         audited — the Media Queries syntax senders write today derives range forms the 2012 \
         document does not print — and a floor loose enough to sidestep the drift would measure \
         nothing. §3.4.1's one MUST about the value (quote it if it holds a `;` or `,`) needs no \
         rule, because the serialisation enforces it itself: unquoted, those characters are this \
         field's own delimiters, so the value never arrives as one value to ask about.\
         \n\
         - **Where a relative `URI-Reference` resolves.** §3.1 and §3.2 make that a parser's MUST \
         and it needs a base the field does not carry.\
         \n\
         - **`rev`.** §3.3 deprecates it in a sentence holding no BCP 14 keyword at all, so \
         nothing there makes writing it a defect.\
         \n\
         - **Whether the target exists, or the relation type is registered.** §2.1.1.2 registers \
         relation types under Specification Required and §2.1.2 hands every unregistered name to \
         the URI form, so an unrecognised lowercase name is an extension the registry has not \
         been asked about — not a finding."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_8288_3,
            RFC_8288_3_1,
            RFC_8288_3_3,
            RFC_8288_3_4_1,
            RFC_8288_3_4_2,
            RFC_8288_B_2,
            RFC_8288_B_3,
            RFC_8187_3_2_1,
            RFC_8288_2_1_1,
            RFC_8288_2_1_2,
            RFC_8288_2_2,
            RFC_8288_1_1,
            RFC_8288_1_2,
            RFC_9110_2_2,
            RFC_9110_5_6_1_1,
            RFC_9110_5_6_2,
            RFC_9110_5_6_3,
            RFC_9110_5_6_4,
            RFC_9110_5_2,
            RFC_3986_2,
            RFC_3986_2_1,
            RFC_3986_3,
            RFC_3986_3_1,
            RFC_3986_3_5,
            RFC_3986_3_2_2,
            RFC_3986_3_2_1,
            RFC_3986_3_2_3,
            RFC_9110_4_2_1,
            RFC_9110_4_2_2,
            RFC_9110_4_2_4,
            RFC_5646_2_1,
            RFC_5646_2_2_5,
            RFC_5646_2_2_6,
            RFC_6838_4_2,
            HTML_SEMANTICS_4_2_4_4,
            HTML_LINKS_4_6_8_20,
            HTML_LINKS_4_6_8_20_2,
            RFC_8297_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **`Link` is sent in both directions and the rule already knows which it
    /// is reading** — `is_response` gates the preload checks, because the HTML
    /// processing model those rest on is written for a response's `Link`
    /// headers. The party is that same fork, carried on the judgement so the one
    /// reporting site does not have to guess which call answered.
    ///
    /// Either direction of an exchange writes this field.
    ///
    /// RFC 8288 defines `Link` as a serialisation of links "into HTTP headers"
    /// and states no direction anywhere: its IANA registration names the
    /// protocol and not a message type, and § 3.2's default link context is
    /// *the representation the field is associated with*, which a request
    /// carrying content has as surely as a response does. The gate this
    /// replaces was a comment — *"Link is meaningful on responses / 103 Early
    /// Hints"* — with no document behind it, and it cost the grammar checks
    /// every `Link` a client ever sent.
    ///
    /// One finding stays response-only, and it is gated where it is made
    /// rather than here: the HTML processing model that discards a `preload`
    /// member with no `as` runs over a *response*'s header list.
    /// cite(RFC 8288 § 3): "The Link header field provides a means for serialising one or more links into HTTP headers."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("Response"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/style.css>; rel=preload; as=style\nLink: <https://example.com/page2>; rel=\"next\"; title=\"Next page\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(an extension relation type is a URI — RFC 8288 §3.5's own example)"),
                snippet: "HTTP/1.1 200 OK\nLink: </>; rel=\"http://example.net/foo\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the optional group makes a valueless parameter conforming)"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/>; rel=next; nofollow",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a comma inside the target is a sub-delim, not a separator)"),
                snippet: "HTTP/1.1 200 OK\nLink: </a,b>; rel=next, </c>; rel=prev",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("Request"),
                snippet: "POST /uploads HTTP/1.1\nHost: example.com\nLink: <https://example.com/types/photo>; rel=\"type\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("rev is deprecated"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/1>; rel=next; rev=prev",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(no angle brackets around the target)"),
                snippet: "HTTP/1.1 200 OK\nLink: https://example.com/style.css; rel=preload; as=style",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(§3.3 requires rel in every link-value)"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/>; title=\"Home\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(neither a reg-rel-type nor an absolute URI)"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/>; rel=Next",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(rel twice in one link-value)"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/>; rel=next; rel=prev",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the first rel is the one a parser reads, so this member is a preload with no as)"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/script.js>; rel=preload; rel=next",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(and every occurrence still owes the value's grammar, wherever it stands)"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/>; rel=Bad; rel=next",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(BWS beside the \"=\")"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/>; rel = next",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the HTML processing model drops a preload with no as)"),
                snippet: "HTTP/1.1 103 Early Hints\nLink: <https://example.com/script.js>; rel=preload",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(as=document is a Fetch destination, but not one of HTML's six preload destinations)"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/next>; rel=preload; as=document",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(an invalid character in a parameter name)"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/>; rel=next; bad@=1",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(hreflang and type values, measured after unquoting)"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/de>; rel=alternate; hreflang=de; type=\"text/html\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(an hreflang value that is not a Language-Tag)"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/>; rel=alternate; hreflang=en_US",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a type value with no subtype-name after a '/')"),
                snippet: "HTTP/1.1 200 OK\nLink: <https://example.com/>; rel=alternate; type=text",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(§3.5's own ext-value: a charset, a language and percent-encoded UTF-8)"),
                snippet: "HTTP/1.1 200 OK\nLink: </TheBook/chapter2>; rel=\"previous\"; title*=UTF-8'de'letztes%20Kapitel",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a title* whose percent-escape is not hexadecimal)"),
                snippet: "HTTP/1.1 200 OK\nLink: </a>; rel=next; title*=UTF-8''%zz",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(any name ending in '*' owes an ext-value, not just title*)"),
                snippet: "HTTP/1.1 200 OK\nLink: </a>; rel=next; example*=UTF-8x",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a well-formed ext-value in an encoding a producer may not use)"),
                snippet: "HTTP/1.1 200 OK\nLink: </a>; rel=next; title*=iso-8859-1'en'%A3%20rates",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a title* whose language between the quotes is no Language-Tag)"),
                snippet: "HTTP/1.1 200 OK\nLink: </a>; rel=next; title*=UTF-8'en_US'x",
            },
        ]
    }
}

impl Rule for LinkHeaderValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Most messages carry no `Link`, and the config read is several map
        // probes and a hash of the rule id against one lookup per section.
        if !tx.request.headers.contains_key("link")
            && !tx
                .response
                .as_ref()
                .is_some_and(|resp| resp.headers.contains_key("link"))
        {
            return Vec::new();
        }

        // A `Link` the client wrote and one the origin sent back are two field
        // values by two senders, and each member of either is a link the sender
        // stated on its own terms.
        let mut out = Vec::new();
        out.extend(
            judge(&tx.request.headers, "Request", false)
                .into_iter()
                .map(|defect| ctx.by_client().report_with(defect.def, defect.message)),
        );
        if let Some(resp) = &tx.response {
            out.extend(
                judge(&resp.headers, "Response", true)
                    .into_iter()
                    .map(|defect| ctx.by_server().report_with(defect.def, defect.message)),
            );
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &LinkHeaderValid;

/// Judge one section's `Link`, if it carries one.
///
/// The field lines of a section are joined into the one list they are, over the
/// raw octets. Reading the value through `to_str` instead — which is what this
/// rule did — turned two different messages into one finding about encoding:
/// an octet at or above %x80 is a defect where it stands in a `token` or inside
/// the angle brackets, and it is ordinary `qdtext` inside a `quoted-string`,
/// which `title="caf\u{e9}"` is. Neither of those is *"the header contains a
/// non-UTF8 value"*, and one of them is not a finding at all.
fn judge(headers: &hyper::HeaderMap, side: &str, is_response: bool) -> Vec<Defect> {
    list_values_as_written(headers, "link")
        .iter()
        .flat_map(|value| validate_link(value, is_response))
        .map(|defect| defect.in_context(|message| format!("{side} Link header: {message}")))
        .collect()
}

/// Validate a whole `Link` field value, member by member.
///
/// **A `Link` naming six preload targets, two of them wrong, is answered about
/// both.** The walk used to `?` out at the first defective member, so the
/// operator met the second only after fixing the first and re-running — and
/// this is the field where that costs most: 60 of the 150 `Link` field lines
/// in a corpus of ordinary web traffic carry more than one member, because
/// preload hints are written in tens.
///
/// **The empty member is the exception, and it is the list's defect rather
/// than a member's.** § 5.6.1.1 forbids a sender to *generate* an empty
/// element, so a value written with gaps in it is one list with gaps, stated
/// once however many there are.
///
/// The first production is quoted with the line below it because
/// `Link = #link-value` is eighteen characters once whitespace is collapsed,
/// under the extractor's floor for a quote that is to be evidence of anything.
/// The neighbour it drags in is the member's own production, which is quoted on
/// its own where it decides something.
// cite(RFC 8288 § 1.2): "The requirements regarding conformance and error handling highlighted in [RFC7230], Section 2.5 apply to this document."
// cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
// cite(RFC 8288 § 3): "Link       = #link-value link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )"
fn validate_link(value: &str, is_response: bool) -> Vec<Defect> {
    // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace."
    let v = trim_ows(value);

    // `#` carries no minimum, so a field line with nothing in it declares no
    // link rather than declaring one badly. The check has to come before the
    // walk, because splitting an empty value yields one empty member and the
    // sentence below would report it.
    //
    // cite(RFC 9110 § 5.6.1.2): "#element => [ element ] *( OWS "," OWS [ element ] )"
    let mut out = Vec::new();
    if v.is_empty() {
        return out;
    }

    // Stated once for the whole value, however many gaps it has: § 5.6.1.1 is
    // one sentence about how the sender wrote the list, where the members'
    // own defects below are one per link the sender named.
    let mut said_empty = false;

    for (index, member) in split_link_values(v).into_iter().map(trim_ows).enumerate() {
        let n = index + 1;

        // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
        if member.is_empty() {
            if !said_empty {
                said_empty = true;
                out.push(Defect::named(
                    &LIST_MEMBER_EMPTY,
                    format!("member {n} is empty, and the list construct admits no empty element"),
                ));
            }
            continue;
        }

        out.extend(
            validate_link_value(member, is_response)
                .into_iter()
                .map(|defect| defect.in_context(|message| format!("member {n} {message}"))),
        );
    }

    out
}

/// Each member's relation types, as a recipient reads them: the first
/// `rel`'s value, unquoted and split on spaces, every member's together.
///
/// For a reader asking whether one type is present (a `451`'s `blocked-by`):
/// a member this rule reports as malformed contributes whatever of its `rel`
/// can still be read, and whether it was well written is this rule's finding.
// cite(RFC 8288 § 3.3): "The rel parameter MUST be present but MUST NOT appear more than once in a given link-value; occurrences after the first MUST be ignored by parsers."
pub(crate) fn relation_types(value: &str) -> Vec<String> {
    split_link_values(value)
        .into_iter()
        .flat_map(|member| {
            let params = member.split_once('>').map_or("", |(_, after)| after);
            split_semicolons_respecting_quotes(params)
                .into_iter()
                .filter_map(|segment| parse_token_bws_word(trim_ows(segment)).ok())
                .find(|p| p.name.eq_ignore_ascii_case("rel"))
                .and_then(|p| p.value)
                .map(|v| {
                    v.split(' ')
                        .filter(|t| !t.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_else(Vec::new)
        })
        .collect()
}

/// Cut a `Link` field value at the commas that separate its members.
///
/// Two constructs in a `link-value` hold a comma as data, and the document says
/// so about both. A `URI-Reference` admits `,` as a `sub-delim`, so `</a,b>` is
/// one target; and §3.3 requires an extension relation type to be quoted
/// *"when they contain characters not allowed in tokens, such as a semicolon
/// (";") or comma (",") (as these characters are used as delimiters in the
/// header field itself)"*, which is the document naming the hazard. A plain
/// `split(',')` reported `Link: </a,b>; rel=next` as two malformed members and
/// found an *empty* member in `title="a,,b"`.
///
/// The angle brackets take precedence over the DQUOTE rather than nesting with
/// it: no `URI-Reference` admits a `"` at all, so a DQUOTE between `<` and `>`
/// is already the finding, and letting it flip quote parity would swallow every
/// later member into one.
///
/// A `<` opens the bracketed target wherever it stands rather than only at a
/// member's start, which costs one thing and it is worth naming: a value whose
/// first member is malformed in that particular way (`a<b, </c>; rel=next`)
/// comes back as one member instead of two. The member is a finding either way
/// and it is the finding reported; what the tolerance buys is a splitter that
/// does not have to know where a member begins.
///
/// **Written here rather than beside
/// [`split_commas_respecting_quotes`](crate::helpers::list::split_commas_respecting_quotes),
/// and that is a decision rather than a deferral.** This is the only field in
/// the tree whose members are bracketed, and the one other value that carries a
/// bracketed sub-production — `From`, whose `mailbox` may take the `name-addr`
/// alternative and its `angle-addr` — cannot use a splitter at all. RFC 5322's
/// `comment` names itself, so the structure a comma can hide inside there is
/// balanced and recursive; `helpers::mailbox` steps over quoted strings,
/// comments and angle brackets with a real reader, and asking a flat
/// bracket-aware splitter for that answer would be a false-positive generator.
///
/// So the shared answer still moves on a second caller, and the candidate that
/// looked like one is the argument for keeping this private: **two productions
/// can both bracket something and still need different machines to read it.**
///
/// **A `<` met inside an open target closes nothing, and says the target never
/// closed.** No `URI-Reference` admits a `<`, and a `<` is how a member opens,
/// so `<a.css; rel=preload, <b.js>; rel=preload` is two members, the first
/// missing its `>`. Read as one target running to the next member's `>`, the
/// first member was reported for holding a space in a "target" that was its own
/// parameters, at `warn`, and the second member was never judged. The member
/// ends at the last comma before that `<` outside a DQUOTE pair, since its
/// parameters may quote one; with no such comma there is no member boundary to
/// recover and the target simply restarts.
// cite(RFC 8288 § 3): "link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )"
// cite(RFC 3986 § 2.2): "sub-delims  = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "=""
fn split_link_values(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut res = Vec::new();
    let mut start = 0usize;
    let mut in_angle = false;
    let mut in_quote = false;
    let mut prev_backslash = false;
    // Inside an open target: the parity of the DQUOTEs seen, and the last comma
    // outside a pair of them -- where the member ends if the target turns out
    // never to have closed.
    let mut angle_quote = false;
    let mut angle_comma: Option<usize> = None;

    for (i, &b) in bytes.iter().enumerate() {
        if in_angle {
            if b == b'>' {
                in_angle = false;
            } else if b == b'"' {
                angle_quote = !angle_quote;
            } else if b == b',' && !angle_quote {
                angle_comma = Some(i);
            } else if b == b'<' {
                if let Some(comma) = angle_comma {
                    res.push(&s[start..comma]);
                    start = comma + 1;
                }
                angle_quote = false;
                angle_comma = None;
            }
            continue;
        }
        if prev_backslash {
            prev_backslash = false;
        // `quoted-pair` is defined as part of `quoted-string` and nowhere else,
        // so outside one a backslash is an ordinary octet.
        // cite(RFC 9110 § 5.6.4): "quoted-pair    = "\" ( HTAB / SP / VCHAR / obs-text )"
        } else if b == b'\\' && in_quote {
            prev_backslash = true;
        } else if b == b'"' {
            in_quote = !in_quote;
        } else if b == b'<' && !in_quote {
            in_angle = true;
            angle_quote = false;
            angle_comma = None;
        } else if b == b',' && !in_quote {
            res.push(&s[start..i]);
            start = i + 1;
        }
    }
    res.push(&s[start..]);
    res
}

/// The `link-param` names this serialisation bounds to one occurrence in a
/// `link-value`, each in its own MUST NOT.
///
/// §3.3's sentence is quoted here for its second clause only — `rel`'s presence
/// is [`missing_rel`]'s half of the same sentence, and neither site enforces the
/// other's.
///
/// `hreflang` is the row that is deliberately absent, and it is what shows the
/// table was read rather than assumed: §3.4.1 gives repeating it a *meaning* —
/// *"Multiple hreflang attributes on a single link-value indicate that multiple
/// languages are available from the indicated resource."* — so bounding it
/// would report a conforming member for saying something true. `anchor` is
/// absent for the plainer reason that §3.2 states no such sentence about it.
///
/// Compared case-insensitively, which is §2.2's requirement about the names of
/// target attributes rather than a convenience.
// cite(RFC 8288 § 3.3): "The rel parameter MUST be present but MUST NOT appear more than once in a given link-value; occurrences after the first MUST be ignored by parsers."
// cite(RFC 8288 § 3.4.1): "There MUST NOT be more than one media attribute in a link-value; occurrences after the first MUST be ignored by parsers."
// cite(RFC 8288 § 3.4.1): "The title attribute MUST NOT appear more than once in a given link; occurrences after the first MUST be ignored by parsers."
// cite(RFC 8288 § 3.4.1): "The title* link-param MUST NOT appear more than once in a given link-value; occurrences after the first MUST be ignored by parsers."
// cite(RFC 8288 § 3.4.1): "The type attribute MUST NOT appear more than once in a given link-value; occurrences after the first MUST be ignored by parsers."
const AT_MOST_ONCE: &[&str] = &["rel", "media", "title", "title*", "type"];

/// What a `URI-Reference` this field carries fails to be.
///
/// Split out of [`validate_link_value`] because it is a different subject: the
/// member's own production says where the reference starts and ends, and
/// everything inside it is RFC 3986's — the same questions `Location`,
/// `Content-Location` and `Referer` each ask of the reference they carry, in
/// the same order, for the same reasons.
///
/// **Two values in this field are one, and § 3.2 says so.** The target IRI
/// between the angle brackets is a `URI-Reference` by § 3.1, and the `anchor`
/// parameter's value is a `URI-Reference` by § 3.2 — the same production, so
/// the same reading, with `what` naming which of the two a finding is about.
/// The IRI-conversion argument the triplet rests on is stated for both by name.
///
/// A relative reference is the reason none of this gates on which alternative
/// the value took: `anchor="#foo"` and `</p>` each reach every reading here and
/// come back with nothing, which § 3.2's *"parsers MUST resolve it as per
/// [RFC3986], Section 5"* is the whole basis for.
// cite(RFC 8288 § 3.2): "The ABNF for the "anchor" parameter's value is:"
// cite(RFC 8288 § 6): "Similarly, the anchor parameter of the Link header field does not support IRIs; therefore, IRIs must be converted to URIs before inclusion there."
fn link_uri_reference_defect(what: &str, target: &str) -> Option<Defect> {
    // The target is a URI, converted from an IRI by the sender if it began as
    // one. That conversion is what makes an octet outside the URI alphabet a
    // finding here rather than a question about the field's encoding: %xE9 in
    // the brackets is an IRI that was never converted.
    //
    // The empty target is not one of these: `URI-Reference` derives the empty
    // string (a `relative-ref` with an empty `path-abempty`), and `<>` names
    // the message's own context.
    // cite(RFC 8288 § 3.1): "Each link-value conveys one target IRI as a URI-Reference (after conversion to one, if necessary; see [RFC3987], Section 3.1) inside angle brackets ("<>")."
    if let Some(c) = find_non_uri_char(target) {
        return Some(Defect::named(
            &URI_CHARACTER_FORBIDDEN,
            format!(
                "{what} '{}' holds {}, which no URI-Reference admits",
                shown_in_finding(target),
                describe_char(c)
            ),
        ));
    }

    // `%` passed the alphabet check because it opens a triplet; whether it
    // actually does is the triplet's own production, and the helper carries it.
    // The sentence above converts an IRI to a URI before writing it, and
    // percent-encoding is how that conversion writes anything outside the
    // alphabet — so a triplet that is not one is the conversion having gone
    // wrong, in the field whose value most often came from an IRI.
    if let Some(defect) = crate::helpers::percent_encoding::percent_encoding_defect(target) {
        return Some(Defect::named(
            crate::violations::uri::percent_encoding(defect),
            format!(
                "{what} '{}': {}",
                shown_in_finding(target),
                defect.message()
            ),
        ));
    }

    // The brackets passed the alphabet because a host is written with them,
    // and the host is the only place they are. Past the authority they are
    // data, and an IRI converted to a URI percent-encodes data its component
    // does not list; inside the authority they are the host readers' below.
    // cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
    if let Some(c) = crate::helpers::uri::find_bracket_outside_authority(target) {
        return Some(Defect::named(
            &URI_BRACKET_FORBIDDEN,
            format!(
                "{what} '{}' holds {} in its path, query or fragment, where a square bracket is data: the URI syntax allows one only around an IP-literal host, so anywhere else it is percent-encoded, as '%{:02X}'",
                shown_in_finding(target),
                describe_char(c),
                c as u32
            ),
        ));
    }

    // The first `#` begins the fragment, and `fragment` lists no `#`.
    // cite(RFC 3986 § 3.5, label: fragment): "fragment    = *( pchar / "/" / "?" )"
    if crate::helpers::uri::fragment_holds_hash(target) {
        return Some(Defect::named(
            &URI_FRAGMENT_CHARACTER_FORBIDDEN,
            format!(
                "{what} '{}' holds a second '#' inside its fragment: the fragment begins at the first '#', and `fragment = *( pchar / \"/\" / \"?\" )` lists no '#', so one meant as data is percent-encoded, as '%23'",
                shown_in_finding(target)
            ),
        ));
    }

    // Only the `URI` alternative has a scheme; the helper is a no-op on a
    // `relative-ref`, which is why nothing here gates on which alternative the
    // value took. The three defects are RFC 3986 § 3.1's and the ids are the
    // production's — the same three this rule already reports of a relation
    // type, which is an absolute URI by § 3.3 and reaches them from the other
    // side of the same member.
    if let Some(defect) = crate::helpers::scheme::scheme_if_present(target) {
        return Some(Defect::named(
            scheme_name(defect),
            format!(
                "{what} '{}' has a scheme that is not one: {}",
                shown_in_finding(target),
                defect.message()
            ),
        ));
    }

    // A scheme that is one, naming no host after it. Not a grammar finding —
    // `reg-name` is `*( ... )`, so the generic syntax generates `http:///p` —
    // but each of the two schemes HTTP mints identifiers in says a sender may
    // not, and a target IRI naming no origin server is a link to nowhere. The
    // same entry `Location`, `Content-Location` and `Referer` report, from the
    // same two sentences.
    if let Some(empty) = crate::helpers::authority::http_reference_empty_host(target) {
        return Some(Defect::named(&URI_HOST_EMPTY, empty.message(what)));
    }
    if let Some(missing) = crate::helpers::authority::http_reference_authority_missing(target) {
        return Some(Defect::named(
            &crate::violations::uri::URI_AUTHORITY_MISSING,
            missing.message(what),
        ));
    }

    // `uri-host [ ":" port ]` is one question with one answer, and the shared
    // reader is where it lives: the bracket that distinguishes an IP literal,
    // the address inside it, and a port of digits. The target is a
    // `URI-Reference` by the sentence quoted above, so every component of the
    // generic syntax is RFC 3986's to judge — the alphabet check before this
    // is a floor rather than a ceiling, and passes any octet the host
    // productions could have written wherever they could have written it.
    if let Some(defect) = crate::helpers::authority::reference_host_defect(target) {
        return Some(Defect::named(
            host_and_port_defect(defect),
            format!(
                "{what} '{}' does not carry a well-formed authority: {}",
                shown_in_finding(
                    &crate::helpers::authority::reference_password_withheld(target)
                        .unwrap_or_else(|| target.to_owned())
                ),
                defect.message()
            ),
        ));
    }

    None
}

/// A target or an anchor that is an `http` or `https` reference carrying a
/// userinfo.
///
/// The reference is written in a field value, which is what § 4.2.4 forbids
/// it in, and a relative one resolves against a target URI whose scheme is
/// `http` or `https` — so a network-path reference is read too.
// cite(RFC 9110 § 4.2.4): "A sender MUST NOT generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated within a message as a target URI or field value."
fn link_userinfo_defect(what: &str, reference: &str) -> Option<Defect> {
    let userinfo = crate::helpers::authority::http_reference_userinfo(reference)?;
    Some(Defect::named(
        &URI_USERINFO_FORBIDDEN,
        userinfo.message(what),
    ))
}

/// The two readings RFC 8187 § 3.2.1 makes of a `name*` value beyond its
/// grammar, and the grammar itself.
fn ext_value_defects(param: &str, value: &str) -> Vec<Defect> {
    let mut out = Vec::new();
    // The grammar first, then what it holds, and the `Ok` arm is what
    // says so now the walk collects: a value deriving from no
    // `ext-value` named no language to read and no encoding to be
    // forbidden, so both readings are chained to the first. They
    // are not chained to each other: the tag is RFC 5646's
    // production, read by the reader `hreflang` uses below, and the
    // charset is a choice § 3.2.1 forbids, so a value can carry both.
    match crate::helpers::parameter::validate_ext_value(value) {
        Err(why) => out.push(Defect::named(
            &EXT_VALUE_MALFORMED,
            format!(
                "writes {}='{}', which does not derive from ext-value: {why}",
                param,
                shown_in_finding(value)
            ),
        )),
        Ok(()) => {
            if let Some(language) = crate::helpers::parameter::ext_value_language(value) {
                if let Err(why) = crate::helpers::language::validate_language_tag_grammar(language)
                {
                    out.push(Defect::named(
                        tag_defect(why),
                        format!(
                            "writes {}='{}', whose language '{}' {}: {}",
                            param,
                            shown_in_finding(value),
                            shown_in_finding(language),
                            why.verdict(),
                            why.message()
                        ),
                    ));
                }
            }
            if let Some(charset) = crate::helpers::parameter::ext_value_charset_reserved(value) {
                out.push(Defect::named(
                    &EXT_VALUE_CHARSET_FORBIDDEN,
                    format!(
                        "writes {}='{}', naming the character encoding '{}', which \
                         RFC 8187 §3.2.1 reserves for future use and forbids a \
                         producer to write; {}",
                        param,
                        shown_in_finding(value),
                        shown_in_finding(charset),
                        crate::helpers::parameter::reserved_charset_cost(charset)
                    ),
                ));
            }
            if let Some(escapes) = crate::helpers::parameter::ext_value_utf8_invalid(value) {
                out.push(Defect::named(
                    &EXT_VALUE_UTF8_INVALID,
                    format!(
                        "writes {}='{}', naming UTF-8, and its escapes {escapes} decode to no \
                         UTF-8 sequence; RFC 8187 §3.2.1 has a producer encode in UTF-8",
                        param,
                        shown_in_finding(value)
                    ),
                ));
            }
        }
    }
    out
}

/// Validate one `link-value`, parameter by parameter.
///
/// **The same masking the member walk carried, one level down.** The
/// `*( OWS ";" OWS link-param )` repetition is a value split into repeated
/// same-kind parts, each a thing the sender wrote on its own terms: a
/// duplicated `type` and a `media` with whitespace around its `=` are two
/// things to fix, and this returned at the first of them.
///
/// **Three early returns stay, and they are not the same shape.** A member with
/// no `<`, no `>`, or something other than `;`-delimited parameters after its
/// `>` has not written one parameter badly — it has failed to be a
/// `link-value` at all, and there is no member left to read parameters out
/// of. A target holding an octet no `URI-Reference` admits is not one of
/// them: the brackets still bound it, the parameters after it are delimited
/// as written, and a recipient reads them — Chromium parses
/// `< /images/cat.jpg>; rel=prefetch` as a prefetch. Returning there hid a
/// duplicated `rel` or an unclosed quoted-string behind a space in the
/// target, so the target's defect is reported and the walk goes on. Inside the walk the parse is the same kind of gate
/// one parameter down: a segment that does not derive from `link-param` states
/// one defect, and the checks below it want a name and a value it does not have.
///
/// The three checks after the walk are the member's own and independent of the
/// parameters': `rel`'s absence, its value's grammar, and the preload pair. The
/// last two need the first, so they are chained to it and to nothing else.
// cite(RFC 8288 § 3): "link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )"
fn validate_link_value(member: &str, is_response: bool) -> Vec<Defect> {
    let mut out = link_value_defects(member, is_response);
    // The target's userinfo is read beside the walk and not inside it: it is
    // no defect of the grammar, so none of the walk's early returns — a target
    // the alphabet refuses, a member with nothing after its `>` — may hide it,
    // and the credential is out either way.
    if let Some(target) = member
        .strip_prefix('<')
        .and_then(|rest| rest.find('>').map(|close| &rest[..close]))
    {
        out.extend(link_userinfo_defect("target", target));
    }
    out
}

/// [`validate_link_value`]'s walk, every defect of the member's grammar.
fn link_value_defects(member: &str, is_response: bool) -> Vec<Defect> {
    let Some(rest) = member.strip_prefix('<') else {
        return vec![Defect::named(
            &LINK_TARGET_DELIMITER_MISSING,
            format!(
                "'{}' does not open with the '<' the production prints before its URI-Reference",
                shown_in_finding(member)
            ),
        )];
    };

    // `<` and `>` are neither of them URI characters, so the first `>` is the
    // one that closes the target -- there is no component of a `URI-Reference`
    // it could be sitting inside.
    let Some(close) = rest.find('>') else {
        return vec![Defect::named(
            &LINK_TARGET_DELIMITER_MISSING,
            format!(
                "'{}' has no '>' closing its URI-Reference",
                shown_in_finding(member)
            ),
        )];
    };
    let (target, after) = rest.split_at(close);

    let target_defect = link_uri_reference_defect("target", target);

    // `*( OWS ";" OWS link-param )` -- the repetition opens on a `;` and there
    // is no bracket around `link-param` inside it, so every `;` owes a
    // parameter and anything else after the `>` derives from nothing. `Prefer`
    // writes `*( OWS ";" [ OWS parameter ] )` and its bare `;` is conforming
    // for exactly the bracket this production does not have.
    let after = trim_ows(&after[1..]);
    if after.is_empty() {
        return target_defect
            .into_iter()
            .chain([missing_rel(member)])
            .collect();
    }
    let Some(params_src) = after.strip_prefix(';') else {
        return target_defect.into_iter().chain([Defect::named(
            &LINK_MEMBER_MALFORMED,
            format!(
                "'{}' has '{}' after its '>', where the production admits only ';'-delimited parameters",
                shown_in_finding(member),
                shown_in_finding(after)
            ),
        )])
        .collect();
    };

    let mut out: Vec<Defect> = target_defect.into_iter().collect();
    let mut seen: Vec<String> = Vec::new();
    // Read off the segments as written rather than off the parse, because the
    // requirement it answers is an absence claim. See the `rel` block after the
    // walk for why that distinction only starts to matter once the walk keeps
    // going past a parameter it could not read.
    let mut wrote_rel = false;
    // The relation types of the **first** `rel`, which is the only one a
    // recipient reads. See the arm below for why the grammar half of the same
    // parameter is not funnelled through here.
    let mut rel_types: Option<Vec<String>> = None;
    let mut as_value: Option<String> = None;

    for segment in split_semicolons_respecting_quotes(params_src) {
        // Not the list's empty member: § 5.6.1.1's sentence is about the `#`
        // construct and its commas, and this is `*( OWS ";" OWS link-param )`
        // — a repetition RFC 8288 writes itself, with no bracket around the
        // `link-param` inside it and no sentence anywhere about a `;` that
        // carries nothing. So the missing parameter is this serialisation's
        // finding and the missing member above is the shared one.
        if segment.is_empty() {
            out.push(Defect::named(
                &LINK_PARAM_EMPTY,
                format!(
                    "'{}' has a ';' with no link-param after it",
                    shown_in_finding(member)
                ),
            ));
            continue;
        }

        // cite(RFC 8288 § 3): "link-param = token BWS [ "=" BWS ( token / quoted-string ) ]"
        // cite(RFC 8288 § 3): "Note that any link-param can be generated with values using either the token or the quoted-string syntax; therefore, recipients MUST be able to parse both forms."
        // cite(RFC 8288 § 3): "Individual link-params specify their syntax in terms of the value after any necessary unquoting"
        // cite(RFC 8288 § 1.1): "This document uses the Augmented Backus-Naur Form (ABNF) [RFC5234] notation of [RFC7230], including the #rule, and explicitly includes the following rules from it"
        //
        // The value's empty spelling is the one verdict the catalogue declines
        // — `rel=` names no `word`, and what a field means by that is the
        // field's own answer, which is why the shared mapping returns `None`
        // for it. Here it is a finding, and it is RFC 8288's: the optional
        // group makes the `=` itself optional, so a member writing one owes a
        // `word` after it.
        // A `link-param` is `token BWS [ "=" BWS ( token / quoted-string ) ]`,
        // so the name is the text before the first `=` and the production
        // admits a parameter with no `=` at all — a bare `rel` writes this
        // attribute and states no value. That makes the spelling readable
        // whether or not the value derives from anything, which is what the
        // absence claim after the walk needs.
        // cite(RFC 8288 § 3): "link-param = token BWS [ "=" BWS ( token / quoted-string ) ]"
        if trim_ows(segment.split_once('=').map_or(segment, |(name, _)| name))
            .eq_ignore_ascii_case("rel")
        {
            wrote_rel = true;
        }

        // The one gate inside the walk: a segment that does not derive from
        // `link-param` has no name and no value for the checks below to read,
        // so it states its one defect and the walk moves to the next parameter.
        let parsed = match parse_token_bws_word(segment) {
            Ok(parsed) => parsed,
            Err(defect) => {
                let message = format!(
                    "parameter '{}' does not match link-param: {}",
                    shown_in_finding(segment),
                    defect.message(segment)
                );
                // The `None` is the empty value, which the shared mapping leaves
                // to the field: here the optional group makes the `=` itself
                // optional, so a member that writes one owes a `word` after it.
                out.push(match token_bws_word_defect(&defect) {
                    Some(def) => Defect::named(def, message),
                    None => Defect::named(&LINK_PARAM_VALUE_EMPTY, message),
                });
                continue;
            }
        };

        // The `BWS` is printed in this production, so the trim above is what a
        // recipient is required to do -- and the sender is required not to have
        // written the whitespace at all. Both halves are in the same paragraph,
        // and the second one had nothing looking at it here.
        //
        // cite(RFC 9110 § 5.6.3): "A sender MUST NOT generate BWS in messages."
        // cite(RFC 9110 § 5.6.3): "A recipient MUST parse for such bad whitespace and remove it before interpreting the protocol element."
        // Not a gate: the whitespace is around the `=`, and the name and the
        // value on either side of it were read. A parameter written with BWS
        // *and* a value its own production refuses is two things to fix.
        if parsed.bws {
            out.push(Defect::named(
                &BWS_FORBIDDEN,
                format!(
                    "parameter '{}' has whitespace around its '='; the grammar admits BWS there only for historical reasons",
                    shown_in_finding(segment)
                ),
            ));
        }

        // cite(RFC 8288 § 2.2): "The names of target attributes SHOULD conform to the token rule, but SHOULD NOT include any of the characters "%", "'", or "*", for portability across serialisations and MUST be compared in a case-insensitive fashion."
        let name = parsed.name.to_ascii_lowercase();

        // Two entries for one shape, because the sentence is § 3.3's for `rel`
        // and § 3.4.1's for the other four -- and the site always knows which
        // parameter it read, so the split buys every finding a citation.
        if AT_MOST_ONCE.contains(&name.as_str()) && seen.contains(&name) {
            let def = if name == "rel" {
                &LINK_REL_DUPLICATED
            } else {
                &LINK_ATTRIBUTE_DUPLICATED
            };
            out.push(Defect::named(
                def,
                format!(
                    "writes '{}' more than once, and this serialisation admits it at most once in a link-value",
                    parsed.name
                ),
            ));
        }
        // A parameter name ending in an asterisk is this field's own way of
        // saying its value is an RFC 8187 `ext-value`, and the sentence saying
        // so is the parsing algorithm rather than any one attribute's
        // paragraph: Appendix B.3 step 7.5 decodes the value of *any* such
        // parameter, and § 3.4.2 illustrates an extension target attribute
        // defined in both forms. So `title*` is the spelling § 3.4.1 happens to
        // name and not the extent of the reading -- an `example*` owes the same
        // production. This runs before the per-attribute arms below because the
        // asterisk is part of the name they match on: `title*` is not `title`,
        // and no arm claims it.
        //
        // A valueless `example*` is not read: the optional group makes the `=`
        // optional, so the parameter states no value and there is nothing for
        // the production to refuse. `ext-value` derives the empty string once
        // its two separators are there, which is a different value from none.
        //
        // **What reaches here unquoted is narrower than `ext-value` is**, and
        // the two productions are why: a value written without quotes has
        // already been read as a `token`, so an octet outside `tchar` was
        // refused one block up as the `link-param` defect it also is. The
        // octets this reader can be the first to see in an unquoted value are
        // exactly the three `tchar` admits and `attr-char` does not — `*`, `'`
        // and `%` — and every other malformed spelling arrives inside a
        // quoted-string, which is where `#z` and `a@b` are read. Both spellings
        // are one value after unquoting, which is § 3's own sentence.
        //
        // cite(RFC 8288 § B.3): "If the last character of parameter_name is an asterisk ("*"), decode parameter_value according to [RFC8187]."
        // cite(RFC 8288 § 3.4.2): "Such target attributes MAY be defined to use the encoding in [RFC8187] (e.g., "example" and "example*")."
        // cite(RFC 8288 § 3.4.1): "The "title*" link-param can be used to encode this attribute in a different character set and/or contain language information as per [RFC8187]."
        if name.ends_with('*') {
            if let Some(value) = parsed.value.as_deref() {
                out.extend(ext_value_defects(parsed.name, value));
            }
        }

        match name.as_str() {
            // **A repeated `rel` is two things, and they answer to different
            // sentences.** § 3.3 bounds the parameter to one occurrence *and*
            // says what a recipient does with the rest — Appendix B.2 step 9
            // takes `relations_string` from the **first** tuple whose name is
            // `rel`, so a second occurrence is, in [`LINK_REL_DUPLICATED`]'s own
            // words, text nobody reads. That is the recipient's half, and the
            // preload pair below is the only thing here that depends on it, so
            // it is the first occurrence that is kept — exactly as `as` is kept.
            //
            // The *grammar* half does not narrow that way. § 2.2 forbids the
            // sender to generate any protocol element that does not match its
            // ABNF, and a second `rel` is an element the sender generated: the
            // section's own value grammar asks each occurrence for a
            // `relation-type *( 1*SP relation-type )` whether or not a parser
            // will look at it. So every occurrence is judged, which is what the
            // `type` and `hreflang` arms beside this one already do.
            //
            // **Collapsing both halves into one variable answered both
            // questions with the last occurrence**, and it was wrong in both
            // directions at once: `rel=preload; rel=next` on a response drew no
            // preload finding, because the reading had discarded the relation
            // type the recipient acts on; `rel=next; rel=preload` drew one,
            // saying a member "asks for a preload" that no conforming parser
            // sees; and `rel=Bad; rel=next` reported nothing about `Bad`, which
            // is a value RFC 8288 § 3.3's alternation refuses and its sender
            // wrote.
            //
            // A `rel` with no `=` and a `rel=""` are the same statement here:
            // the optional group makes the first derive from `link-param`, and
            // §3.3's own ABNF for the value then asks it for a `relation-type`
            // that neither of them has.
            // cite(RFC 8288 § B.2): "Let relations_string be the second item of the first tuple of link_parameters whose first item matches the string "rel" or the empty string ("") if it is not present."
            // cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
            // § 3.2 gives this parameter's value the same production the
            // target has and states the IRI conversion for it by name, so it
            // reaches the same reader. A relative anchor is the common
            // spelling and is conforming — the section sends a parser to
            // RFC 3986 § 5 to resolve it — so nothing here asks the value to
            // be absolute.
            //
            // Every occurrence is judged rather than the first, for the reason
            // the `rel` arm below states at length: § 2.2 asks the sender for a
            // value matching the ABNF whether or not a parser will read it.
            "anchor" => {
                let value = parsed.value.as_deref();
                out.extend(value.and_then(|value| link_uri_reference_defect("anchor", value)));
                out.extend(value.and_then(|value| link_userinfo_defect("anchor", value)));
            }
            "rel" => {
                let value = parsed.value.unwrap_or_default();
                let (types, defects) = validate_rel_value(&value);
                out.extend(defects);
                if rel_types.is_none() {
                    rel_types = Some(types.into_iter().map(str::to_owned).collect());
                }
            }
            // Deprecated, and its value written in `rel`'s grammar: § 3.3 prints
            // one ABNF for both, so each relation type it names is read by the
            // same reader, and every occurrence is judged as `rel`'s are.
            // cite(RFC 8288 § 3.3): "The ABNF for the rel and rev parameters' values is:"
            "rev" => {
                let written = match parsed.value.as_deref() {
                    Some(value) => format!("rev='{}'", shown_in_finding(value)),
                    None => "rev with no value".to_string(),
                };
                out.push(Defect::named(
                    &LINK_REV_OBSOLETE,
                    format!(
                        "writes {written}, a parameter RFC 8288 \u{a7}3.3 deprecates because it often \
                         confuses authors and readers: name the relationship from this link's context \
                         under rel, with a separate relation type where none says it"
                    ),
                ));
                out.extend(
                    parsed
                        .value
                        .as_deref()
                        .map(|v| relation_type_defects(v).1)
                        .unwrap_or_default(),
                );
            }
            // Kept for the preload check after the loop. The first occurrence
            // is the one judged: HTML's header extraction defers to RFC 8288's
            // own parsing algorithm, whose Appendix B.3 deduplicates only
            // `media`, `title`, `title*` and `type` — a repeated `as` survives
            // into the attribute map, and the map read the algorithm performs
            // takes the first. Repetition itself is bounded by nothing, so it
            // is not a finding.
            "as" => {
                if as_value.is_none() {
                    as_value = Some(parsed.value.unwrap_or_default());
                }
            }
            // §3.4.1 prints `Language-Tag` as the whole of this value's ABNF.
            // §1.1's second import list is where the production comes from,
            // and that list is quotable only up to its reference brackets —
            // each `[RFCxxxx]` is an anchor the extractor cuts the passage at
            // — so the sentence introducing the ABNF is the evidence here and
            // the import is named in `specifications()`. The validator is the
            // catalogue's shared conservative floor for RFC 5646 § 2.1, the
            // same reader `Content-Language`'s rule uses: subtag shape, not
            // the full grammar and not the registry, with the sentences it
            // does enforce quoted at the helper.
            //
            // A valueless `hreflang` and an `hreflang=""` both arrive as the
            // empty string and fail the way `rel=` does: the production is
            // the value's whole grammar, and there is no value. The two
            // answer to different documents once the ids are on them, and
            // that is the split rather than an inconsistency — `rel`'s
            // absence is §3.3 asking that parameter for a relation type,
            // where this one is the imported production's own reader saying
            // a tag of nothing is not a tag. Every
            // occurrence is judged, because repeating this attribute is
            // §3.4.1's own way of saying several languages are available, and
            // each repetition still owes the production.
            // cite(RFC 8288 § 3.4.1): "The ABNF for the hreflang parameter's value is:"
            "hreflang" => {
                let value = parsed.value.as_deref().unwrap_or_default();
                if let Err(why) = crate::helpers::language::validate_language_tag_grammar(value) {
                    out.push(Defect::named(
                        tag_defect(why),
                        format!(
                            "writes hreflang='{}', which {}: {}",
                            shown_in_finding(value),
                            why.verdict(),
                            why.message()
                        ),
                    ));
                }
            }
            // cite(RFC 8288 § 3.4.1): "The ABNF for the type parameter's value is:"
            "type" => {
                let value = parsed.value.as_deref().unwrap_or_default();
                if let Err(why) = type_value_defect(value) {
                    out.push(Defect::named(
                        &LINK_TYPE_MALFORMED,
                        format!(
                            "writes type='{}', which does not derive from type-name \"/\" subtype-name: {}",
                            shown_in_finding(value),
                            why
                        ),
                    ));
                }
            }
            // `media` is the one §3.4.1 value grammar this catalogue does not
            // read, and the decline is published in `description()`: §1.1
            // imports `media-query-list` from the dated 2012 CSS3 Media
            // Queries Recommendation — a grammar in CSS's formalism rather
            // than ABNF, from a document `sources.yaml` does not carry. The
            // section's one MUST about the value is unobservable here besides:
            // an unquoted ';' or ',' is this field's own delimiter, so the
            // parse that could ask the question is the parse that already cut
            // the value apart and reported the pieces.
            // cite(RFC 8288 § 3.4.1): "The ABNF for the media parameter's value is:"
            // cite(RFC 8288 § 3.4.1): "Its value MUST be quoted if it contains a semicolon (";") or comma (",")."
            "media" => {}
            _ => {}
        }
        seen.push(name);
    }

    // The member's own two, independent of the parameters' defects above and
    // chained to each other because the first is the evidence the second reads:
    // there is no preload without a `rel`. **The relation types' own grammar
    // used to be a third one here**, judged off whichever occurrence the walk
    // finished on; it is now the `rel` arm's, judged once per occurrence.
    let Some(relation_types) = rel_types else {
        // **A parameter that does not parse is not a parameter that is not
        // there.** `rel_types` is filled only by a segment the production
        // accepted, so reading its absence as the attribute's absence answered
        // `</a>; rel=n\u{e9}xt` with *"carries no 'rel' parameter"* beside the
        // finding about the value it plainly carries. Before the walk collected
        // its defects the second sentence was unreachable — the parse failure
        // ended the member — so the honesty of this branch is something
        // unmasking the walk is what put a load on.
        if !wrote_rel {
            out.push(missing_rel(member));
        }
        return out;
    };

    // Gated on the direction here rather than inside: the HTML processing model
    // that discards a `preload` with no `as` runs over a *response*'s header
    // list, and a request's `Link` is never handed to it.
    if is_response {
        out.extend(preload_defects(member, &relation_types, as_value));
    }

    out
}

/// The preload pair, which is HTML's algorithm rather than any RFC's.
///
/// Split out of [`validate_link_value`], and the split is what a repeated
/// `rel` paid for: once each occurrence's grammar is judged where it is
/// written, what is left after the walk is one document's reading of one
/// member, and it reads better with a name.
///
/// **The relation types handed here are the first `rel`'s.** § 3.3 ignores
/// occurrences after the first and Appendix B.2 step 9 reads exactly that
/// one, so this is asked about the member a recipient assembles rather than
/// about the octets the sender wrote.
fn preload_defects(
    member: &str,
    relation_types: &[String],
    as_value: Option<String>,
) -> Vec<Defect> {
    let mut out = Vec::new();
    // The fold cannot change an answer today, and that is worth saying rather
    // than leaving for a reader to trace: every relation type reaching here
    // derives from `reg-rel-type`, which admits no capital, or from
    // `ext-rel-type`, which needs a scheme -- so `PreLoad` was already reported
    // one function up, against the grammar, and never gets this far. The fold
    // is kept because the requirement is the document's and not an invariant of
    // the code above it; a `==` here would silently become case-sensitive the
    // day that alternation is loosened.
    //
    // cite(RFC 8288 § 2.1.1): "Registered relation type names MUST conform to the reg-rel-type rule (see Section 3.3) and MUST be compared character by character in a case-insensitive fashion."
    let preloads = relation_types
        .iter()
        .any(|t| t.eq_ignore_ascii_case("preload"));

    // The only published sentence pairing `preload` with `as` is a step of the
    // HTML Standard's algorithm for reading this field out of a *response*, and
    // what it does is stop -- the member never becomes a preload at all. That
    // is why this is gated on the direction and why the finding says the member
    // was discarded rather than that a requirement was broken: no RFC states
    // one, and HTML's own `must` about `as` is authoring conformance for a
    // `link` element rather than for a field.
    //
    // cite(HTML Semantics § 4.2.4.4): "To process link headers given a Document doc, a response response, and a "pre-media" or "media" phase"
    // cite(HTML Semantics § 4.2.4.4): "Apply link options from parsed header attributes to options given attribs"
    // cite(HTML Semantics § 4.2.4.4): "If attribs["as"] does not exist, then return false."
    if preloads {
        let Some(as_value) = as_value else {
            out.push(Defect::named(
                &LINK_PRELOAD_AS_MISSING,
                format!(
                    "'{}' asks for a preload with no 'as' parameter, so the HTML processing model for a response's Link headers stops before fetching anything",
                    shown_in_finding(member)
                ),
            ));
            return out;
        };

        // The value takes the same early return the absent parameter does,
        // one step later: translation refuses anything outside the six-string
        // set, the refusal is null, and null is `return false`.
        //
        // The match ignores case. The steps beside this one say *"an ASCII
        // case-insensitive match"* about `crossorigin` and `fetchpriority` in
        // as many words and this one does not, which read alone makes `Font` a
        // string the set does not hold -- and this rule used to report it so.
        // Every engine folds the value on this path, as it does for the
        // element's `as`, which is an enumerated attribute and so matched
        // ASCII case-insensitively: `as=Font` preloads a font.
        // cite(HTML Semantics § 4.2.4.4): "Let destination be the result of translating attribs["as"]."
        // cite(HTML Semantics § 4.2.4.4): "If destination is null, then return false."
        // cite(HTML Semantics § 4.2.4.4): "If attribs["crossorigin"] exists and is an ASCII case-insensitive match for one of the CORS settings attribute keywords"
        // cite(HTML Semantics § 4.2.4): "The as attribute specifies either a preload destination or a module preload destination for a preload request for the resource given by the href attribute. It is an enumerated attribute."
        if !PRELOAD_DESTINATIONS
            .iter()
            .any(|destination| as_value.eq_ignore_ascii_case(destination))
        {
            out.push(Defect::named(
                &LINK_PRELOAD_AS_INVALID,
                format!(
                    "'{}' asks for a preload whose as='{}' names no preload destination (fetch, font, image, script, style, track), so the HTML processing model for a response's Link headers stops before fetching anything",
                    shown_in_finding(member),
                    shown_in_finding(&as_value)
                ),
            ));
        }
    }

    out
}

/// The six strings a response's `Link: rel=preload` survives HTML's
/// *translate a preload destination* with.
///
/// **This is HTML's set and not Fetch's, and the difference decides
/// findings.** The header path refuses membership here before Fetch's
/// *translate a potential destination* is ever consulted, so Fetch's twenty-odd
/// `destination` values are the wrong table: `as=document` names a Fetch
/// destination and is discarded all the same. `fetch` is in the set — it
/// translates to the empty string one call later — which is why it is not the
/// odd one out it looks like.
// cite(HTML Links § 4.6.8.20): "A preload destination is "fetch", "font", "image", "script", "style", or "track"."
// cite(HTML Links § 4.6.8.20): "If destination is not a preload destination, then return null."
const PRELOAD_DESTINATIONS: &[&str] = &["fetch", "font", "image", "script", "style", "track"];

/// The `rel` requirement, written once for the two branches that reach it — a
/// member with no parameters at all, and a member whose parameters do not
/// include this one. Quoted for its first clause; the second is
/// [`AT_MOST_ONCE`]'s.
// cite(RFC 8288 § 3.3): "The relation type of a link conveyed in the Link header field is conveyed in the "rel" parameter's value."
// cite(RFC 8288 § 3.3): "The rel parameter MUST be present but MUST NOT appear more than once in a given link-value; occurrences after the first MUST be ignored by parsers."
fn missing_rel(member: &str) -> Defect {
    Defect::named(
        &LINK_REL_MISSING,
        format!(
            "'{}' carries no 'rel' parameter, and a link-value must have one",
            shown_in_finding(member)
        ),
    )
}

/// Split a `rel` value into its relation types and judge every one of them.
///
/// The separator is `1*SP` and nothing else: a `split_whitespace` here would
/// take a HTAB inside a `quoted-string` for a separator, and HTAB is `qdtext` a
/// sender wrote *inside* a relation type. Repeated spaces are one separator
/// because the quantifier says so; a leading or trailing one is not admitted at
/// all, because the production opens and closes on a `relation-type`.
// cite(RFC 8288 § 3.3): "relation-type *( 1*SP relation-type )"
// cite(RFC 8288 § 3.3): "The rel parameter can, however, contain multiple link relation types."
fn validate_rel_value(value: &str) -> (Vec<&str>, Vec<Defect>) {
    // The two verdicts on the value as a whole, and neither leaves a list to
    // walk: there are no relation types in a `rel` that states none, and a
    // value opening or closing on a space has not written one of them badly.
    if value.is_empty() {
        return (
            Vec::new(),
            vec![Defect::named(
                &LINK_REL_EMPTY,
                "writes 'rel' with no value, where §3.3 asks it for one or more relation types"
                    .into(),
            )],
        );
    }
    if value.starts_with(' ') || value.ends_with(' ') {
        return (
            Vec::new(),
            vec![Defect::named(
                &LINK_REL_MALFORMED,
                format!(
                    "writes rel='{}', which opens or closes on a space the production does not admit",
                    shown_in_finding(value)
                ),
            )],
        );
    }

    // **Each relation type is a relation the sender named on its own terms**,
    // so `rel="fo^o ba^r"` is two of them to fix. The walk used to `?` out at
    // the first, which is the same masking the members and the parameters above
    // it carried. Every message here already names the type it is about, so the
    // findings do not read as one sentence written twice.
    relation_type_defects(value)
}

/// The relation types a `1*SP`-separated value names, and the defect of each
/// that derives from neither alternative: the walk `rel` and `rev` share, since
/// § 3.3 prints one ABNF for both values.
// cite(RFC 8288 § 3.3): "The ABNF for the rel and rev parameters' values is:"
fn relation_type_defects(value: &str) -> (Vec<&str>, Vec<Defect>) {
    let types: Vec<&str> = value.split(' ').filter(|t| !t.is_empty()).collect();
    let defects = types
        .iter()
        .filter_map(|t| relation_type_defect(t).err())
        .collect();
    (types, defects)
}

/// Whether one relation type derives from either of the two alternatives.
///
/// The alternation is the whole of the check, and reading only one half of it
/// is what a `tchar` scan here was doing in both directions at once:
/// `reg-rel-type` admits *less* than a `token` (no capital, no `_`, no `!`) and
/// `ext-rel-type` admits far more, since a URI holds `:` and `/`. So a scan
/// against `tchar` passed `Next` — which is neither — and reported
/// `http://example.net/foo`, which §3.5 prints as an example of a conforming
/// field.
///
/// The URI half is tested by its scheme rather than parsed: §3.3 requires an
/// extension relation type to be an *absolute* URI, and a scheme is the one
/// component `relation-type`'s other alternative can never have, since
/// `reg-rel-type` admits no `:`.
// cite(RFC 8288 § 3.3): "relation-type  = reg-rel-type / ext-rel-type"
// cite(RFC 8288 § 3.3): "reg-rel-type   = LOALPHA *( LOALPHA / DIGIT / "." / "-" )"
// cite(RFC 8288 § 3.3): "ext-rel-type   = URI ; Section 3 of [RFC3986]"
// cite(RFC 8288 § 3.3): "Note that extension relation types are REQUIRED to be absolute URIs in Link header fields and MUST be quoted when they contain characters not allowed in tokens"
// cite(RFC 8288 § 2.1.2): "When extension relation types are compared, they MUST be compared as strings (after converting to URIs if serialised in a different format) in a case-insensitive fashion, character by character."
fn relation_type_defect(t: &str) -> Result<(), Defect> {
    if is_reg_rel_type(t) {
        return Ok(());
    }

    // A scheme is delimited by the first `:`, and only when nothing before it
    // opens another component. `reg-rel-type` has none of those characters
    // either, so reaching here without a scheme means the value derives from
    // neither alternative.
    // cite(RFC 3986 § 3.1): "scheme      = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )"
    let first_component = &t[..t.find(['/', '?', '#']).unwrap_or(t.len())];

    // **The `:` is what commits the value to one half of the alternation, and
    // that is what decides whether a borrowed id is true of it.** With no
    // colon there is nothing to say the sender meant a URI at all — `Next` is
    // a value deriving from neither production, which is `relation-type`'s own
    // verdict and no component's — so that arm names nothing. Once a colon is
    // written the value can only have been meant as an `ext-rel-type`, and
    // every octet of it is RFC 3986's to judge: the scheme's spelling here,
    // the URI's alphabet below.
    let scheme_defect = match first_component.find(':') {
        Some(colon) => validate_scheme_name(&t[..colon])
            .err()
            .map(|defect| Defect::named(scheme_name(defect), defect.message())),
        None => Some(Defect::named(
            &LINK_RELATION_TYPE_MALFORMED,
            format!(
                "it has no scheme{}",
                reg_rel_type_slip(t).unwrap_or_default()
            ),
        )),
    };

    if let Some(defect) = scheme_defect {
        return Err(defect.in_context(|why| {
            format!(
                "names the relation type '{}', which is not a reg-rel-type (a lowercase letter, then lowercase letters, digits, '.' and '-') and is not an absolute URI either: {}",
                shown_in_finding(t),
                why
            )
        }));
    }

    if let Some(c) = find_non_uri_char(t) {
        return Err(Defect::named(
            &URI_CHARACTER_FORBIDDEN,
            format!(
                "names the extension relation type '{}', which holds {} and so is not a URI",
                shown_in_finding(t),
                describe_char(c)
            ),
        ));
    }

    // cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
    if let Some(c) = crate::helpers::uri::find_bracket_outside_authority(t) {
        return Err(Defect::named(
            &URI_BRACKET_FORBIDDEN,
            format!(
                "names the extension relation type '{}', which holds {} past its host, where the URI syntax has no place for a square bracket, and so is not a URI",
                shown_in_finding(t),
                describe_char(c)
            ),
        ));
    }

    if crate::helpers::uri::fragment_holds_hash(t) {
        return Err(Defect::named(
            &URI_FRAGMENT_CHARACTER_FORBIDDEN,
            format!(
                "names the extension relation type '{}', whose fragment holds a second '#', which `fragment` does not list, and so is not a URI",
                shown_in_finding(t)
            ),
        ));
    }

    Ok(())
}

/// The registered-shaped name a relation type deriving from neither
/// alternative is one slip from, as a clause for the finding: single quotes
/// around it (`rel='canonical'`, where an apostrophe is a `tchar` and so part
/// of the token a recipient reads), or capitals (`Next`).
fn reg_rel_type_slip(t: &str) -> Option<String> {
    let unquoted = t
        .strip_prefix('\'')
        .and_then(|u| u.strip_suffix('\''))
        .filter(|u| is_reg_rel_type(u));
    if let Some(u) = unquoted {
        return Some(format!(
            ", and it is '{}' with single quotes around it, which this field does not quote with: \
             a recipient reads the quotes as part of the name, so write rel={} or rel=\"{}\"",
            shown_in_finding(u),
            shown_in_finding(u),
            shown_in_finding(u)
        ));
    }
    let lower = t.to_ascii_lowercase();
    is_reg_rel_type(&lower).then(|| {
        format!(
            ", and written in lowercase, '{}', it is one",
            shown_in_finding(&lower)
        )
    })
}

/// `reg-rel-type = LOALPHA *( LOALPHA / DIGIT / "." / "-" )`.
///
/// `LOALPHA` is imported from RFC 7230's notation by §1.1 and is `%x61-7A` —
/// lowercase only. That is narrower than `token` and it is the point of the
/// production: §2.1.1 makes registered names conform to this rule, and the
/// case-insensitive comparison it requires alongside is about *reading* a name,
/// not about what a sender may write.
// cite(RFC 8288 § 3.3): "reg-rel-type   = LOALPHA *( LOALPHA / DIGIT / "." / "-" )"
fn is_reg_rel_type(t: &str) -> bool {
    let mut chars = t.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
}

/// Whether a `type` attribute's value derives from `type-name "/" subtype-name`.
///
/// The production is the whole of §3.4.1's ABNF for this value, so it ends at
/// the subtype-name: there is no `parameters` group here, and a `;` after the
/// subtype is an octet `restricted-name-chars` does not admit rather than the
/// start of a `charset`. That is why the reader is not
/// [`crate::helpers::media_type::parse_media_type`] — that function implements
/// RFC 9110 § 8.3.1's `media-type`, whose halves are `token` and whose tail
/// admits parameters, and both answers are wrong here: `restricted-name` is
/// narrower than `token` (it opens on a letter or digit, so `*/*` derives from
/// nothing), and this value has no parameters to admit.
// cite(RFC 6838 § 4.2): "type-name = restricted-name subtype-name = restricted-name"
fn type_value_defect(value: &str) -> Result<(), String> {
    let Some((type_name, subtype_name)) = value.split_once('/') else {
        return Err("it has no '/' between a type-name and a subtype-name".into());
    };
    restricted_name_defect(type_name, "type-name")?;
    restricted_name_defect(subtype_name, "subtype-name")?;
    Ok(())
}

/// `restricted-name = restricted-name-first *126restricted-name-chars`.
///
/// First transcription of this production in the tree, and it stays private
/// until a second caller arrives asking the same question. The two rules that
/// read RFC 6838 § 4.2 before this one deliberately measured `token` instead —
/// subtype *spelling* was a neighbour's question there, and the neighbour's
/// grammar really is `token` — where here the spelling is the whole question,
/// because §3.4.1 names this document's production and not RFC 9110's.
///
/// The `.` and `+` alternatives are quoted with the trailing comments the
/// document prints on them; what the comments assign those characters — facet
/// names, structured-syntax suffixes — is the neighbouring suffix rule's
/// question, not this one's, so they are admitted here and read nowhere.
// cite(RFC 6838 § 4.2): "Type and subtype names MUST conform to the following ABNF:"
// cite(RFC 6838 § 4.2): "restricted-name = restricted-name-first *126restricted-name-chars restricted-name-first  = ALPHA / DIGIT"
// cite(RFC 6838 § 4.2): "restricted-name-chars = ALPHA / DIGIT / "!" / "#" / "$" / "&" / "-" / "^" / "_""
// cite(RFC 6838 § 4.2): "restricted-name-chars =/ "." ; Characters before first dot always ; specify a facet name"
// cite(RFC 6838 § 4.2): "restricted-name-chars =/ "+" ; Characters after last plus always ; specify a structured syntax suffix"
fn restricted_name_defect(name: &str, half: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(format!("its {half} is empty"));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(format!(
            "its {half} opens on {}, where restricted-name-first admits a letter or digit",
            describe_char(first)
        ));
    }
    if let Some(c) = chars.find(|&c| {
        !(c.is_ascii_alphanumeric()
            || matches!(c, '!' | '#' | '$' | '&' | '-' | '^' | '_' | '.' | '+'))
    }) {
        return Err(format!(
            "its {half} holds {}, which restricted-name-chars does not admit",
            describe_char(c)
        ));
    }
    // `restricted-name-first *126restricted-name-chars` closes at 127. Byte
    // length is character length by this line: everything the two checks
    // above admit is ASCII.
    if name.len() > 127 {
        return Err(format!(
            "its {half} is {} characters long, where the production admits at most 127",
            name.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// A target holding an octet no `URI-Reference` admits is still bounded by
    /// its brackets, and the parameters after it are read: a space in the
    /// target used to hide a second `rel`, an unclosed quoted-string and an
    /// empty parameter. The three structural failures still end the member.
    #[rstest::rstest]
    #[case("</a b>; rel=prefetch; rel=x", &["uri_character_forbidden", "link_rel_duplicated"])]
    #[case("</a b>; title=\"x", &[
            "uri_character_forbidden",
            "quoted_string_delimiter_missing",
            "link_rel_missing"
        ])]
    #[case("</a b>;; rel=prefetch", &["uri_character_forbidden", "link_param_empty"])]
    #[case("</a%zz>; rel=prefetch; rel=x", &["percent_encoding_malformed", "link_rel_duplicated"])]
    #[case("</a b>", &["uri_character_forbidden", "link_rel_missing"])]
    #[case("</a b> x", &["uri_character_forbidden", "link_member_malformed"])]
    #[case("</a b; rel=x", &["link_target_delimiter_missing"])]
    fn a_target_defect_does_not_end_the_member(#[case] value: &str, #[case] ids: &[&str]) {
        let found: Vec<&str> = validate_link(value, true)
            .iter()
            .map(|d| d.def.id)
            .collect();
        assert_eq!(found, ids, "{value}");
    }

    /// Fixtures are octets rather than `&str` throughout, because two of the
    /// grammars this rule reads disagree about the octets above %x7E: `qdtext`
    /// admits `obs-text` and `token` and `URI-Reference` do not, and
    /// `HeaderValue::from_str` cannot express one at all. A `&str` fixture
    /// would have been unable to state either half of that.
    fn cfg() -> crate::config::Config {
        crate::test_helpers::make_test_config_with_enabled_rules(&["link_header_valid"])
    }

    fn run_all(tx: &crate::http_transaction::HttpTransaction) -> Vec<crate::lint::Violation> {
        crate::test_helpers::run_rule_all(
            &LinkHeaderValid,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg(),
        )
    }

    /// The cases below are values stating one defect, and this says so rather
    /// than taking the first of however many were reported: `run_rule` would
    /// hide a second finding, which is the thing this reader was fixed for.
    fn run(tx: &crate::http_transaction::HttpTransaction) -> Option<String> {
        let mut found = run_all(tx);
        assert!(
            found.len() <= 1,
            "this fixture is for values stating one defect; got {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        found.pop().map(|v| v.message)
    }

    fn judge_response(status: u16, value: &[u8]) -> Option<String> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("Link", value)]);
        run(&tx)
    }

    fn judge_request(value: &[u8]) -> Option<String> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_octet_pairs(&[("Link", value)]);
        run(&tx)
    }

    #[rstest]
    // The grammar, member by member.
    #[case(b"<https://example.com/>; rel=next")]
    // The authority's conforming half, and it is the direction the reader can
    // fail in silently: an IPv6 literal beside a port is what it takes apart, a
    // `file:` URI names no origin server and no sentence asks it to, and a
    // target with no authority at all must reach the reader and come back with
    // nothing rather than being skipped before it.
    #[case(b"<https://[2001:db8::1]:8443/p>; rel=next")]
    #[case(b"<https://example.test:8443/p>; rel=next")]
    #[case(b"<file:///etc/hosts>; rel=next")]
    // A relative reference has no scheme to be wrong about, and the helper is a
    // no-op on one; a `urn:` names no authority at all. Both must reach the
    // readings above and come back with nothing.
    #[case(b"</p%20q>; rel=next")]
    #[case(b"<urn:isbn:0451450523>; rel=next")]
    // A relative anchor is the common spelling and § 3.2 sends a parser to
    // RFC 3986 § 5 to resolve it, so it must reach every reading above and come
    // back with nothing; a bare `anchor` states no value to read at all.
    #[case(b"</p>; rel=next; anchor=\"#foo\"")]
    #[case(b"</p>; rel=next; anchor=\"/q\"")]
    #[case(b"</p>; rel=next; anchor=\"https://e.test/q\"")]
    #[case(b"<>; rel=next")]
    #[case(b"<https://example.com/>; rel=\"next\"; title=\"Home\"")]
    #[case(b"<https://example.com/>; rel=next; title=\"a;b\"")]
    // RFC 8288 § 3.5's own examples, run as the document prints them.
    #[case(b"</>; rel=\"http://example.net/foo\"")]
    #[case(b"<http://example.org/>; rel=\"start http://example.net/relation/other\"")]
    #[case(b"<http://example.com/TheBook/chapter2>; rel=\"previous\"; title=\"previous chapter\"")]
    #[case(b"</terms>; rel=\"copyright\"; anchor=\"#foo\"")]
    #[case(b"</TheBook/chapter2>; rel=\"previous\"; title*=UTF-8'de'letztes%20Kapitel, </TheBook/chapter4>; rel=\"next\"; title*=UTF-8'de'n%c3%a4chstes%20Kapitel")]
    #[case(b"<https://example.org/>; rel=\"start\", <https://example.org/index>; rel=\"index\"")]
    // The optional group: a link-param may carry no value at all.
    #[case(b"<https://example.com/>; rel=next; nofollow")]
    // A comma is data inside the target and inside a quoted-string.
    #[case(b"</a,b>; rel=next")]
    #[case(b"<https://example.com/>; rel=next; title=\"a,,b\"")]
    // `#` has no minimum, so an empty field value declares no link.
    #[case(b"")]
    // Repeating hreflang is what § 3.4.1 says several languages look like.
    #[case(b"<https://example.com/>; rel=alternate; hreflang=en; hreflang=de")]
    // The two § 3.4.1 value grammars measured here, in both spellings of the
    // word: a token and a quoted-string are the same value after unquoting.
    #[case(b"<https://example.com/de>; rel=alternate; hreflang=de; type=\"text/html\"")]
    #[case(b"<https://example.com/>; rel=alternate; hreflang=\"zh-Hant\"")]
    // `.` and `+` are restricted-name-chars; what they mean is the suffix
    // rule's question, not this one's.
    #[case(b"<https://example.com/>; rel=alternate; type=\"application/vnd.api+json\"")]
    // `fetch` is a preload destination (it translates to the empty string one
    // call later), and `track` is the set's least-travelled member.
    #[case(b"<https://example.com/data.json>; rel=preload; as=fetch")]
    #[case(b"<https://example.com/cap.vtt>; rel=preload; as=track")]
    // A repeated `as` is judged on its first entry only: RFC 8288's parser
    // deduplicates only the four bounded attributes, and HTML's map read
    // takes the first.
    #[case(b"<https://example.com/a.css>; rel=preload; as=style; as=nonsense")]
    // Every engine folds the value, as it does the element's enumerated `as`.
    #[case(b"</f.woff2>; rel=preload; as=Font; crossorigin")]
    #[case(b"</a.css>; rel=preload; as=STYLE")]
    // %xE9 inside a quoted-string is `qdtext`, and reading the field through
    // `to_str` used to report the whole message for it.
    #[case(b"<https://example.com/>; rel=next; title=\"caf\xe9\"")]
    // The asterisk reading's own conforming half: `ext-value` derives the
    // empty `value-chars` once its two separators are there, and a parameter
    // with no `=` states no value for the production to refuse.
    #[case(b"<https://example.com/>; rel=next; title*=UTF-8''")]
    #[case(b"<https://example.com/>; rel=next; example*")]
    // The fold § 3.2.1 requires: `utf-8` is `UTF-8` and neither is reported.
    #[case(b"<https://example.com/>; rel=next; title*=utf-8''x")]
    #[case(b"<https://example.com/>; rel=next; title*=UTF-8'de-CH-1996'x")]
    #[case(b"<https://example.com/>; rel=next; title*=UTF-8''%F0%9F%98%80")]
    fn conforming_values_draw_nothing(#[case] value: &[u8]) {
        assert_eq!(
            judge_response(200, value),
            None,
            "value: {}",
            String::from_utf8_lossy(value)
        );
    }

    /// Exact messages, not substrings: a finding here is assembled in three
    /// functions — the side, the member index, and the clause — and a test
    /// asserting only that a violation exists cannot see the prefix and the
    /// verb phrase disagree. One case per branch that emits.
    #[rstest]
    #[case(
        b"https://example/; rel=next",
        "member 1 'https://example/; rel=next' does not open with the '<' the production prints before its URI-Reference"
    )]
    #[case(
        b"<https://example/; rel=next",
        "member 1 '<https://example/; rel=next' has no '>' closing its URI-Reference"
    )]
    #[case(
        b"</a\xe9>; rel=next",
        "member 1 target '/a\u{e9}' holds 0xE9, which no URI-Reference admits"
    )]
    #[case(
        b"</a> junk; rel=next",
        "member 1 '</a> junk; rel=next' has 'junk; rel=next' after its '>', where the production admits only ';'-delimited parameters"
    )]
    #[case(
        b"</a>; rel=next;",
        "member 1 '</a>; rel=next;' has a ';' with no link-param after it"
    )]
    #[case(
        b"</a>; bad@=1; rel=next",
        "member 1 parameter 'bad@=1' does not match link-param: token contains '@'"
    )]
    #[case(
        b"</a>; rel = next",
        "member 1 parameter 'rel = next' has whitespace around its '='; the grammar admits BWS there only for historical reasons"
    )]
    #[case(
        b"</a>; rel=next; rel=prev",
        "member 1 writes 'rel' more than once, and this serialisation admits it at most once in a link-value"
    )]
    #[case(
        b"</a>; rel=next; title=a; title=b",
        "member 1 writes 'title' more than once, and this serialisation admits it at most once in a link-value"
    )]
    #[case(
        b"</a>",
        "member 1 '</a>' carries no 'rel' parameter, and a link-value must have one"
    )]
    #[case(
        b"</a>; title=\"Home\"",
        "member 1 '</a>; title=\"Home\"' carries no 'rel' parameter, and a link-value must have one"
    )]
    #[case(
        b"</a>; rel",
        "member 1 writes 'rel' with no value, where \u{a7}3.3 asks it for one or more relation types"
    )]
    #[case(
        b"</a>; rel=\" next\"",
        "member 1 writes rel=' next', which opens or closes on a space the production does not admit"
    )]
    #[case(
        b"</a>; rel=Next",
        "member 1 names the relation type 'Next', which is not a reg-rel-type (a lowercase letter, then lowercase letters, digits, '.' and '-') and is not an absolute URI either: it has no scheme, and written in lowercase, 'next', it is one"
    )]
    // An apostrophe is a `tchar`, so the quotes are part of the token read.
    #[case(
        b"</a>; rel='canonical'",
        "member 1 names the relation type ''canonical'', which is not a reg-rel-type (a lowercase letter, then lowercase letters, digits, '.' and '-') and is not an absolute URI either: it has no scheme, and it is 'canonical' with single quotes around it, which this field does not quote with: a recipient reads the quotes as part of the name, so write rel=canonical or rel=\"canonical\""
    )]
    #[case(
        b"</a>; rel=\"9x:/b\"",
        "member 1 names the relation type '9x:/b', which is not a reg-rel-type (a lowercase letter, then lowercase letters, digits, '.' and '-') and is not an absolute URI either: scheme '9x' must begin with a letter"
    )]
    // A URI holds no SP, so `1*SP` cuts this into two relation types and the
    // first of them is a conforming absolute URI. The finding is the second.
    #[case(
        b"</a>; rel=\"http://a b/\"",
        "member 1 names the relation type 'b/', which is not a reg-rel-type (a lowercase letter, then lowercase letters, digits, '.' and '-') and is not an absolute URI either: it has no scheme"
    )]
    #[case(
        b"</a>; rel=next, ,</b>; rel=prev",
        "member 2 is empty, and the list construct admits no empty element"
    )]
    #[case(
        b"</a>; rel=alternate; hreflang=en_US",
        "member 1 writes hreflang='en_US', which does not derive from Language-Tag: invalid character '_' in language tag"
    )]
    // RFC 5646's own invalid example: the ABNF derives it, and § 2.2.5
    // forbids the repeat, so the sentence says which of the two failed.
    #[case(
        b"</a>; rel=alternate; hreflang=de-DE-1901-1901",
        "member 1 writes hreflang='de-DE-1901-1901', which derives from Language-Tag and is not a valid tag: variant subtag '1901' is written twice, and a tag may use each variant once"
    )]
    // A valueless hreflang reaches the validator as the empty string, the way
    // `rel` with no `=` does: the production is the value's whole grammar.
    #[case(
        b"</a>; rel=alternate; hreflang",
        "member 1 writes hreflang='', which does not derive from Language-Tag: empty language tag"
    )]
    #[case(
        b"</a>; rel=alternate; type=text",
        "member 1 writes type='text', which does not derive from type-name \"/\" subtype-name: it has no '/' between a type-name and a subtype-name"
    )]
    // `restricted-name-first` admits no asterisk, so the range every Accept
    // rule tolerates derives from nothing here.
    #[case(
        b"</a>; rel=alternate; type=\"*/*\"",
        "member 1 writes type='*/*', which does not derive from type-name \"/\" subtype-name: its type-name opens on '*', where restricted-name-first admits a letter or digit"
    )]
    // § 3.4.1's ABNF for the value ends at the subtype-name: there is no
    // parameters group, so the `;` is an inadmissible octet, not a charset.
    #[case(
        b"</a>; rel=alternate; type=\"text/html;charset=utf-8\"",
        "member 1 writes type='text/html;charset=utf-8', which does not derive from type-name \"/\" subtype-name: its subtype-name holds ';', which restricted-name-chars does not admit"
    )]
    #[case(
        b"</a>; rel=alternate; type=\"text/\"",
        "member 1 writes type='text/', which does not derive from type-name \"/\" subtype-name: its subtype-name is empty"
    )]
    // `document` is a Fetch destination and not a preload destination — the
    // header path refuses membership before Fetch's table is consulted.
    #[case(
        b"</a>; rel=preload; as=document",
        "member 1 '</a>; rel=preload; as=document' asks for a preload whose as='document' names no preload destination (fetch, font, image, script, style, track), so the HTML processing model for a response's Link headers stops before fetching anything"
    )]
    // A valueless `as` and an `as=""` both translate the empty string, which
    // is not in the set.
    #[case(
        b"</a>; rel=preload; as",
        "member 1 '</a>; rel=preload; as' asks for a preload whose as='' names no preload destination (fetch, font, image, script, style, track), so the HTML processing model for a response's Link headers stops before fetching anything"
    )]
    // First entry wins, so the conforming second cannot rescue the first.
    #[case(
        b"</a>; rel=preload; as=nonsense; as=style",
        "member 1 '</a>; rel=preload; as=nonsense; as=style' asks for a preload whose as='nonsense' names no preload destination (fetch, font, image, script, style, track), so the HTML processing model for a response's Link headers stops before fetching anything"
    )]
    fn every_branch_states_its_own_finding(#[case] value: &[u8], #[case] expected: &str) {
        assert_eq!(
            judge_response(200, value),
            Some(format!("Response Link header: {expected}"))
        );
    }

    /// The two branches whose message comes back out of a shared helper, kept
    /// apart from the table above because what they pin is the helper's wording
    /// reaching this rule's prefix intact.
    #[rstest]
    #[case(b"</a>; rel=", "nothing after the \"=\", where the grammar has a word")]
    #[case(b"</a>; rel=n\xe9xt", "value contains 0xE9")]
    // The DQUOTE the value opens with is shown as the sender wrote it. This
    // case used to demand the opposite, on the reading that an unescaped quote
    // "reads as the message quoting something" — but the message delimits the
    // value with an apostrophe, so there is nothing for a quote to close, and
    // what escaping it cost was the point of showing the value at all: an
    // operator greps the response for `title="unterminated` and a message
    // spelling it `title=\"unterminated` sends them after a string no response
    // holds. The octet a finding must not paste in raw is one that corrupts the
    // sentence — a control octet — and the DQUOTE is not one of those.
    #[case(
        b"</a>; rel=next; title=\"unterminated",
        "Quoted-string not properly quoted: '\"unterminated'"
    )]
    fn link_param_defects_carry_the_shared_parsers_reason(
        #[case] value: &[u8],
        #[case] reason: &str,
    ) {
        let msg = judge_response(200, value).expect("reported");
        assert!(
            msg.contains("does not match link-param:") && msg.ends_with(reason),
            "{msg}"
        );
    }

    /// Every production a `link-value` is assembled from, answering with the
    /// id it answers with everywhere else: the list's empty member, the
    /// `token` a parameter name is and the `word` after its `=`, the `BWS`
    /// between them, RFC 3986's alphabet and scheme, and RFC 5646's tag inside
    /// an `hreflang`. The rows ending in `None` are the serialisation's own
    /// statements about how the parts go together, and HTML's about what it
    /// does with the result.
    ///
    /// `quoted_string_control_character_forbidden` is declared and absent
    /// here, because a `HeaderValue` carries no control octet but HTAB and
    /// HTAB is `qdtext`: the transport refuses the value before this rule
    /// reads it, and the id is declared so that a day when the transport does
    /// not — a capture replayed from octets, a version that admits them — the
    /// finding is already named.
    #[rstest]
    #[case(b"</a>; rel=next, ,</b>; rel=prev", "list_member_empty")]
    #[case(b"</a>; =1; rel=next", "token_empty")]
    #[case(b"</a>; bad@=1; rel=next", "token_character_forbidden")]
    #[case(b"</a>; ba d=1; rel=next", "token_whitespace_or_control_forbidden")]
    #[case(b"</a>; rel=n\xe9xt", "token_character_forbidden")]
    #[case(
        b"</a>; rel=next; title=\"unterminated",
        "quoted_string_delimiter_missing"
    )]
    #[case(
        b"</a>; rel=next; title=\"a\"b\"",
        "quoted_string_quote_escape_missing"
    )]
    // The final DQUOTE is escaped by the backslash before it, so the title
    // never closes — `\"` is a valid `quoted-pair`, and the missing delimiter
    // is the finding rather than a dangling escape.
    #[case(b"</a>; rel=next; title=\"a\\\"", "quoted_string_delimiter_missing")]
    #[case(b"</a>; rel = next", "bws_forbidden")]
    #[case(b"</a\xe9>; rel=next", "uri_character_forbidden")]
    #[case(b"</a>; rel=\"http://a\xe9/b\"", "uri_character_forbidden")]
    // A square bracket is a URI character, and the host is its one place: past
    // the authority it is data in the target, the anchor and a relation type.
    #[case(b"</a[b]>; rel=next", "uri_bracket_forbidden")]
    #[case(b"<https://example.com/x?f[x]=1>; rel=next", "uri_bracket_forbidden")]
    #[case(b"</x>; rel=next; anchor=\"/a]b\"", "uri_bracket_forbidden")]
    #[case(b"</a>; rel=\"http://example.com/rel/a[b]\"", "uri_bracket_forbidden")]
    // The first `#` begins the fragment, which lists no `#` of its own.
    #[case(
        b"<https://e.example/a#x#y>; rel=next",
        "uri_fragment_character_forbidden"
    )]
    #[case(b"</x>; rel=next; anchor=\"#a#b\"", "uri_fragment_character_forbidden")]
    #[case(
        b"</a>; rel=\"http://example.com/rel#a#b\"",
        "uri_fragment_character_forbidden"
    )]
    #[case(b"</a>; rel=\":/b\"", "uri_scheme_empty")]
    #[case(b"</a>; rel=\"9x:/b\"", "uri_scheme_leading_letter_missing")]
    #[case(b"</a>; rel=\"h*p:/b\"", "uri_scheme_character_forbidden")]
    #[case(b"</a>; rel=alternate; hreflang", "language_tag_empty")]
    #[case(
        b"</a>; rel=alternate; hreflang=\"en US\"",
        "language_tag_whitespace_or_control_forbidden"
    )]
    #[case(
        b"</a>; rel=alternate; hreflang=en_US",
        "language_tag_character_forbidden"
    )]
    #[case(
        b"</a>; rel=alternate; hreflang=en-",
        "language_tag_edge_hyphen_forbidden"
    )]
    #[case(
        b"</a>; rel=alternate; hreflang=1en",
        "language_tag_leading_letter_missing"
    )]
    #[case(b"</a>; rel=alternate; hreflang=en--US", "language_tag_subtag_empty")]
    #[case(
        b"</a>; rel=alternate; hreflang=englishlanguage",
        "language_tag_subtag_length_invalid"
    )]
    // The serialisation's own half: a target with no brackets, content after
    // the one that closed, a `;` owing a parameter, `rel` absent, empty,
    // repeated, or naming a value neither of §3.3's alternatives generates —
    // and the two findings HTML states about a preload.
    #[case(b"https://example/; rel=next", "link_target_delimiter_missing")]
    #[case(b"</a; rel=next", "link_target_delimiter_missing")]
    #[case(b"</a> junk; rel=next", "link_member_malformed")]
    #[case(b"</a>; rel=next;", "link_param_empty")]
    #[case(b"</a>; title=\"Home\"", "link_rel_missing")]
    #[case(b"</a>", "link_rel_missing")]
    #[case(b"</a>; rel=", "link_param_value_empty")]
    #[case(b"</a>; rel=next; rel=prev", "link_rel_duplicated")]
    #[case(b"</a>; rel=next; title=a; title=b", "link_attribute_duplicated")]
    #[case(b"</a>; rel=Next", "link_relation_type_malformed")]
    #[case(b"</a>; rel=\"\"", "link_rel_empty")]
    #[case(b"</a>; rel", "link_rel_empty")]
    #[case(b"</a>; rel=\" next\"", "link_rel_malformed")]
    #[case(b"</a>; rel=alternate; type=text", "link_type_malformed")]
    #[case(b"</a>; rel=preload", "link_preload_as_missing")]
    #[case(b"</a>; rel=preload; as=document", "link_preload_as_invalid")]
    // The asterisk reading: the two spellings `Content-Disposition` already
    // refuses, and an extension attribute to say the reading is Appendix B.3's
    // rather than `title*`'s.
    //
    // The unquoted row's `*` is deliberate. An `ext-value` written without
    // quotes has to get past `link-param`'s own `token` first, so the octets
    // this reader can be the first to refuse are the ones `token` admits and
    // `attr-char` does not — `*`, `'` and `%` — and everything else arrives
    // quoted. `example*="UTF-8''a@b"` is the same defect in the form that
    // reaches here whatever the octet, which is why both spellings are rows.
    #[case(b"</a>; rel=next; title*=UTF-8''%zz", "ext_value_malformed")]
    #[case(b"</a>; rel=next; title*=UTF-8x", "ext_value_malformed")]
    #[case(b"</a>; rel=next; example*=UTF-8''a*b", "ext_value_malformed")]
    #[case(b"</a>; rel=next; example*=\"UTF-8''a@b\"", "ext_value_malformed")]
    // Well formed and still forbidden: `mime-charset` derives `iso-8859-1`, so
    // the grammar's entry would be untrue of this value and the producer's is
    // the one owed. The order of the two reads is what says so.
    #[case(
        b"</a>; rel=next; title*=iso-8859-1'en'%A3%20rates",
        "ext_value_charset_forbidden"
    )]
    // The language between the two quotes, read by the reader `hreflang`
    // uses; quoted and unquoted reach it alike.
    #[case(
        b"</a>; rel=next; title*=UTF-8'en-'x",
        "language_tag_edge_hyphen_forbidden"
    )]
    #[case(
        b"</a>; rel=next; example*=\"UTF-8'e n'x\"",
        "language_tag_whitespace_or_control_forbidden"
    )]
    #[case(
        b"</a>; rel=next; title*=\"UTF-8'\xe9n'x\"",
        "language_tag_character_forbidden"
    )]
    #[case(b"</a>; rel=next; title*=UTF-8''%C0%AF", "ext_value_utf8_invalid")]
    // The target's own authority, which is `uri-host [ ":" port ]` and is the
    // production this field borrowed last. The empty host is the one row here
    // that is not a grammar finding: the generic syntax generates it and the
    // two schemes refuse it, which is why its id is the reference's rather
    // than this field's.
    #[case(b"<http://[::1/p>; rel=next", "uri_host_closing_bracket_missing")]
    #[case(
        b"<http://[not:an:addr:!]/p>; rel=next",
        "uri_host_ip_literal_malformed"
    )]
    #[case(b"<http://ex[ample.test/p>; rel=next", "uri_host_bracket_forbidden")]
    #[case(
        b"<http://example.test:80a/p>; rel=next",
        "uri_port_character_forbidden"
    )]
    #[case(b"<http:///p>; rel=next", "uri_host_empty")]
    #[case(b"<///p>; rel=next", "uri_host_empty")]
    // The target's other two borrowed productions. The scheme's three ids are
    // the ones this rule already reports of a relation type, reached from the
    // other side of the same member.
    #[case(b"<http://example.test/%zz>; rel=next", "percent_encoding_malformed")]
    #[case(
        b"<http://example.test/%2>; rel=next",
        "percent_encoding_digits_missing"
    )]
    #[case(
        b"<ht_tp://example.test/p>; rel=next",
        "uri_scheme_character_forbidden"
    )]
    #[case(
        b"<1http://example.test/p>; rel=next",
        "uri_scheme_leading_letter_missing"
    )]
    #[case(b"<://example.test/p>; rel=next", "uri_scheme_empty")]
    // § 3.2 gives the `anchor` the target's production, so it reaches the same
    // reader and each finding names which of the two values it is about — the
    // noun is an argument, and a shared reader that dropped it would say
    // "target" of an anchor.
    #[case(
        b"</p>; rel=next; anchor=\"http://[::1/p\"",
        "uri_host_closing_bracket_missing"
    )]
    #[case(
        b"</p>; rel=next; anchor=\"http://e.test/%zz\"",
        "percent_encoding_malformed"
    )]
    #[case(
        b"</p>; rel=next; anchor=\"ht_tp://e.test/p\"",
        "uri_scheme_character_forbidden"
    )]
    #[case(b"</p>; rel=next; anchor=\"http:///p\"", "uri_host_empty")]
    #[case(b"</p>; rel=next; anchor=\"///p\"", "uri_host_empty")]
    fn a_link_value_borrows_every_production_it_is_made_of(#[case] value: &[u8], #[case] id: &str) {
        let headers = crate::test_helpers::make_headers_from_octet_pairs(&[("Link", value)]);
        let mut found = judge(&headers, "Response", true);
        assert!(
            found.len() <= 1,
            "this fixture is for values stating one defect; got {:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
        let defect = found.pop().expect("a finding");
        assert_eq!(
            defect.def.id,
            id,
            "value: {}",
            String::from_utf8_lossy(value)
        );
    }

    /// A fragment's `#` written as data, and a fragment holding `/` and `?`,
    /// are what the production lists.
    #[rstest]
    #[case(b"<https://e.example/a#x%23y>; rel=next")]
    #[case(b"<https://e.example/a?q=1#x/y?z>; rel=next")]
    #[case(b"</x>; rel=next; anchor=\"#a\"")]
    fn a_fragment_without_a_second_number_sign_is_silent(#[case] value: &[u8]) {
        let headers = crate::test_helpers::make_headers_from_octet_pairs(&[("Link", value)]);
        let found = judge(&headers, "Response", true);
        assert!(
            found.is_empty(),
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    /// § 4.2.4 reaches a target and an `anchor` alike, both being references
    /// written in a field value. The userinfo is read beside the member's walk,
    /// so a member the walk stops at still reports it, and an `@` outside the
    /// authority or under another scheme is nothing.
    #[rstest]
    #[case::target(
        b"<https://u:pw@cdn.example.test/b.css>; rel=preload; as=style",
        &["uri_userinfo_forbidden"]
    )]
    #[case::network_path_target(b"<//u@cdn.example.test/b.css>; rel=preload; as=style", &["uri_userinfo_forbidden"])]
    #[case::anchor(b"</p>; rel=next; anchor=\"https://u@example.test/\"", &["uri_userinfo_forbidden"])]
    #[case::beside_a_missing_rel(b"<https://u@example.test/>", &["link_rel_missing", "uri_userinfo_forbidden"])]
    #[case::beside_a_host_defect(b"<https://u@[::1/p>; rel=next", &["uri_host_closing_bracket_missing", "uri_userinfo_forbidden"])]
    #[case::other_scheme(b"<ftp://u@example.test/f>; rel=alternate", &[])]
    #[case::at_in_path(b"</~u@x>; rel=next", &[])]
    fn a_userinfo_in_a_target_or_anchor_is_reported(#[case] value: &[u8], #[case] ids: &[&str]) {
        let headers = crate::test_helpers::make_headers_from_octet_pairs(&[("Link", value)]);
        let mut found: Vec<&str> = judge(&headers, "Response", true)
            .iter()
            .map(|d| d.def.id)
            .collect();
        found.sort_unstable();
        assert_eq!(found, ids, "value: {}", String::from_utf8_lossy(value));
    }

    /// The finding this field's own document does not state, and the only one
    /// here with a direction. HTML's algorithm reads a *response*'s header
    /// list, so the same member in a request is not reported.
    #[test]
    fn preload_without_as_is_a_response_finding_only() {
        let value = b"<https://example.com/script.js>; rel=preload";
        let msg = judge_response(103, value).expect("a response preload with no as is reported");
        assert_eq!(
            msg,
            "Response Link header: member 1 '<https://example.com/script.js>; rel=preload' asks \
             for a preload with no 'as' parameter, so the HTML processing model for a response's \
             Link headers stops before fetching anything"
        );

        assert_eq!(judge_request(value), None);

        // The value finding is gated the same way: HTML's algorithm reads a
        // response's header list, so a request's non-destination `as` is not
        // reported either.
        assert_eq!(
            judge_request(b"<https://example.com/x>; rel=preload; as=document"),
            None
        );

        // The same member with `as` is clean, and the status is not the gate:
        // a 200 carrying the field is read exactly as the 103 is.
        assert_eq!(
            judge_response(
                103,
                b"<https://example.com/script.js>; rel=preload; as=script"
            ),
            None
        );
        assert!(judge_response(200, b"<https://a/>; rel=preload").is_some());

        // § 2.1.1 folds case when comparing a registered relation type, so the
        // keyword is recognised however it was written — and the spelling that
        // derives from neither production is a different finding.
        assert!(judge_response(200, b"<https://a/>; rel=preload; as=script").is_none());
        let msg =
            judge_response(200, b"<https://a/>; rel=\"PreLoad\"; as=script").expect("reported");
        assert!(msg.contains("is not a reg-rel-type"), "{msg}");
    }

    /// A request's `Link` reaches the grammar at all. The gate this replaces
    /// was a comment claiming the field is meaningful only on a response, and
    /// every finding here drew nothing from any of the 184 while it stood.
    #[test]
    fn a_requests_link_is_read() {
        assert_eq!(
            judge_request(b"<https://example.com/t>; rel=\"type\""),
            None
        );
        let msg = judge_request(b"https://example.com/t; rel=\"type\"").expect("reported");
        assert!(msg.starts_with("Request Link header:"), "{msg}");
    }

    /// The field lines of one section are one list, and a defect in the second
    /// line is a defect of the field.
    #[test]
    fn repeated_field_lines_are_one_list() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[
                ("Link", b"<https://ok/>; rel=next"),
                ("Link", b"<https://bad/>; rel=Next"),
            ]);
        let msg = run(&tx).expect("reported");
        assert!(msg.contains("member 2"), "{msg}");
    }

    /// A `Link` naming three targets, two of them wrong, is answered about both
    /// — and each finding says which member it is about, so the operator can
    /// tell how many links they have to fix and which.
    #[test]
    fn every_defective_member_of_a_link_is_answered_about() {
        let found = judge(
            &crate::test_helpers::make_headers_from_octet_pairs(&[(
                "Link",
                b"</a>; rel=next; rel=prev, </b>; rel=next, </c>; rel = next",
            )]),
            "Response",
            true,
        );
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec!["link_rel_duplicated", "bws_forbidden"],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
        assert!(
            found[0]
                .message
                .starts_with("Response Link header: member 1 "),
            "{}",
            found[0].message
        );
        assert!(
            found[1]
                .message
                .starts_with("Response Link header: member 3 "),
            "{}",
            found[1].message
        );
    }

    /// The `*( OWS ";" OWS link-param )` repetition is a list too: a member
    /// writing a duplicated `type` and a `media` with whitespace around its `=`
    /// has two things to fix, and each is reported.
    #[test]
    fn every_defective_parameter_of_a_link_value_is_answered_about() {
        let found = judge(
            &crate::test_helpers::make_headers_from_octet_pairs(&[(
                "Link",
                b"</a>; rel=next; type=\"text/plain\"; type=\"text/html\"; media = screen",
            )]),
            "Response",
            true,
        );
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec!["link_attribute_duplicated", "bws_forbidden"],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    /// A repeated `rel` is read by its **first** occurrence and judged by all
    /// of them, and those are two different sentences of § 3.3.
    ///
    /// Appendix B.2 step 9 takes the relation types from the first tuple named
    /// `rel`, so that is the one the preload pair asks about — a member is a
    /// preload if its first `rel` says so, whatever a later one says. § 2.2
    /// binds the sender to the ABNF for every element it generated, so each
    /// occurrence still owes `relation-type *( 1*SP relation-type )`.
    ///
    /// Reading one variable for both answered both with the *last* occurrence,
    /// which is neither: the first two cases are the false negative and the
    /// false positive that came in one pair, and the third is a value the
    /// alternation refuses going unreported for standing before a well-formed
    /// sibling.
    #[rstest]
    // The recipient reads `preload`, so the absent `as` is the finding.
    #[case(
        b"</a>; rel=preload; rel=next",
        vec!["link_rel_duplicated", "link_preload_as_missing"]
    )]
    // The recipient reads `next`, so nothing here asks for a preload.
    #[case(
        b"</a>; rel=next; rel=preload",
        vec!["link_rel_duplicated"]
    )]
    // `Bad` is neither a reg-rel-type nor an absolute URI, whichever side of
    // the well-formed occurrence the sender wrote it on.
    #[case(
        b"</a>; rel=Bad; rel=next",
        vec!["link_relation_type_malformed", "link_rel_duplicated"]
    )]
    #[case(
        b"</a>; rel=next; rel=Bad",
        vec!["link_rel_duplicated", "link_relation_type_malformed"]
    )]
    // Three occurrences are two repetitions and two malformed relation types.
    #[case(
        b"</a>; rel=next; rel=Bad; rel=Worse",
        vec![
            "link_rel_duplicated",
            "link_relation_type_malformed",
            "link_rel_duplicated",
            "link_relation_type_malformed"
        ]
    )]
    // The first occurrence's `as` is present and names a destination, so the
    // repetition is the whole of it.
    #[case(
        b"</a>; rel=preload; as=style; rel=next",
        vec!["link_rel_duplicated"]
    )]
    // Each occurrence's own value grammar, not just its relation types: an
    // empty second `rel` states no relation type either.
    #[case(
        b"</a>; rel=next; rel=\"\"",
        vec!["link_rel_duplicated", "link_rel_empty"]
    )]
    fn a_repeated_rel_is_read_first_and_judged_throughout(
        #[case] value: &[u8],
        #[case] want: Vec<&str>,
    ) {
        let found = judge(
            &crate::test_helpers::make_headers_from_octet_pairs(&[("Link", value)]),
            "Response",
            true,
        );
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            want,
            "value {}: {:?}",
            String::from_utf8_lossy(value),
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    /// A parameter that does not parse is not a parameter that is not there.
    /// `rel` whose value the production refuses is answered about the value and
    /// not also told it is absent -- and a member that really writes no `rel`
    /// beside an unreadable parameter still is.
    #[rstest]
    #[case(
        b"</a>; rel=n\xe9xt",
        vec!["token_character_forbidden"]
    )]
    #[case(
        b"</a>; rel = next; rel=prev",
        vec!["bws_forbidden", "link_rel_duplicated"]
    )]
    #[case(
        b"</a>; anchor=n\xe9xt",
        vec!["token_character_forbidden", "link_rel_missing"]
    )]
    fn an_unreadable_rel_is_not_an_absent_one(#[case] value: &[u8], #[case] want: Vec<&str>) {
        let found = judge(
            &crate::test_helpers::make_headers_from_octet_pairs(&[("Link", value)]),
            "Response",
            true,
        );
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            want,
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    /// `rev` is deprecated and its value keeps `rel`'s grammar: each draws its
    /// own finding, and the member's `rel` is judged as before.
    #[rstest]
    #[case(b"<https://example.com/2>; rel=next; rev=prev", vec!["link_rev_obsolete"])]
    #[case(
        b"<https://example.com/2>; rel=next; rev=Bad",
        vec!["link_rev_obsolete", "link_relation_type_malformed"]
    )]
    #[case(b"<https://example.com/2>; rel=next", vec![])]
    fn a_rev_parameter_is_deprecated_and_read_for_its_grammar(
        #[case] value: &[u8],
        #[case] want: Vec<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers.insert(
            "link",
            hyper::header::HeaderValue::from_bytes(value).unwrap(),
        );
        let found = crate::test_helpers::run_rule_all(
            &LinkHeaderValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["link_header_valid"]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_ref()).collect();
        assert_eq!(ids, want, "{found:?}");
        if let Some(v) = found.first() {
            assert!(
                v.message.ends_with(
                    "a parameter RFC 8288 \u{a7}3.3 deprecates because it often confuses authors \
                     and readers: name the relationship from this link's context under rel, with a \
                     separate relation type where none says it"
                ),
                "{}",
                v.message
            );
        }
    }

    /// `rel` carries `relation-type *( 1*SP relation-type )`, so a member
    /// naming three relations, two of them malformed, has two to fix -- and
    /// each message names the type it is about.
    #[test]
    fn every_defective_relation_type_is_answered_about() {
        let found = judge(
            &crate::test_helpers::make_headers_from_octet_pairs(&[(
                "Link",
                b"</a>; rel=\"next Fo.o https://ok/r ba^r\"",
            )]),
            "Response",
            true,
        );
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec![
                "link_relation_type_malformed",
                "link_relation_type_malformed"
            ],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
        assert!(found[0].message.contains("'Fo.o'"), "{}", found[0].message);
        assert!(found[1].message.contains("'ba^r'"), "{}", found[1].message);
    }

    /// A relation type the production refuses is not `preload`, so the pair
    /// that check reads is still answerable beside it.
    #[test]
    fn a_bad_relation_type_does_not_hide_the_preload_pair() {
        let found = judge(
            &crate::test_helpers::make_headers_from_octet_pairs(&[(
                "Link",
                b"</a>; rel=\"preload Fo.o\"",
            )]),
            "Response",
            true,
        );
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec!["link_relation_type_malformed", "link_preload_as_missing"],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    /// The emptiness is the list's and not a member's, so a value written with
    /// three gaps states it once — while the members' own defects beside it are
    /// still counted per member.
    #[test]
    fn a_link_written_with_gaps_states_its_emptiness_once() {
        let found = judge(
            &crate::test_helpers::make_headers_from_octet_pairs(&[(
                "Link",
                b"</a>; rel=next, , , </b>; rel=next; rel=prev",
            )]),
            "Response",
            true,
        );
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec!["list_member_empty", "link_rel_duplicated"],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    /// The `>` and the DQUOTE do not nest, and a comma inside either is data.
    /// Asserted on the splitter directly: a message naming "member 2" is what
    /// the member count would otherwise be inferred from, and the whole point
    /// of these cases is that there is no member 2.
    #[test]
    fn members_are_cut_outside_brackets_and_quotes() {
        assert_eq!(
            split_link_values("</a,b>; rel=next"),
            vec!["</a,b>; rel=next"]
        );
        assert_eq!(
            split_link_values("</a>; title=\"x,y\", </b>"),
            vec!["</a>; title=\"x,y\"", " </b>"]
        );
        assert_eq!(split_link_values("</a>, </b>"), vec!["</a>", " </b>"]);
        // A DQUOTE inside the brackets is the finding, not a quote: letting it
        // flip parity would swallow every later member into one.
        assert_eq!(split_link_values("</a\">, </b>"), vec!["</a\">", " </b>"]);
    }

    /// A `<` inside an open target is the next member opening: no
    /// `URI-Reference` admits one. The member before it ends at its last comma
    /// outside a DQUOTE pair, so a quoted comma in its parameters stays data;
    /// with no comma at all there is no boundary to recover.
    #[rstest]
    #[case("</a; rel=next, </b>; rel=prev", &["</a; rel=next", " </b>; rel=prev"])]
    #[case("</a; title=\"x, y\", </b>", &["</a; title=\"x, y\"", " </b>"])]
    #[case("</a; rel=next </b>; rel=prev", &["</a; rel=next </b>; rel=prev"])]
    #[case("</a,b>; rel=next, </c>", &["</a,b>; rel=next", " </c>"])]
    fn an_open_target_ends_where_the_next_member_opens(
        #[case] value: &str,
        #[case] expected: &[&str],
    ) {
        assert_eq!(split_link_values(value), expected);
    }

    /// The finding that follows: the first member is missing its `>`, at the
    /// entry's level, and the second member is judged on its own.
    #[test]
    fn a_missing_close_before_the_next_member_is_the_missing_close() {
        let found = judge(
            &crate::test_helpers::make_headers_from_octet_pairs(&[(
                "Link",
                b"<https://cdn.example/a.css; rel=preload; as=style, <https://cdn.example/b.js>; as=script",
            )]),
            "Response",
            true,
        );
        let ids: Vec<&str> = found.iter().map(|d| d.def.id).collect();
        assert_eq!(
            ids,
            vec!["link_target_delimiter_missing", "link_rel_missing"],
            "{:?}",
            found.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    /// `reg-rel-type` is narrower than `token` and `ext-rel-type` is wider, so
    /// the alternation is not a character-class scan in either direction.
    #[rstest]
    #[case("next", true)]
    #[case("edit-media", true)]
    #[case("version.history", true)]
    #[case("a1", true)]
    #[case("Next", false)]
    #[case("a_b", false)]
    #[case("1a", false)]
    #[case("", false)]
    fn reg_rel_type_is_lowercase_only(#[case] t: &str, #[case] expected: bool) {
        assert_eq!(is_reg_rel_type(t), expected, "{t}");
    }

    /// `restricted-name-first *126restricted-name-chars` — the bound is 127,
    /// counted per half, and the first character is held to the narrower rule.
    #[test]
    fn restricted_name_closes_at_127_characters() {
        let ok = "a".repeat(127);
        assert!(type_value_defect(&format!("{ok}/{ok}")).is_ok());

        let long = "a".repeat(128);
        let err = type_value_defect(&format!("{long}/html")).unwrap_err();
        assert_eq!(
            err,
            "its type-name is 128 characters long, where the production admits at most 127"
        );

        // The first character answers to `restricted-name-first`, so a digit
        // conforms where a hyphen does not — even though both are
        // `restricted-name-chars`.
        assert!(type_value_defect("3gpp/vnd.x").is_ok());
        assert_eq!(
            type_value_defect("-a/b").unwrap_err(),
            "its type-name opens on '-', where restricted-name-first admits a letter or digit"
        );
        assert_eq!(
            type_value_defect("a/").unwrap_err(),
            "its subtype-name is empty"
        );
    }

    #[test]
    fn no_link_header_draws_nothing() {
        let tx = crate::test_helpers::make_test_transaction();
        assert!(run(&tx).is_none());
    }

    #[test]
    fn needs_no_response() {
        assert!(!LinkHeaderValid.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "link_header_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
