// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::cookie::find_invalid_cookie_octet;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cookie::{
    COOKIE_ATTRIBUTE_DUPLICATED, COOKIE_ATTRIBUTE_EMPTY, COOKIE_ATTRIBUTE_OBSOLETE,
    COOKIE_ATTRIBUTE_SEPARATOR_SPACE_MISSING, COOKIE_ATTRIBUTE_WHITESPACE_FORBIDDEN,
    COOKIE_DOMAIN_CONFLICTING, COOKIE_EXPIRES_DATE_MALFORMED, COOKIE_EXPIRES_EMPTY,
    COOKIE_EXPIRES_MALFORMED, COOKIE_EXPIRES_MISSING, COOKIE_EXPIRES_ZONE_IGNORED,
    COOKIE_FLAG_VALUE_FORBIDDEN, COOKIE_MAX_AGE_MALFORMED, COOKIE_MAX_AGE_MISSING,
    COOKIE_MAX_AGE_NUMERAL_MALFORMED, COOKIE_NAME_CHARACTER_FORBIDDEN, COOKIE_NAME_DUPLICATED,
    COOKIE_NAME_EMPTY, COOKIE_PAIR_EQUALS_MISSING, COOKIE_PAIR_MISSING,
    COOKIE_PARTITIONED_CONFLICTING, COOKIE_PREFIX_CONFLICTING, COOKIE_SAME_SITE_INVALID,
    COOKIE_SAME_SITE_MISSING, COOKIE_SECURE_CONFLICTING, COOKIE_SECURE_MISSING,
    COOKIE_VALUE_CHARACTER_FORBIDDEN, RFC_6265_1, RFC_6265_4_1_1, RFC_6265_5_1_1, RFC_6265_5_2,
    RFC_6265_5_2_2, RFC_6265_5_2_3, SET_COOKIE_EMPTY,
};
use crate::violations::cookie::{
    DRAFT_CUTLER_HTTPBIS_PARTITIONED_COOKIES_01, DRAFT_IETF_HTTPBIS_RFC6265BIS,
};
use crate::violations::http_date::{
    the_day_it_falls_on, HTTP_DATE_DAY_NAME_CONFLICTING, RFC_5322_3_3, RFC_9110_5_6_7,
};
use crate::violations::token::RFC_9110_5_6_2;
use crate::violations::ViolationDef;

pub struct CookieAttributeConsistent;

/// What this rule reports that another reading already named.
///
/// Four imports, each for a different reason. `sane-cookie-date` is RFC
/// 6265's name for the timestamp RFC 9110 § 5.6.7 writes, so a weekday its own
/// date does not fall on is the one a `Date` or a `Last-Modified` names, drawn
/// from the same subject: RFC 5322 § 3.3's MUST is about what the date means,
/// not a grammar § 4.1.1 weakened. The rest of what an `Expires` can be is
/// this field's own, because § 4.1.1 writes `sane-cookie-date` under its
/// SHOULD NOT and § 5.1.1 reads past the grammar: a value it reads anyway, a
/// value it cannot read, and an `=` with nothing after it. `cookie-pair`'s own failures — no `=` at all, an empty
/// `cookie-name`, a name outside `tchar`, and a `cookie-value` octet outside
/// `cookie-octet` — are `cookie_pair_valid`'s ids too, reused rather than
/// redeclared: the production is one grammar shared by both directions the
/// cookie travels, and an operator tunes either shape once. The name is a
/// `token` by import, but it does not report `token`'s ids: those state the
/// MUST NOT RFC 9110 § 2.2 gives a production whose document says nothing
/// else, and § 4.1.1 says something else — a SHOULD NOT over its whole
/// grammar.
///
/// **`Path` and `Domain` are not read for their values here.** This rule used
/// to ask the two attributes a coarser question than `cookie_path_valid` and
/// `cookie_domain_valid` ask — present, empty, the first character, a space —
/// and answered with the ids those rules answer with, so `Path` written bare
/// or `Domain=exa mple.com` was one defect stated twice. Each of those rules
/// reads its attribute in full and keeps it; what this rule asks of `Domain`
/// is whether it includes the host that set the cookie.
///
/// What is left in the rule's own words is the shape of the field line and the
/// attributes nothing else reads — `SameSite`, `Max-Age`, the two flags, and
/// the five things that make a cookie disappear: a `SameSite=None` with no
/// `Secure`, a `Partitioned` with no `Secure`, a name prefix its attributes do not meet, a `Secure` cookie set
/// over a connection that is not secure, and a `Domain` that does not include
/// the host that set it — § 4.1.1's two
/// repetitions: an attribute name a line writes twice, and a cookie-name a
/// response sets on two lines — and the two attributes RFC 2109 defined and
/// RFC 6265 left out.
static DECLARED: &[&ViolationDef] = &[
    &crate::violations::cookie::COOKIE_EXTENSION_NON_ASCII_CHARACTER_FORBIDDEN,
    &HTTP_DATE_DAY_NAME_CONFLICTING,
    &SET_COOKIE_EMPTY,
    &COOKIE_PAIR_MISSING,
    &COOKIE_PAIR_EQUALS_MISSING,
    &COOKIE_VALUE_CHARACTER_FORBIDDEN,
    &COOKIE_FLAG_VALUE_FORBIDDEN,
    &COOKIE_ATTRIBUTE_DUPLICATED,
    &COOKIE_ATTRIBUTE_SEPARATOR_SPACE_MISSING,
    &COOKIE_ATTRIBUTE_WHITESPACE_FORBIDDEN,
    &COOKIE_ATTRIBUTE_EMPTY,
    &COOKIE_ATTRIBUTE_OBSOLETE,
    &COOKIE_NAME_DUPLICATED,
    &COOKIE_SECURE_MISSING,
    &COOKIE_PREFIX_CONFLICTING,
    &COOKIE_PARTITIONED_CONFLICTING,
    &COOKIE_SECURE_CONFLICTING,
    &COOKIE_DOMAIN_CONFLICTING,
    &crate::violations::cookie::COOKIE_DOMAIN_INVALID,
    &crate::violations::cookie::COOKIE_PAIR_INVALID,
    &crate::violations::cookie::COOKIE_ATTRIBUTE_IGNORED,
    &COOKIE_SAME_SITE_MISSING,
    &COOKIE_SAME_SITE_INVALID,
    &COOKIE_MAX_AGE_MISSING,
    &COOKIE_MAX_AGE_MALFORMED,
    &COOKIE_MAX_AGE_NUMERAL_MALFORMED,
    &COOKIE_EXPIRES_MISSING,
    &COOKIE_EXPIRES_MALFORMED,
    &COOKIE_EXPIRES_DATE_MALFORMED,
    &COOKIE_EXPIRES_ZONE_IGNORED,
    &COOKIE_EXPIRES_EMPTY,
    &COOKIE_NAME_EMPTY,
    &COOKIE_NAME_CHARACTER_FORBIDDEN,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const MDN_SET_COOKIE: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Set-Cookie",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie",
    note: "SameSite cookies (SameSite=None should be Secure) — browser compatibility guidance on `SameSite` usage",
};

impl CookieAttributeConsistent {
    /// What is wrong with one `Set-Cookie` field line.
    ///
    /// The line is a cookie-pair and then attributes, and those are two
    /// different grammars: the pair is judged here, each attribute by
    /// [`Self::attribute_defect`], and the one question that needs both — a
    /// `SameSite=None` cookie that is not `Secure` — after the walk.
    ///
    /// **The pair is one production and answers once; the attributes are a
    /// repetition and answer one apiece.** `cookie-av *( ";" SP cookie-av )`
    /// puts each attribute beside the others rather than inside them, so a
    /// cookie whose `Expires` names no instant and whose `Max-Age` holds no
    /// integer is two edits in two places, and a walk that stopped at the
    /// first of them named one of the two. Which is not what the pair's own
    /// reading is: there a name that is not a `token` and a value carrying a
    /// forbidden octet are two readings of one `cookie-pair`, taken left to
    /// right, and the second reads text the first has already condemned.
    ///
    /// **That paragraph was true of this function's documentation and false of
    /// its code.** The pair's reading `return`ed, so answering once meant
    /// answering for the whole *line*: a cookie whose pair did not derive had
    /// every attribute beside it judged by nothing. `Set-Cookie: a={"k":"1"};
    /// Expires=Sun, 30-Aug-2026 02:23:34 GMT` is one an origin sends — the
    /// DQUOTE and the comma are outside `cookie-octet`, and the hyphenated
    /// date behind them was never read. The pair's answer is now one finding
    /// among the line's rather than instead of them, which is what "two
    /// different grammars" was always supposed to mean.
    fn set_cookie_defects(
        &self,
        line: &str,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // A line with nothing on it names no cookie, so no reading below has
        // a cookie to be about: not the pair's, whose entry argues for a
        // cookie its server believed it set, and no attribute's.
        if line.trim_matches([' ', '\t']).is_empty() {
            return vec![ctx.report(&SET_COOKIE_EMPTY)];
        }
        let (pair, attributes) = crate::helpers::cookie::split_set_cookie(line);
        // Which cookie every sentence below is about. A response sets many,
        // and until each finding said which one it was for, two of them read
        // as one repeated. The name is empty exactly where the line wrote no
        // `=` to put one before, and `about_cookie` then leaves the sentence
        // alone rather than naming a cookie called nothing.
        let cookie = crate::helpers::cookie::set_cookie_name(line);
        let about = |sentence: &str| crate::helpers::cookie::about_cookie(cookie, sentence);

        // The pair answers once and the attributes answer one apiece, and this
        // is where that stops being only a sentence in the doc above. The pair
        // reading used to `return` from here, so its one finding was the whole
        // LINE's answer and every `cookie-av` after it went unread — a cookie
        // whose value carries a comma had its `Expires`, its `Max-Age` and its
        // `SameSite` judged by nothing, on real traffic.
        let mut out = Vec::new();
        out.extend(self.cookie_pair_defect(pair, cookie, ctx));

        // A `Max-Age` § 5.2.2 reads sets the expiry whatever `Expires` says,
        // so what an `Expires` value costs is asked with it in view.
        // cite(RFC 6265 § 5.3): "with an attribute-name of "Expires" (and does not contain an attribute with an attribute-name of "Max-Age"):"
        let max_age_decides = crate::helpers::cookie::split_set_cookie(line).1.any(|a| {
            a.is("Max-Age")
                && a.value
                    .and_then(crate::helpers::cookie::max_age_seconds)
                    .is_some()
        });

        let mut secure_present = false;
        let mut same_site: Option<String> = None;
        // Every attribute as written, under its folded name, so a name the
        // line gives twice is seen whatever case each occurrence is spelled in.
        let mut written: Vec<(String, Vec<String>)> = Vec::new();
        for attribute in attributes {
            // An `Expires` is a cookie date, read by § 5.1.1, whose two-digit year
            // is fixed and not § 5.6.7's window: every date reader below takes it.
            out.extend(crate::http_date::as_cookie_date(|| {
                self.attribute_defect(&attribute, cookie, max_age_decides, ctx)
            }));
            // cite(draft-ietf-httpbis-rfc6265bis § 5.6): "If the attribute-value is longer than 1024 octets, ignore the cookie-av string and return to Step 1 of this algorithm."
            if let Some(value) = attribute
                .value
                .filter(|v| crate::helpers::cookie::attribute_value_too_long(v))
            {
                out.push(ctx.report_with(
                    &crate::violations::cookie::COOKIE_ATTRIBUTE_IGNORED,
                    about(&format!(
                        "Set-Cookie writes '{}' with a value of {} octets, and a user agent \
                         ignores an attribute whose value runs past 1024, so the cookie is \
                         stored as if the attribute were not on the line",
                        crate::helpers::shown::shown_in_finding(attribute.name),
                        value.chars().count()
                    )),
                ));
            }
            if !attribute.name.is_empty() {
                let folded = attribute.name.to_ascii_lowercase();
                let as_written = match attribute.value {
                    Some(value) => format!("{}={value}", attribute.name),
                    None => attribute.name.to_string(),
                };
                match written.iter_mut().find(|(name, _)| *name == folded) {
                    Some((_, occurrences)) => occurrences.push(as_written),
                    None => written.push((folded, vec![as_written])),
                }
            }
            // What the sender asked for, whether or not the asking was well
            // formed. A `SameSite` whose value no algorithm recognises is
            // still a `SameSite` the sender wrote, and the pairing below is
            // about which attributes are on the line rather than about
            // whether each derives — reading it off a walk that no longer
            // stops means an attribute past a defective one is seen at all.
            if attribute.is("secure") {
                secure_present = true;
            } else if attribute.is("samesite") {
                same_site = attribute.value.map(|v| v.to_ascii_lowercase());
            }
        }

        // `SameSite=None` without `Secure` is not a cookie with a weaker policy — it is
        // a cookie the user agent throws away. That is why this is a violation and not
        // a suggestion.
        // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the cookie's "same-site-flag" is "None", abort this algorithm and ignore the cookie entirely unless the cookie's secure-only-flag is true."
        if same_site.as_deref() == Some("none") && !secure_present {
            out.push(ctx.report_with(
                &COOKIE_SECURE_MISSING,
                about("Set-Cookie sets 'SameSite=None' without 'Secure', and a user agent ignores such a cookie entirely, so the line sets nothing: add Secure, or drop SameSite=None"),
            ));
        }

        out.extend(
            Self::separator_space_missing(line)
                .map(|m| ctx.report_with(&COOKIE_ATTRIBUTE_SEPARATOR_SPACE_MISSING, about(&m))),
        );
        out.extend(
            Self::whitespace_beside_attributes(line)
                .map(|m| ctx.report_with(&COOKIE_ATTRIBUTE_WHITESPACE_FORBIDDEN, about(&m))),
        );
        out.extend(
            Self::empty_attributes(line)
                .map(|m| ctx.report_with(&COOKIE_ATTRIBUTE_EMPTY, about(&m))),
        );

        // One finding per name written more than once, quoting each
        // occurrence: whether they agree is what the operator needs to know,
        // and a user agent reads only one of them.
        // cite(RFC 6265 § 4.1.1): "To maximize compatibility with user agents, servers SHOULD NOT produce two attributes with the same name in the same set-cookie-string."
        // cite(RFC 6265 § 5.3): "set the cookie's path to attribute-value of the last attribute in the cookie-attribute-list with an attribute-name of "Path"."
        for (_, occurrences) in written.iter().filter(|(_, o)| o.len() > 1) {
            let quoted = occurrences
                .iter()
                .map(|o| format!("'{o}'"))
                .collect::<Vec<_>>()
                .join(", ");
            out.push(ctx.report_with(
                &COOKIE_ATTRIBUTE_DUPLICATED,
                about(&format!(
                    "Set-Cookie writes one attribute {} times: {quoted}; a user agent takes a repeated attribute's value from the last of them, so the earlier ones have no effect",
                    occurrences.len()
                )),
            ));
        }
        out
    }

    /// The sentence for a line whose attributes follow their `;` without the
    /// `SP` § 4.1.1 prints there, naming each one, or `None`.
    ///
    /// Read off the segments as written, because the splitter every other
    /// question here asks trims them the way § 5.2 has a user agent do, and
    /// the space is exactly what that trim removes. An empty segment is
    /// skipped: a `;` at the end of the line or before another `;` is an empty
    /// `cookie-av`, which a space would not repair, and
    /// [`Self::empty_attributes`]'s.
    // cite(RFC 6265 § 4.1.1): "set-cookie-string = cookie-pair *( ";" SP cookie-av )"
    fn separator_space_missing(line: &str) -> Option<String> {
        let mut total = 0;
        let mut unspaced = Vec::new();
        for segment in crate::helpers::cookie::set_cookie_segments_as_written(line) {
            if crate::helpers::headers::trim_ows(segment).is_empty() {
                continue;
            }
            total += 1;
            if !segment.starts_with(' ') {
                // Only the trailing whitespace goes, so a tab standing where
                // the space belongs is shown rather than trimmed away.
                let written = segment.trim_end_matches([' ', '\t']);
                unspaced.push(format!(
                    "'{}'",
                    crate::helpers::shown::shown_in_finding(written)
                ));
            }
        }
        (!unspaced.is_empty()).then(|| {
            format!(
                "Set-Cookie writes {} of its {total} attributes with no space after the ';' before it: {}; RFC 6265 § 4.1.1 separates each with '; '",
                unspaced.len(),
                unspaced.join(", ")
            )
        })
    }

    /// The sentence for a line with a `;` that no attribute follows, naming
    /// each one, or `None`.
    ///
    /// Read off the parts as written, for the reason
    /// [`Self::separator_space_missing`] is: the splitter every other question
    /// asks drops what is empty. A part with nothing in it at all is the
    /// empty `cookie-av`; one holding only whitespace derives as an
    /// `extension-av`, and is not this. Each `;` is named by the part before
    /// it, so `a=b;;` is one following `a=b` and one at the end of the line.
    // cite(RFC 6265 § 4.1.1): "set-cookie-string = cookie-pair *( ";" SP cookie-av )"
    fn empty_attributes(line: &str) -> Option<String> {
        // The parts of the field value, which is the line without the `OWS`
        // around it: a `;` that ends the value ends it whatever padding the
        // line carries after it.
        // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace"
        let value = crate::helpers::headers::trim_ows(line);
        let parts: Vec<&str> = crate::helpers::cookie::set_cookie_parts_as_written(value).collect();
        let last = parts.len() - 1;
        let places: Vec<String> = (1..parts.len())
            .filter(|&i| parts[i].is_empty())
            .map(|i| {
                if i == last {
                    "at the end of the line".to_string()
                } else {
                    match crate::helpers::headers::trim_ows(parts[i - 1]) {
                        "" => "following another ';'".to_string(),
                        before => format!(
                            "following '{}'",
                            crate::helpers::shown::shown_in_finding(before)
                        ),
                    }
                }
            })
            .collect();
        match places.as_slice() {
            [] => None,
            [place] => Some(format!(
                "Set-Cookie writes a ';' with no attribute after it, {place}; RFC 6265 § 4.1.1 follows every ';' with a cookie-av, and a user agent ignores one with nothing in it"
            )),
            _ => Some(format!(
                "Set-Cookie writes {} ';' with no attribute after them: one {}; RFC 6265 § 4.1.1 follows every ';' with a cookie-av, and a user agent ignores one with nothing in it",
                places.len(),
                places.join(", one ")
            )),
        }
    }

    /// The sentence for a line carrying whitespace § 4.1.1's grammar does not
    /// print beside an attribute, naming each place, or `None`.
    ///
    /// Read off the segments as written, for the reason
    /// [`Self::separator_space_missing`] is. Which whitespace a segment may
    /// carry at its edges is its production's: none for the `cookie-pair` and
    /// the attributes of a fixed form, and an `SP` for a `Path` value and an
    /// attribute nothing names, which are any `CHAR` but the CTLs. A tab is a
    /// CTL and is no production's. The line's own trailing whitespace is the
    /// field value's, and a segment with nothing in it is an empty `cookie-av`,
    /// which is not this.
    // cite(RFC 6265 § 4.1.1): "path-value        = <any CHAR except CTLs or ";">"
    // cite(RFC 6265 § 4.1.1): "extension-av      = <any CHAR except CTLs or ";">"
    fn whitespace_beside_attributes(line: &str) -> Option<String> {
        const FIXED: [&str; 6] = [
            "Expires", "Max-Age", "Domain", "SameSite", "Secure", "HttpOnly",
        ];
        let is_ws = |c: char| c == ' ' || c == '\t';
        let leading = |s: &str| s.len() - s.trim_start_matches(is_ws).len();
        let trailing = |s: &str| s.len() - s.trim_end_matches(is_ws).len();
        let segments: Vec<&str> =
            crate::helpers::cookie::set_cookie_parts_as_written(line).collect();
        let last = segments.len() - 1;
        let mut places = Vec::new();
        for (i, segment) in segments.iter().enumerate() {
            let written = segment.trim_matches(is_ws);
            if written.is_empty() {
                continue;
            }
            let shown = crate::helpers::shown::shown_in_finding(written);
            let (name, value) = match written.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (written, None),
            };
            let name = name.trim_end_matches(is_ws);
            let pair = i == 0;
            let path = !pair && name.eq_ignore_ascii_case("Path");
            let extension = !pair && !path && !FIXED.iter().any(|f| name.eq_ignore_ascii_case(f));
            // Whether a run of whitespace is outside the production at this
            // edge: a tab always, and an `SP` where the production has none.
            let refused = |run: &str, sp_admitted: bool| {
                run.contains('\t') || (!sp_admitted && !run.is_empty())
            };
            // Past the one `SP` the separator prints. A segment not opening
            // with it is `separator_space_missing`'s, tab included.
            if !pair && segment.starts_with(' ') {
                let past = &segment[1..1 + leading(&segment[1..])];
                if refused(past, extension) {
                    places.push(format!("past the one SP before '{shown}'"));
                }
            }
            if i < last {
                let run = &segment[segment.len() - trailing(segment)..];
                if refused(run, path || extension) {
                    places.push(format!("before the ';' after '{shown}'"));
                }
            }
            if let Some(value) = value {
                let before_eq = &written[name.len()..written.len() - value.len() - 1];
                if refused(before_eq, extension) {
                    places.push(format!("before the '=' in '{shown}'"));
                }
                let after_eq = &value[..leading(value)];
                if refused(after_eq, path || extension) {
                    places.push(format!("after the '=' in '{shown}'"));
                }
            }
        }
        (!places.is_empty()).then(|| {
            format!(
                "Set-Cookie writes whitespace RFC 6265 § 4.1.1's grammar does not print: {}; \
                 § 5.2 strips it, so a user agent reads the line as though the whitespace were not there",
                places.join(", ")
            )
        })
    }

    /// One finding per cookie-name the response sets on more than one line.
    ///
    /// The name is compared exactly, since § 5.3 stores `a` and `A` as two
    /// cookies, and a line with no name to compare is the pair reading's
    /// finding and not a cookie of this one's. Each line's value is quoted:
    /// under one scope the last replaces the others, and which one that was is
    /// what the operator reads next.
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT include more than one Set-Cookie header field in the same response with the same cookie-name."
    fn cookie_names_repeated(
        lines: &[String],
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let mut by_name: Vec<(&str, Vec<&str>)> = Vec::new();
        for line in lines {
            let Some((name, value)) = crate::helpers::cookie::set_cookie_pair(line) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            match by_name.iter_mut().find(|(n, _)| *n == name) {
                Some((_, values)) => values.push(value),
                None => by_name.push((name, vec![value])),
            }
        }
        by_name
            .into_iter()
            .filter(|(_, values)| values.len() > 1)
            .map(|(name, values)| {
                let quoted = values
                    .iter()
                    .map(|v| format!("'{}'", crate::helpers::shown::shown_in_finding(v)))
                    .collect::<Vec<_>>()
                    .join(", ");
                ctx.report_with(
                    &COOKIE_NAME_DUPLICATED,
                    format!(
                        "The response sets cookie '{name}' on {} Set-Cookie lines, with the values {quoted}; a user agent stores them in order, and a line with an earlier one's domain and path replaces it, so under one scope only the last value is kept",
                        values.len()
                    ),
                )
            })
            .collect()
    }

    /// What is wrong with the `cookie-pair`, if anything.
    ///
    /// **One production, so one answer**, and that is the whole difference
    /// between this and [`Self::attribute_defect`]'s caller. A name that is not
    /// a `token` and a value carrying a forbidden octet are two readings of one
    /// `cookie-pair` taken left to right, and the second reads text the first
    /// has already condemned — so the first of them is the finding and the rest
    /// of the pair is not read again. The attributes beside it are a repetition
    /// and are none of this function's business.
    fn cookie_pair_defect(
        &self,
        pair: &str,
        cookie: &str,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let about = |sentence: &str| crate::helpers::cookie::about_cookie(cookie, sentence);
        if pair.is_empty() {
            return Some(ctx.report_with(
                &COOKIE_PAIR_MISSING,
                about("Set-Cookie line carries no cookie-pair before its first ';', and a user agent ignores such a line entirely, so it sets no cookie: write the name=value the attributes describe first"),
            ));
        }

        // `cookie-pair = cookie-name "=" cookie-value` requires the `=`
        // unconditionally -- an empty value is legal (`SID=`) but no `=` at
        // all derives from neither alternative of the production. A bare
        // token here used to fall through this whole function silently: the
        // old reading took whatever preceded the first `=` as the name and
        // never asked whether an `=` had been there to precede.
        // cite(RFC 6265 § 4.1.1): "cookie-pair       = cookie-name "=" cookie-value cookie-name       = token"
        let Some((name, value)) = pair.split_once('=') else {
            return Some(ctx.report_with(
                &COOKIE_PAIR_EQUALS_MISSING,
                about(&format!("Set-Cookie pair '{pair}' has no '=': `cookie-pair = cookie-name \"=\" cookie-value` requires one")),
            ));
        };

        // The name is a `token` by import rather than by resemblance -- § 4.1.1
        // writes `cookie-name = token` and takes the production from the HTTP
        // document -- but the import is held to § 4.1.1's own keyword, so its
        // two defects are this subject's entries and not `token`'s.
        let name = crate::helpers::headers::trim_ows(name);
        if name.is_empty() {
            return Some(ctx.report_with(
                &COOKIE_NAME_EMPTY,
                about(&format!("Set-Cookie pair '{pair}' has an empty cookie-name, and a user agent ignores the whole line")),
            ));
        }
        if let Some(c) = crate::helpers::token::find_invalid_token_char(name) {
            return Some(ctx.report_with(
                &COOKIE_NAME_CHARACTER_FORBIDDEN,
                about(&format!(
                    "Set-Cookie cookie-name holds {}, which is not a `tchar`, so it derives from no `token`",
                    crate::helpers::shown::describe_char(c)
                )),
            ));
        }

        // `cookie-value = *cookie-octet / ( DQUOTE *cookie-octet DQUOTE )`,
        // the production's other half -- nothing before this read it either,
        // so a value carrying a comma, a bare quote or any other octet
        // outside `cookie-octet` passed as silently as a missing `=` did. A
        // semicolon in the value is already the caller's own `pair`, cut by
        // `split_set_cookie` before this point -- it reports above, on the
        // segment it starts, as a pair with no `=`.
        //
        // Read without the whitespace at its edges, as the name is: § 5.2
        // strips both, so an SP after the `=` is whitespace beside the pair,
        // which `cookie_attribute_whitespace_forbidden` names at its level,
        // and not an octet the cookie carries.
        // cite(RFC 6265 § 5.2): "Remove any leading or trailing WSP characters from the name string and the value string."
        let value = crate::helpers::headers::trim_ows(value);
        // cite(RFC 6265 § 4.1.1): "To maximize compatibility with user agents, servers that wish to store arbitrary data in a cookie-value SHOULD encode that data, for example, using Base64 [RFC4648]."
        find_invalid_cookie_octet(value).map(|c| {
            ctx.report_with(
                &COOKIE_VALUE_CHARACTER_FORBIDDEN,
                about(&format!(
                    "Set-Cookie value '{}' holds {}, which is outside cookie-octet; a server storing arbitrary data in a cookie should encode it, for example in Base64",
                    crate::helpers::shown::shown_in_finding(value),
                    crate::helpers::shown::describe_char(c)
                )),
            )
        })
    }

    /// What is wrong with one `cookie-av`, if anything.
    ///
    /// An attribute this rule does not know is not a defect: the grammar ends
    /// in `extension-av`, and a user agent ignores what it does not recognise.
    /// Two it does know are ignored for that reason, and are reported for it:
    /// RFC 2109's `Version` and `Comment`, which RFC 6265 did not keep.
    // cite(RFC 6265 § 4.1.1): "extension-av      = <any CHAR except CTLs or ";">"
    fn attribute_defect(
        &self,
        attribute: &crate::helpers::cookie::Attribute<'_>,
        cookie: &str,
        max_age_decides: bool,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let about = |sentence: &str| crate::helpers::cookie::about_cookie(cookie, sentence);
        // The two flag attributes: the grammar admits no "=", so the attribute
        // is its own presence and a value written after it is a defect.
        // cite(RFC 6265 § 4.1.1): "secure-av         = "Secure""
        // cite(RFC 6265 § 4.1.1): "httponly-av       = "HttpOnly""
        for flag in ["Secure", "HttpOnly"] {
            if attribute.is(flag) {
                // `has_value`'s reading: a bare `Secure=` wrote no value.
                return attribute.value.filter(|v| !v.is_empty()).map(|value| {
                    ctx.report_with(
                        &COOKIE_FLAG_VALUE_FORBIDDEN,
                        about(&format!(
                            "Set-Cookie writes '{flag}' with a value, '{}', and the attribute is its name alone: a user agent reads it by name, so the cookie is {flag} whatever the value says; write '{flag}' bare",
                            crate::helpers::shown::shown_in_finding(value)
                        )),
                    )
                });
            }
        }

        if attribute.is("SameSite") {
            let Some(value) = attribute.value else {
                return Some(ctx.report_with(
                    &COOKIE_SAME_SITE_MISSING,
                    about("Set-Cookie attribute 'SameSite' is written with no value, and a user agent gives a SameSite it does not recognise the default enforcement, as though the attribute were not written"),
                ));
            };
            let known = ["strict", "lax", "none"]
                .iter()
                .any(|known| value.eq_ignore_ascii_case(known));
            // `SameSite=` wrote no value at all, so the sentence says that
            // rather than quoting an empty one back as though it were a word.
            return (!known).then(|| {
                let sentence = if value.is_empty() {
                    "Set-Cookie attribute 'SameSite' is written with nothing after its '=', where its value is one of 'Strict', 'Lax' or 'None', and a user agent gives a SameSite it does not recognise the default enforcement, as though the attribute were not written".to_string()
                } else {
                    format!("Set-Cookie attribute 'SameSite' has invalid value: '{value}', and a user agent gives a SameSite it does not recognise the default enforcement, as though the attribute were not written")
                };
                ctx.report_with(&COOKIE_SAME_SITE_INVALID, about(&sentence))
            });
        }

        if attribute.is("Max-Age") {
            let Some(value) = attribute.value else {
                return Some(ctx.report_with(
                    &COOKIE_MAX_AGE_MISSING,
                    about("Set-Cookie attribute 'Max-Age' is written with no value, and a user agent ignores a Max-Age that is not DIGITs, so the cookie keeps no Max-Age lifetime"),
                ));
            };
            // A leading "-" is accepted on purpose: the ABNF says non-zero-digit
            // *DIGIT, but the parsing algorithm the ABNF is a summary of admits a
            // sign, and a negative Max-Age is how a cookie is deleted. The
            // reader is the store's, so the attribute reported as ignored is
            // the one the store ignores.
            // cite(RFC 6265 § 5.2.2): "If the first character of the attribute-value is not a DIGIT or a "-" character, ignore the cookie-av."
            if let Some(seconds) = crate::helpers::cookie::max_age_seconds(value) {
                // Read, and then the sender's narrower grammar: a numeral that
                // opens with a non-zero digit. A zero, a sign or a leading zero
                // is read all the same, so the finding says what was read.
                // cite(RFC 6265 § 4.1.1, label: cookie-av alternatives): "max-age-av        = "Max-Age=" non-zero-digit *DIGIT"
                if value.starts_with(|c: char| ('1'..='9').contains(&c)) {
                    return None;
                }
                let outside = if value.starts_with('-') {
                    "a sign"
                } else if value.bytes().all(|b| b == b'0') {
                    "a zero"
                } else {
                    "a leading '0'"
                };
                let read = if seconds <= 0 {
                    "a user agent reads zero or less as the earliest representable instant and expires the cookie at once, as the sender meant; an Expires in the past says the same within the grammar".to_string()
                } else {
                    format!("a user agent reads it as {seconds} seconds")
                };
                return Some(ctx.report_with(
                    &COOKIE_MAX_AGE_NUMERAL_MALFORMED,
                    about(&format!(
                        "Set-Cookie attribute 'Max-Age' is '{value}': the grammar a server is asked to send writes a numeral opening with a non-zero digit, and {outside} is outside it; {read}"
                    )),
                ));
            }
            // The sentence names the octet a user agent stops at: `+60` is an
            // integer to most readers, and "not a valid integer" said nothing
            // they could act on.
            let digits = value.strip_prefix('-').unwrap_or(value);
            let why = match digits.chars().find(|c| !c.is_ascii_digit()) {
                Some(c) => format!("{c:?} is not a DIGIT"),
                None => "it holds no DIGIT".to_string(),
            };
            return Some(ctx.report_with(
                &COOKIE_MAX_AGE_MALFORMED,
                about(&format!(
                    "Set-Cookie attribute 'Max-Age' is '{value}': {why}, and a user agent ignores a Max-Age that is not DIGITs after an optional leading '-', so the cookie keeps no Max-Age lifetime"
                )),
            ));
        }

        if attribute.is("Expires") {
            // What an ignored `Expires` leaves the cookie with: the session,
            // unless a `Max-Age` § 5.2.2 reads sets the expiry, which § 5.3
            // takes from it whatever `Expires` said. Then what is lost is the
            // lifetime only a user agent reading `Expires` alone would get.
            // cite(RFC 6265 § 5.3): "with an attribute-name of "Expires" (and does not contain an attribute with an attribute-name of "Max-Age"):"
            let kept = if max_age_decides {
                "takes the expiry from the line's Max-Age, as it would have anyway"
            } else {
                "keeps the cookie for the session"
            };
            let Some(value) = attribute.value else {
                return Some(ctx.report_with(
                    &COOKIE_EXPIRES_MISSING,
                    about("Set-Cookie attribute 'Expires' is written with no value, so it fails to parse as a cookie date and a user agent ignores the attribute: the cookie gets no expiry from it"),
                ));
            };
            // Two questions, and this used to ask the recipient's for both.
            // § 4.1.1 writes `sane-cookie-date` as `rfc1123-date`, which is the
            // one format § 5.6.7 lets a sender generate, so what the sender was
            // asked for is `check_imf_fixdate` and its answer is a defect rather
            // than a bool. `is_valid_http_date` stood here instead, and it is
            // the recipient's question by construction — it accepts all three
            // formats, because a recipient MUST — so the two spellings § 5.6.7
            // retired passed through it as conforming and this field said
            // nothing about them, though § 4.1.1 asks for neither.
            //
            // The recipient's question is still asked, and it is the second one:
            // § 5.2.1 sends a user agent to § 5.1.1 for this attribute, and that
            // algorithm reads hyphenated dates, two-digit years and an
            // unrecognised zone alike. Naming those `http_date_malformed` — an
            // id whose sentence is that the field names no instant — was untrue
            // while every user agent on the wire expired the cookie exactly when
            // the server meant, and `cookie_expires_malformed` is that narrower
            // half — save the zone: § 5.1.1 reads past one, and takes the time
            // as UTC, so a zone that is not Universal Time moves the expiry
            // and is `cookie_expires_zone_ignored`. It is reached from the two defects that leave the value
            // something other than an `rfc1123-date` that § 5.1.1 still reads:
            // no format at all, and an obsolete one. The other two derive from
            // `rfc1123-date` or name nothing, so § 5.1.1 is not what is wrong
            // with them.
            //
            // The obsolete spellings are not § 5.6.7's MUST here. That sentence
            // binds "timestamps defined as HTTP-date", and `expires-av` is
            // defined as `sane-cookie-date`: what its sender is asked for is
            // § 4.1.1's SHOULD NOT, the sentence every other value in the
            // readable half departs from. Reported as `http_date_obsolete`,
            // `Sunday, 06-Nov-94 08:49:37 GMT` drew `error` where
            // `Sun, 06-Nov-1994 08:49:37 GMT`, which derives from no format,
            // drew `info`.
            //
            // cite(RFC 6265 § 4.1.1): "expires-av        = "Expires=" sane-cookie-date"
            // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
            let Err(defect) = crate::http_date::check_imf_fixdate(value) else {
                // One IMF-fixdate is not an `rfc1123-date`: the leap second.
                // § 5.6.7's `time-of-day` runs to `23:59:60` and RFC 2616's
                // `time`, the one § 4.1.1 names, stops a second short — and
                // § 5.1.1 aborts on it, so the attribute is ignored and the
                // cookie lasts for the session. Every other bound step 5 sets
                // is one the IMF-fixdate reader already holds.
                //
                // cite(RFC 6265 § 4.1.1): "sane-cookie-date  = <rfc1123-date, defined in [RFC2616], Section 3.3.1>"
                // cite(RFC 6265 § 5.1.1): "the second-value is greater than 59."
                if crate::helpers::cookie::cookie_date_is_readable(value) {
                    return None;
                }
                return Some(ctx.report_with(
                    &COOKIE_EXPIRES_DATE_MALFORMED,
                    about(&format!(
                        "Set-Cookie attribute 'Expires' is an HTTP-date with a leap second, \
                         which § 5.1.1 refuses, so a user agent following it ignores the \
                         attribute and {kept}: '{value}'"
                    )),
                ));
            };
            // And one `rfc1123-date` is not an IMF-fixdate: a year before 1900.
            // RFC 5322 § 3.3's floor is the meaning § 5.6.7 imports, and RFC
            // 2616 imports none of it, so `Mon, 01 Jan 0001 00:00:00 GMT` —
            // the deletion a platform's earliest date writes — is the form
            // § 4.1.1 asked for. § 5.1.1 reads a year below 100 as one in
            // 1970-2069 and refuses one below 1601, and only the second is
            // the attribute lost -- to a user agent following § 5.1.1.
            // Chromium's parser has no floor: `1600 April 15 21:01:22` is a
            // date to it, saturated to its earliest time, so the cookie is
            // expired at once rather than kept for the session. It also reads
            // a five-digit year, which § 5.1.1's `2*4DIGIT` does not, so each
            // "ignores the attribute" below names the user agent the section
            // describes.
            //
            // cite(RFC 6265 § 4.1.1): "To avoid compatibility issues, servers SHOULD use the rfc1123-date format, which requires a four-digit year."
            // cite(RFC 6265 § 5.1.1): "the year-value is less than 1601,"
            let defect = match crate::http_date::check_rfc1123_date_before_1900(value) {
                None => defect,
                Some(Err(weekday)) => weekday,
                Some(Ok(())) if crate::helpers::cookie::cookie_date_is_readable(value) => {
                    return None;
                }
                Some(Ok(())) => {
                    return Some(ctx.report_with(
                        &COOKIE_EXPIRES_DATE_MALFORMED,
                        about(&format!(
                            "Set-Cookie attribute 'Expires' is an rfc1123-date whose year is \
                             before 1601, which § 5.1.1 refuses, so a user agent following it \
                             ignores the attribute and {kept}, while Chromium's, which sets no \
                             such floor, reads a date long past and expires the cookie at once: \
                             '{value}'"
                        )),
                    ));
                }
            };
            return Some(match defect {
                // An `Expires=` with nothing after the `=`. The bare attribute
                // is `cookie_expires_missing` two branches up — § 4.1.1 prints
                // the `=` between the name and the date, so writing neither and
                // writing only the first are different things a sender did.
                crate::http_date::HttpDateDefect::Empty => ctx.report_with(
                    &COOKIE_EXPIRES_EMPTY,
                    about("Set-Cookie attribute 'Expires' is written with no timestamp on it, so it fails to parse as a cookie date and a user agent ignores the attribute: the cookie gets no expiry from it"),
                ),
                // RFC 850 or asctime. § 5.1.1 reads both, so this is the
                // readable half — unless the value carries the leap second
                // `obs-date` admits and step 5 refuses, which leaves the cookie
                // for the session exactly as the IMF-fixdate one above does.
                crate::http_date::HttpDateDefect::ObsoleteFormat => {
                    if crate::helpers::cookie::cookie_date_is_readable(value) {
                        ctx.report_with(
                            &COOKIE_EXPIRES_MALFORMED,
                            about(&format!(
                                "Set-Cookie attribute 'Expires' is written in an obsolete \
                                 HTTP-date format, not the rfc1123-date § 4.1.1 asks for, \
                                 though § 5.1.1 reads it: '{value}'"
                            )),
                        )
                    } else {
                        ctx.report_with(
                            &COOKIE_EXPIRES_DATE_MALFORMED,
                            about(&format!(
                                "Set-Cookie attribute 'Expires' is an obsolete HTTP-date that \
                                 § 5.1.1 refuses, so a user agent following it ignores the \
                                 attribute and {kept}: '{value}'"
                            )),
                        )
                    }
                }
                // The one value here that *does* derive from `rfc1123-date`, so
                // `cookie_expires_malformed` would be false of it: what § 4.1.1
                // gets is the form it asked for, and what RFC 5322 § 3.3 refuses
                // is the weekday it names.
                //
                // What it costs a user agent is nothing: § 5.1.1 reads the
                // time, the day of the month, the month and the year from the
                // date-tokens, and a weekday matches none of the four, so the
                // name changes nothing about when the cookie expires. The
                // sentence says so, since that is the reading a server operator
                // acts on.
                // cite(RFC 6265 § 5.1.1): "Process each date-token sequentially in the order the date-tokens appear in the cookie-date"
                crate::http_date::HttpDateDefect::DayNameConflicting => ctx.report_with(
                    &HTTP_DATE_DAY_NAME_CONFLICTING,
                    about(&format!(
                        "Set-Cookie attribute 'Expires' names a weekday its own date does not \
                         fall on: '{value}'; {}; a user agent's § 5.1.1 reader takes no weekday \
                         from it, so the name changes nothing about when the cookie expires",
                        the_day_it_falls_on(value)
                    )),
                ),
                // Padding cannot arrive: `split_set_cookie` trims the attribute
                // value before a rule sees it, so a `Expires= Sun, ...` reaches
                // here as the date alone. The sentence below would still be the
                // wrong one for it — the value derives from `IMF-fixdate` once
                // the octets § 4.1.1 never printed are taken off — and making it
                // answerable means the splitter handing the value over as
                // written, which is every attribute's question and not this
                // one's.
                // A day its month lacks, or a time past 23:59:59, written in
                // the form § 4.1.1 asked for. § 5.1.1 fails to parse a date
                // that does not exist, and an `rfc1123-date` has no year floor
                // to cross, which `check_rfc1123_date_before_1900` answered
                // above, so what is left is the attribute lost.
                //
                // cite(RFC 6265 § 5.1.1): "If no such date exists, abort these steps and fail to parse the cookie-date."
                crate::http_date::HttpDateDefect::CalendarInvalid => ctx.report_with(
                    &COOKIE_EXPIRES_DATE_MALFORMED,
                    about(&format!(
                        "Set-Cookie attribute 'Expires' is no date-time § 5.1.1 can find, \
                         since {}, so it fails to parse and a user agent following it ignores \
                         the attribute and {kept}: '{value}'",
                        crate::http_date::rfc1123_date_fault(value)
                            .or_else(|| crate::http_date::calendar_fault(value))
                            .unwrap_or_else(|| "its parts name no instant".to_string())
                    )),
                ),
                crate::http_date::HttpDateDefect::SurroundingWhitespace
                | crate::http_date::HttpDateDefect::Unparsable => {
                    if let Some(at) = crate::helpers::cookie::cookie_date_instant(value) {
                        // The instant § 5.1.1 reads, written the way § 4.1.1
                        // asks: the operator is told the spelling to send,
                        // which is the same expiry and nothing else. A year
                        // past four digits has no rfc1123-date to write.
                        // cite(RFC 6265 § 4.1.1): "expires-av        = "Expires=" sane-cookie-date"
                        let rfc1123 = (1..=9999)
                            .contains(&lint_http_core::time::utc(at).year())
                            .then(|| at.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string());
                        // Unless the value names a zone that is not Universal
                        // Time. A zone is no date-token § 5.1.1 reads, and
                        // step 6 takes the time as UTC, so `+0100` or `EST` is
                        // discarded and the cookie expires hours from the
                        // instant its sender wrote: a conforming reader IS
                        // affected, which is the one thing
                        // `cookie_expires_malformed` argues its level from.
                        // The spelling to send keeps the expiry a user agent
                        // computes, and the operator is told it is not the
                        // zone's. A `Max-Age` the line also carries sets the
                        // expiry instead, and then the zone costs nothing.
                        // cite(RFC 6265 § 5.1.1): "year, hour, minute, and second (in UTC) are the day-of-month-"
                        match (rfc1123, zone_discarded(value)) {
                            (Some(rfc1123), Some(zone)) if !max_age_decides => ctx.report_with(
                                &COOKIE_EXPIRES_ZONE_IGNORED,
                                about(&format!(
                                    "Set-Cookie attribute 'Expires' is '{value}', and § 5.1.1 \
                                     takes its time as GMT and discards '{zone}', so a user agent \
                                     following it expires the cookie at '{rfc1123}', which is not \
                                     the instant '{zone}' names: write the GMT time meant"
                                )),
                            ),
                            (Some(rfc1123), Some(zone)) => ctx.report_with(
                                &COOKIE_EXPIRES_MALFORMED,
                                about(&format!(
                                    "Set-Cookie attribute 'Expires' is not an rfc1123-date, though \
                                     § 5.1.1 reads it: '{value}', as '{rfc1123}', discarding \
                                     '{zone}'; the line's Max-Age sets the expiry instead, so the \
                                     zone changes nothing: write the GMT time meant, or drop the \
                                     attribute"
                                )),
                            ),
                            (rfc1123, _) => {
                                let repair = rfc1123
                                    .map(|rfc1123| format!(": write '{rfc1123}', the same instant"))
                                    .unwrap_or_default();
                                ctx.report_with(
                                    &COOKIE_EXPIRES_MALFORMED,
                                    about(&format!(
                                        "Set-Cookie attribute 'Expires' is not an rfc1123-date, \
                                         though § 5.1.1 reads it: '{value}'{repair}"
                                    )),
                                )
                            }
                        }
                    } else {
                        ctx.report_with(
                            &COOKIE_EXPIRES_DATE_MALFORMED,
                            about(&format!(
                                "Set-Cookie attribute 'Expires' is not a valid HTTP-date: '{value}', and no date § 5.1.1 can find either, so a user agent following it ignores the attribute: the cookie gets no expiry from it"
                            )),
                        )
                    }
                }
            });
        }

        // `Path` and `Domain` are read for their values by `cookie_path_valid`
        // and `cookie_domain_valid`, in full and with the ids this rule used to
        // answer with as well; a second reading here drew each defect twice.
        if attribute.is("Path") || attribute.is("Domain") {
            return None;
        }

        // RFC 2109 gave the field six attributes and RFC 6265 kept four. The
        // other two still derive, as extensions, and no step of § 5.2 reads
        // them; the finding quotes the attribute as written, because that is
        // what the operator deletes.
        // cite(RFC 6265 § 1): "Change the status of [RFC2109] to Historic (it has already been obsoleted by [RFC2965])."
        // cite(RFC 6265 § 5.2): "(Notice that attributes with unrecognized attribute-names are ignored.)"
        if ["Version", "Comment"].iter().any(|name| attribute.is(name)) {
            let written = match attribute.value {
                Some(value) => format!("{}={value}", attribute.name),
                None => attribute.name.to_string(),
            };
            return Some(ctx.report_with(
                &COOKIE_ATTRIBUTE_OBSOLETE,
                about(&format!(
                    "Set-Cookie attribute '{written}' is RFC 2109's, which RFC 6265 moved to \
                     Historic: a user agent ignores an attribute it does not recognise, so the \
                     cookie is set as though the attribute were not there, and it can be removed"
                )),
            ));
        }

        // Every other attribute is an `extension-av`, built on `CHAR`, so a
        // byte at or above %x80 in it derives from nothing.
        // cite(RFC 6265 § 4.1.1): "extension-av      = <any CHAR except CTLs or ";">"
        let written = match attribute.value {
            Some(value) => format!("{}={value}", attribute.name),
            None => attribute.name.to_string(),
        };
        let c = written.chars().find(|c| !c.is_ascii())?;
        Some(ctx.report_with(
            &crate::violations::cookie::COOKIE_EXTENSION_NON_ASCII_CHARACTER_FORBIDDEN,
            about(&format!(
                "Set-Cookie attribute '{written}' holds {}; an attribute RFC 6265 does not \
                 define is an extension-av, which is US-ASCII",
                crate::helpers::shown::describe_char(c)
            )),
        ))
    }
}

impl RuleMeta for CookieAttributeConsistent {
    fn id(&self) -> &'static str {
        "cookie_attribute_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate `Set-Cookie` attributes for syntactic correctness and common security consistency rules. This rule parses `Set-Cookie` header values and flags:\n\n- Invalid cookie-name tokens.\n- Malformed attributes (e.g., `Max-Age` non-numeric, `Expires` not an HTTP-date).\n- A `Max-Age` a user agent reads that is not the numeral § 4.1.1 asks a server for (`Max-Age=0`, `Max-Age=-1`, `Max-Age=060`), as advice: § 5.2.2 expires a cookie at zero or less, which is the deletion the sender meant, and the grammar's spelling for it is an `Expires` in the past.\n- `SameSite` values other than `Strict`, `Lax`, or `None`.\n- `SameSite=None` cookies that are not marked `Secure` (browser behaviour / compatibility requirement).\n- A `__Secure-` or `__Host-` cookie name whose attributes do not meet the prefix (RFC 6265bis §4.1.3): `Secure` for both, and for `__Host-` no `Domain` and a `Path` of `/`. The prefix is matched in any case, as a user agent matches it.\n- A `Partitioned` cookie that is not `Secure`, which the CHIPS draft defining the attribute (an expired individual Internet-Draft, the attribute's only definition) has a user agent ignore entirely.\n- A `Secure` cookie set in answer to a request the target says was `http`, to a host the user agent does not trust.\n- A `Domain` the request host does not domain-match; a host that is an IP address matches only itself. RFC 6265bis §5.7 has a user agent ignore all of these cookies entirely.\n- `Secure` and `HttpOnly` attributes that incorrectly include a value (they must be flags).\n- One attribute name written twice on a line, compared case-insensitively (`Path=/; path=/`).\n- One cookie-name set on more than one `Set-Cookie` line of a response, compared exactly.\n\n- An attribute RFC 6265 does not define holding a byte at or above %x80, as advice at `warn`: it derives only as an `extension-av`, which is US-ASCII, and §4.1.1 has a server not send a line outside the grammar.\n\nA `Path` or `Domain` value written wrong — bare, empty, a path not starting with `/`, a domain holding a space — is `cookie_path_valid`'s or `cookie_domain_valid`'s finding, and this rule reads past it.\n\nIt also reports, at `info`, whitespace § 4.1.1's grammar does not print beside an attribute (before a `;`, past the one space after it, around an attribute's or the cookie-pair's `=`), which every user agent strips; and the attributes `Version` and `Comment`: RFC 2109 defined them, RFC 6265 did not keep them and moved RFC 2109 to Historic, and a user agent ignores both."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_6265_1,
            RFC_6265_4_1_1,
            RFC_6265_5_1_1,
            RFC_6265_5_2,
            RFC_6265_5_2_2,
            RFC_6265_5_2_3,
            DRAFT_IETF_HTTPBIS_RFC6265BIS,
            DRAFT_CUTLER_HTTPBIS_PARTITIONED_COOKIES_01,
            MDN_SET_COOKIE,
            RFC_9110_5_6_7,
            RFC_5322_3_3,
            RFC_9110_5_6_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet:
                    "Set-Cookie: SID=31d4d96e407aad42; Secure; HttpOnly; Path=/; SameSite=None",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Set-Cookie: sid=abcd; Path=/login; HttpOnly",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— every user agent strips the whitespace, and § 4.1.1 still writes '; ' before each attribute",
                ),
                snippet: "Set-Cookie: SID=1;Path=/;Secure",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— every user agent strips it, and § 4.1.1 prints no space before a ';'",
                ),
                snippet: "Set-Cookie: SID=1; SameSite=Lax ; Secure",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— every user agent ignores the empty attribute, and § 4.1.1 writes one after every ';'",
                ),
                snippet: "Set-Cookie: SID=1; Path=/; Secure;",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— a user agent reads the time as GMT and discards the zone, so the cookie expires an hour later than written",
                ),
                snippet: "Set-Cookie: SID=1; Path=/; Expires=Fri Dec 03 2027 09:12:28 GMT+0100 (Central European Standard Time)",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— every user agent deletes the cookie, and § 4.1.1's numeral opens with a non-zero digit; an Expires in the past says it within the grammar",
                ),
                snippet: "Set-Cookie: SID=; Path=/; Max-Age=0",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— a Domain of one label is a public suffix, and every user agent ignores the cookie",
                ),
                snippet: "GET / HTTP/1.1\nHost: shop.example.com\n\nHTTP/1.1 200 OK\nSet-Cookie: id=1; Path=/; Domain=com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a line with nothing on it sets no cookie"),
                snippet: "Set-Cookie:",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— SameSite=None must be Secure"),
                snippet: "Set-Cookie: id=1; SameSite=None",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— an attribute RFC 6265 does not define is an extension-av, and an extension-av is US-ASCII"),
                snippet: "Set-Cookie: id=1; Path=/; Theme=caf\u{e9}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a Partitioned cookie must be Secure, or a user agent implementing CHIPS ignores it"),
                snippet: "Set-Cookie: id=1; Path=/; Partitioned",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a __Host- cookie names no Domain, so a user agent ignores this one"),
                snippet: "Set-Cookie: __Host-SID=12345; Secure; Domain=example.com; Path=/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a __Secure- cookie without Secure is ignored"),
                snippet: "Set-Cookie: __Secure-SID=12345; Domain=example.com",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— what the __Host- prefix asks for: Secure, no Domain, Path=/"),
                snippet: "Set-Cookie: __Host-SID=12345; Secure; Path=/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a Secure cookie set over http is not stored"),
                snippet: "> GET http://example.com/login HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: sid=1; Secure; Path=/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a Domain that does not include the host that set it"),
                snippet: "> GET https://foo.site.example/ HTTP/1.1\n> Host: foo.site.example\n\n< HTTP/1.1 200 OK\n< Set-Cookie: sid=1; Domain=bar.site.example; Path=/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— from an IP address, a Domain naming its tail: an address domain-matches only itself"),
                snippet: "> GET http://192.0.2.10/ HTTP/1.1\n> Host: 192.0.2.10\n\n< HTTP/1.1 200 OK\n< Set-Cookie: sid=1; Domain=0.2.10; Path=/",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— over http to the user agent's own machine, which it counts secure"),
                snippet: "> GET http://localhost:3000/login HTTP/1.1\n> Host: localhost:3000\n\n< HTTP/1.1 200 OK\n< Set-Cookie: sid=1; Secure; Path=/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— Max-Age must be numeric"),
                snippet: "Set-Cookie: SID=1; Max-Age=abc",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a sign a user agent does not read, so the attribute is ignored"),
                snippet: "Set-Cookie: SID=1; Max-Age=+3600",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— DIGITs of any width are a lifetime; a user agent caps it"),
                snippet: "Set-Cookie: SID=1; Max-Age=99999999999999999999",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— two cookies, two findings, each naming its own"),
                snippet: "Set-Cookie: a=1; Max-Age=soon\nSet-Cookie: b=2; SameSite=maybe",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— one cookie, two attributes, two findings: the attributes sit beside each other and neither is read out of the other",
                ),
                snippet: "Set-Cookie: a=1; Expires=NotADate; Max-Age=soon",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— Version and Comment are RFC 2109's, and no user agent reads either"),
                snippet: "Set-Cookie: SID=1; Version=1; Comment=\"session\"; Path=/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— Expires names no instant at all"),
                snippet: "Set-Cookie: SID=1; Expires=NotADate",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— Expires is written with its '=' and no date, so a user agent ignores it"),
                snippet: "Set-Cookie: SID=1; Expires=",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— the hyphenated form every user agent reads, which is still not the rfc1123-date § 4.1.1 asks a sender for",
                ),
                snippet: "Set-Cookie: SID=1; Expires=Wed, 27-Aug-2036 02:28:19 GMT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— the same hyphenated form, on a day February does not have: no user agent reads it, so the expiry is dropped and the cookie lasts the session",
                ),
                snippet: "Set-Cookie: SID=1; Expires=Sat, 31-Feb-2026 00:00:00 GMT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a bare token has no '=', so it is no cookie-pair at all"),
                snippet: "Set-Cookie: SID",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a comma is outside cookie-octet"),
                snippet: "Set-Cookie: SID=abc,def",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— one attribute in two spellings: attribute names fold, so this is Path written twice",
                ),
                snippet: "Set-Cookie: SID=1; Path=/; Max-Age=3600; path=/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— one cookie set on two lines of one response"),
                snippet: "HTTP/1.1 200 OK\nSet-Cookie: SID=1; Path=/\nSet-Cookie: SID=2; Path=/",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a cookie-name does not fold: these are two cookies"),
                snippet: "HTTP/1.1 200 OK\nSet-Cookie: sid=1; Path=/\nSet-Cookie: SID=2; Path=/",
            },
        ]
    }
}

impl Rule for CookieAttributeConsistent {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref() else {
            return Vec::new();
        };
        // One finding per defective attribute, not one per response and not
        // one per cookie. `find_map` stood here first and stopped at the first
        // line with anything wrong with it, so a response setting a cookie
        // with a malformed `Max-Age` beside one with an unknown `SameSite`
        // reported the first and was silent about the second. Collecting the
        // lines left the same silence one level down, inside a line: the
        // attributes of one cookie are a repetition too.
        // Read as octets, one field line at a time: `Set-Cookie` is not a
        // list, and § 4.1.1's grammar stops at `CHAR`, so an octet above %x7F
        // is the attribute reader's finding rather than a verdict about the
        // field's encoding.
        let lines: Vec<String> = resp
            .headers
            .get_all("set-cookie")
            .iter()
            .map(crate::helpers::headers::field_line_as_written)
            .collect();
        let mut out: Vec<Violation> = lines
            .iter()
            .flat_map(|line| self.set_cookie_defects(line, ctx))
            .collect();
        out.extend(Self::cookie_names_repeated(&lines, ctx));
        out.extend(
            lines
                .iter()
                .flat_map(|line| Self::refused_by_storage(line, tx, ctx)),
        );
        out
    }
}

impl CookieAttributeConsistent {
    /// The cookies a user agent ignores entirely, for the reasons only
    /// this rule names: a name and value past 4096 octets, a `Partitioned`
    /// cookie that is not `Secure`, a name prefix the attributes do not meet, a `Secure`
    /// cookie set over a connection the target says was not secure, and a
    /// `Domain` the request host does not domain-match.
    ///
    /// Asked of [`storage_refusals`], the reading the cookie store uses, so a
    /// line reported here is exactly a line the store leaves out. Its fourth
    /// refusal, a `SameSite=None` with no `Secure`, is reported by the walk
    /// above.
    ///
    /// [`storage_refusals`]: crate::helpers::cookie::storage_refusals
    fn refused_by_storage(
        line: &str,
        tx: &crate::http_transaction::HttpTransaction,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        use crate::helpers::cookie::StorageRefusal;
        let cookie = crate::helpers::cookie::set_cookie_name(line);
        let about = |sentence: &str| crate::helpers::cookie::about_cookie(cookie, sentence);
        // The prefix as the line wrote it, which is what the operator searches
        // for: § 5.4 matches it in any case.
        let prefix = |len: usize| cookie.get(..len).unwrap_or(cookie);
        crate::helpers::cookie::storage_refusals(line, &tx.request.uri, &tx.request.headers)
            .into_iter()
            .filter_map(|refusal| match refusal {
                StorageRefusal::PairTooLong { octets } => Some(ctx.report_with(
                    &crate::violations::cookie::COOKIE_PAIR_INVALID,
                    about(&format!(
                        "Set-Cookie writes a name and value of {octets} octets together, and a \
                         user agent ignores a cookie whose name and value run past 4096, so the \
                         line sets nothing: keep the value server-side and send a short key"
                    )),
                )),
                StorageRefusal::SecureOverInsecure => Some(ctx.report_with(
                    &COOKIE_SECURE_CONFLICTING,
                    about(
                        "Set-Cookie marks the cookie Secure in answer to an http:// request; \
                         a user agent ignores a Secure cookie set over a connection that is \
                         not secure, so it is not stored",
                    ),
                )),
                StorageRefusal::SecurePrefixUnmet => Some(ctx.report_with(
                    &COOKIE_PREFIX_CONFLICTING,
                    about(&format!(
                        "Set-Cookie names a '{}' cookie without Secure; a user agent ignores it entirely",
                        prefix("__Secure-".len())
                    )),
                )),
                StorageRefusal::HostPrefixUnmet {
                    secure,
                    host_only,
                    path_slash,
                } => {
                    let unmet: Vec<&str> = [
                        (!secure).then_some("without Secure"),
                        (!host_only).then_some("with a Domain attribute"),
                        (!path_slash).then_some("without Path=/"),
                    ]
                    .into_iter()
                    .flatten()
                    .collect();
                    Some(ctx.report_with(
                        &COOKIE_PREFIX_CONFLICTING,
                        about(&format!(
                            "Set-Cookie names a '{}' cookie {}; a user agent ignores it entirely",
                            prefix("__Host-".len()),
                            unmet.join(", ")
                        )),
                    ))
                }
                StorageRefusal::DomainPublicSuffix { domain } => Some(ctx.report_with(
                    &crate::violations::cookie::COOKIE_DOMAIN_INVALID,
                    about(&format!(
                        "Set-Cookie names Domain '{domain}', a public suffix: a user agent \
                         ignores a cookie scoped to one entirely, so the line sets nothing; \
                         leave Domain out for this host alone, or name the registrable domain"
                    )),
                )),
                StorageRefusal::DomainNotMatched { domain, host } => Some(ctx.report_with(
                    &COOKIE_DOMAIN_CONFLICTING,
                    about(&format!(
                        "Set-Cookie names Domain '{}', which the request host '{}' \
                         does not domain-match; a user agent ignores the cookie entirely",
                        crate::helpers::shown::shown_in_finding(&domain),
                        crate::helpers::shown::shown_in_finding(&host)
                    )),
                )),
                StorageRefusal::PartitionedNotSecure => Some(ctx.report_with(
                    &COOKIE_PARTITIONED_CONFLICTING,
                    about(
                        "Set-Cookie marks the cookie Partitioned without Secure; a user agent \
                         implementing partitioned cookies ignores it entirely, so the line sets \
                         nothing there: add Secure, or drop Partitioned",
                    ),
                )),
                StorageRefusal::SameSiteNoneNotSecure => None,
            })
            .collect()
    }
}

/// The zone an `Expires` names that is not Universal Time: an offset other
/// than zero, in RFC 5322's `+hhmm` (JavaScript's `GMT+0100` included),
/// ISO 8601's `+hh:mm`, or the short `GMT-2` (see [`offset_off_utc`]), or
/// one of the North American names. § 5.1.1 has no date-token for either, so the instant it
/// computes is the time as written, in UTC, and not the one the zone names.
// cite(RFC 5322 § 3.3): "zone            =   (FWS ( "+" / "-" ) 4DIGIT) / obs-zone"
///
/// Only these: RFC 5322 has a recipient read the single-letter military
/// zones, and any other alphabetic zone (`CET`, `BST`), as `-0000`, which is
/// Universal Time, so the GMT reading § 5.1.1 gives them is the reading that
/// document gives them too.
// cite(RFC 5322 § 4.3): "EST is semantically equivalent to -0500"
// cite(RFC 5322 § 4.3): "they SHOULD all be considered equivalent to "-0000" unless there is out-of-band information confirming their meaning."
// cite(RFC 5322 § 4.3): "Any such time zone whose meaning is not known SHOULD be considered equivalent to "-0000" unless there is out-of-band information confirming their meaning."
fn zone_discarded(value: &str) -> Option<&str> {
    const NAMED: [&str; 8] = ["EST", "EDT", "CST", "CDT", "MST", "MDT", "PST", "PDT"];
    value
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | '(' | ')'))
        .find_map(|token| {
            let prefixed = token
                .strip_prefix("GMT")
                .or_else(|| token.strip_prefix("UTC"))
                .filter(|offset| !offset.is_empty());
            let offset = prefixed.unwrap_or(token);
            let named =
                prefixed.is_none() && NAMED.iter().any(|zone| offset.eq_ignore_ascii_case(zone));
            (named || offset_off_utc(offset, prefixed.is_some())).then_some(offset)
        })
}

/// Whether `token` is a numeric offset from Universal Time other than zero:
/// RFC 5322's `+hhmm`, or the `+hh:mm` ISO 8601 writes. Behind a `GMT` or
/// `UTC` it may also be one or two digits of hours, `GMT-2` or `UTC+10`,
/// which no grammar prints and every reader of the prefix reads as an
/// offset; § 5.1.1 discards it all the same (Chromium's table keeps
/// `21:01:22 GMT-2` at 21:01:22 GMT). A bare `-2` is left alone, since a
/// date's own pieces may read that way.
fn offset_off_utc(token: &str, prefixed: bool) -> bool {
    let Some(digits) = token.strip_prefix(['+', '-']) else {
        return false;
    };
    let (hours, minutes) = match digits.split_once(':') {
        Some((h, m)) => (h, m),
        None if digits.len() == 4 => digits.split_at(2),
        None if prefixed && (1..=2).contains(&digits.len()) => (digits, "00"),
        None => return false,
    };
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    hours.len() <= 2
        && minutes.len() == 2
        && numeric(hours)
        && numeric(minutes)
        && (hours.bytes().any(|b| b != b'0') || minutes.bytes().any(|b| b != b'0'))
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CookieAttributeConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The draft's own rejected and accepted prefix examples (§ 4.1.3.1,
    /// § 4.1.3.2, § 5.4), each judged for the one entry, and the unmet
    /// requirements the message names.
    #[rstest]
    #[case("__Host-SID=12345", Some("without Secure, without Path=/"))]
    #[case("__Host-SID=12345; Secure", Some("without Path=/"))]
    #[case(
        "__Host-SID=12345; Domain=site.example",
        Some("without Secure, with a Domain attribute, without Path=/")
    )]
    #[case(
        "__HOST-SID=12345; Domain=site.example; Path=/",
        Some("without Secure, with a Domain attribute")
    )]
    #[case(
        "__Host-SID=12345; Secure; Domain=site.example; Path=/",
        Some("with a Domain attribute")
    )]
    #[case("__host-SID=12345; Secure; Path=/a", Some("without Path=/"))]
    #[case(
        "__Secure-SID=12345; Domain=site.example",
        Some("'__Secure-' cookie without Secure")
    )]
    #[case("__SECURE-SID=12345", Some("'__SECURE-' cookie without Secure"))]
    #[case("__Secure-SID=12345; Domain=site.example; Secure", None)]
    #[case("__Host-SID=12345; Secure; Path=/", None)]
    #[case("__HOST-SID=12345; Secure; Path=/", None)]
    #[case("__Hostess=1", None)]
    fn a_name_prefix_is_met_by_its_attributes(#[case] line: &str, #[case] unmet: Option<&str>) {
        let found: Vec<_> = all_set_cookie(line)
            .into_iter()
            .filter(|v| v.violation == "cookie_prefix_conflicting")
            .collect();
        match unmet {
            None => assert!(found.is_empty(), "{line}: {found:?}"),
            Some(words) => {
                assert_eq!(found.len(), 1, "{line}: {found:?}");
                assert!(
                    found[0].message.contains(words),
                    "{line}: {}",
                    found[0].message
                );
            }
        }
    }

    /// A flag written with a value, and `SameSite=None` without `Secure`, say
    /// what the user agent does with the line: the value is never read, and
    /// the cookie is never stored.
    #[rstest]
    #[case(
        "a=1; Secure=false",
        "cookie_flag_value_forbidden",
        "so the cookie is Secure whatever the value says; write 'Secure' bare"
    )]
    #[case("a=1; HttpOnly=0", "cookie_flag_value_forbidden", "'0'")]
    #[case(
        "a=1; SameSite=None",
        "cookie_secure_missing",
        "a user agent ignores such a cookie entirely, so the line sets nothing"
    )]
    fn the_sentence_says_what_the_user_agent_does_with_the_line(
        #[case] line: &str,
        #[case] id: &str,
        #[case] said: &str,
    ) {
        let found: Vec<_> = all_set_cookie(line)
            .into_iter()
            .filter(|v| v.violation == id)
            .collect();
        assert_eq!(found.len(), 1, "{line}: {found:?}");
        assert!(
            found[0].message.contains(said),
            "{line}: {}",
            found[0].message
        );
    }

    /// A `Partitioned` cookie a user agent implementing CHIPS stores is a
    /// `Secure` one; the attribute name folds case, as every attribute's does.
    #[rstest]
    #[case("a=1; Path=/; Partitioned", true)]
    #[case("a=1; Path=/; partitioned; SameSite=Lax", true)]
    #[case("a=1; Path=/; Secure; Partitioned", false)]
    #[case("a=1; Path=/; PARTITIONED; SECURE", false)]
    #[case("a=1; Path=/", false)]
    fn a_partitioned_cookie_is_secure(#[case] line: &str, #[case] reported: bool) {
        let found = all_set_cookie(line);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids.contains(&"cookie_partitioned_conflicting"),
            reported,
            "{line}: {ids:?}"
        );
        if reported {
            let m = &found
                .iter()
                .find(|v| v.violation == "cookie_partitioned_conflicting")
                .expect("the finding")
                .message;
            assert!(m.contains("add Secure, or drop Partitioned"), "{m}");
        }
    }

    /// A `Secure` cookie set in answer to a request the target says was
    /// `http`, to a host the user agent does not trust, is ignored; one over
    /// `https`, to its own machine, or on a target stating no scheme is not
    /// this entry.
    #[rstest]
    #[case("http://example.com/login", true)]
    #[case("HTTP://example.com/login", true)]
    #[case("https://example.com/login", false)]
    #[case("http://localhost:3000/login", false)]
    #[case("http://127.0.0.1:8080/login", false)]
    #[case("/login", false)]
    fn a_secure_cookie_set_over_http_is_not_stored(#[case] target: &str, #[case] reported: bool) {
        use crate::test_helpers::make_test_transaction_with_response;
        let mut tx = make_test_transaction_with_response(200, &[("set-cookie", "sid=1; Secure")]);
        tx.request.uri = target.into();
        let found = crate::test_helpers::run_rule_all(
            &CookieAttributeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_attribute_consistent",
            ]),
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids.contains(&"cookie_secure_conflicting"),
            reported,
            "{target}: {ids:?}"
        );
        // The prefix is met, so the transport is the one finding.
        assert!(!ids.contains(&"cookie_prefix_conflicting"), "{ids:?}");
    }

    /// The draft's own example (§ 4.1.2.3): from `foo.site.example`, a
    /// `Domain` of `site.example` or `foo.site.example` is accepted and one of
    /// `bar.site.example` or `baz.foo.site.example` is not. A target naming
    /// no host is not a host a `Domain` fails to match.
    #[rstest]
    #[case("https://foo.site.example/", "site.example", false)]
    #[case("https://foo.site.example/", ".site.example", false)]
    #[case("https://foo.site.example/", "foo.site.example", false)]
    #[case("https://FOO.site.example/", "Foo.Site.Example", false)]
    #[case("https://foo.site.example/", "bar.site.example", true)]
    #[case("https://foo.site.example/", "baz.foo.site.example", true)]
    #[case("https://foo.site.example/", "o.site.example", true)]
    #[case("https://foo.site.example/", "other.example", true)]
    // A host that is an IP address domain-matches only itself.
    #[case("http://10.1.2.3/", "1.2.3", true)]
    #[case("http://10.1.2.3/", "10.1.2.3", false)]
    #[case("http://1.2.3.example/", "2.3.example", false)]
    fn a_domain_includes_the_host_that_set_it(
        #[case] target: &str,
        #[case] domain: &str,
        #[case] reported: bool,
    ) {
        use crate::test_helpers::make_test_transaction_with_response;
        let line = format!("a=1; Domain={domain}; Path=/");
        let mut tx = make_test_transaction_with_response(200, &[("set-cookie", line.as_str())]);
        tx.request.uri = target.into();
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &CookieAttributeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_attribute_consistent",
            ]),
        )
        .into_iter()
        .filter(|v| v.violation == "cookie_domain_conflicting")
        .collect();
        assert_eq!(found.len(), usize::from(reported), "{domain}: {found:?}");
        if reported {
            assert!(found[0]
                .message
                .contains(&format!("'{}'", domain.to_ascii_lowercase())));
        }
    }

    /// A `;` that ends the field value ends it whatever `OWS` the line
    /// carries after it, so the empty attribute is reported either way.
    #[rstest]
    #[case("a=b; Path=/;")]
    #[case("a=b; Path=/; ")]
    #[case("a=b; Path=/;\t")]
    fn a_trailing_semicolon_is_empty_whatever_follows_the_value(#[case] line: &str) {
        assert!(
            all_set_cookie(line)
                .iter()
                .any(|v| v.violation == "cookie_attribute_empty"),
            "{line:?}"
        );
    }

    fn check_set_cookie(value: &str) -> Option<Violation> {
        all_set_cookie(value).into_iter().next()
    }

    /// Every finding one `Set-Cookie` line draws, in the order the reader
    /// makes them. `run_rule` takes the first of however many, so a case
    /// asking a yes/no question cannot see a second finding arrive — which is
    /// the whole subject of this rule's walk.
    ///
    /// Answering an `https` request to a host `Domain=example.com` covers:
    /// the shared fixture's target is `http://example/`, and a `Secure` cookie
    /// set over `http`, or a `Domain` that does not include the host, is a
    /// finding of its own, about the exchange rather than the line.
    /// § 4.1.1's `extension-av` is `CHAR`: a byte at or above %x80 in an
    /// attribute no step of § 5.2 recognises is reported, once per attribute,
    /// and the known attributes are left to their own readings.
    #[rstest]
    #[case::value("a=1; Path=/; X=caf\u{e9}", 1)]
    #[case::bare_name("a=1; caf\u{e9}", 1)]
    #[case::spoiled_flag("a=1; HttpOnly\u{e9}", 1)]
    #[case::two("a=1; X=\u{e9}; Y=\u{e9}", 2)]
    #[case::path_is_not_an_extension("a=1; Path=/caf\u{e9}", 0)]
    #[case::ascii("a=1; X=cafe; Partitioned; Secure", 0)]
    fn a_non_ascii_extension_attribute_is_reported(#[case] line: &str, #[case] expected: usize) {
        let found: Vec<_> = all_set_cookie(line)
            .into_iter()
            .filter(|v| v.violation == "cookie_extension_non_ascii_character_forbidden")
            .collect();
        assert_eq!(found.len(), expected, "{line}: {found:?}");
    }

    fn all_set_cookie(value: &str) -> Vec<Violation> {
        use crate::test_helpers::make_test_transaction_with_response;
        let mut tx = make_test_transaction_with_response(200, &[("set-cookie", value)]);
        tx.request.uri = "https://www.example.com/".into();
        let rule = CookieAttributeConsistent;
        crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// An `Expires` § 5.1.1 reads and § 4.1.1 does not print is answered with
    /// the rfc1123-date of the instant it names, so the repair changes the
    /// spelling and nothing else.
    #[rstest]
    #[case(
        "Mon, 19-Oct-2026 19:39:20 GMT",
        "write 'Mon, 19 Oct 2026 19:39:20 GMT', the same instant"
    )]
    #[case(
        "Sunday, 10-Jan-2027 15:49:31 GMT",
        "write 'Sun, 10 Jan 2027 15:49:31 GMT', the same instant"
    )]
    #[case(
        "Wed Sep 29 2027 02:27:24 GMT+0000 (Coordinated Universal Time)",
        "write 'Wed, 29 Sep 2027 02:27:24 GMT', the same instant"
    )]
    fn a_readable_expires_is_answered_with_its_rfc1123_spelling(
        #[case] expires: &str,
        #[case] repair: &str,
    ) {
        let found: Vec<_> = all_set_cookie(&format!("n=1; Expires={expires}"))
            .into_iter()
            .filter(|v| v.violation == "cookie_expires_malformed")
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].message.contains(repair), "{}", found[0].message);
    }

    /// A zone beside the time is discarded by § 5.1.1, which takes the time
    /// as UTC: the expiry a user agent computes is not the instant the zone
    /// names, so the value is no longer the one read as meant, unless the
    /// line's `Max-Age` sets the expiry instead. A Universal Time zone,
    /// written any way, keeps the plain repair.
    #[rstest]
    #[case(
        "Fri Dec 03 2027 09:12:28 GMT+0100 (Central European Standard Time)",
        "",
        Some("+0100"),
        "cookie_expires_zone_ignored"
    )]
    #[case(
        "Fri, 03-Dec-2027 09:12:28 -0500",
        "",
        Some("-0500"),
        "cookie_expires_zone_ignored"
    )]
    #[case(
        "Fri, 03 Dec 2027 09:12:28 EST",
        "",
        Some("EST"),
        "cookie_expires_zone_ignored"
    )]
    #[case(
        "Fri, 03 Dec 2027 09:12:28 EST",
        "; Max-Age=60",
        Some("EST"),
        "cookie_expires_malformed"
    )]
    #[case(
        "Fri, 03 Dec 2027 09:12:28 EST",
        "; Max-Age=soon",
        Some("EST"),
        "cookie_expires_zone_ignored"
    )]
    #[case("Fri, 03 Dec 2027 09:12:28 UTC", "", None, "cookie_expires_malformed")]
    #[case(
        "Fri, 03-Dec-2027 09:12:28 +0000",
        "",
        None,
        "cookie_expires_malformed"
    )]
    #[case(
        "Fri Dec 03 2027 09:12:28 GMT+0000 (Coordinated Universal Time)",
        "",
        None,
        "cookie_expires_malformed"
    )]
    fn a_discarded_zone_moves_the_expiry(
        #[case] expires: &str,
        #[case] rest: &str,
        #[case] zone: Option<&str>,
        #[case] id: &str,
    ) {
        let found: Vec<_> = all_set_cookie(&format!("n=1; Expires={expires}{rest}"))
            .into_iter()
            .filter(|v| v.violation.starts_with("cookie_expires_"))
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, id, "{found:?}");
        let message = &found[0].message;
        assert!(
            message.contains("'Fri, 03 Dec 2027 09:12:28 GMT'"),
            "{message}"
        );
        match zone {
            Some(zone) => {
                assert!(message.contains("discard"), "{message}");
                assert!(message.contains(&format!("'{zone}'")), "{message}");
                assert!(!message.contains("the same instant"), "{message}");
            }
            None => assert!(message.contains("the same instant"), "{message}"),
        }
    }

    /// An `Expires` no user agent reads leaves the cookie for the session only
    /// when nothing else sets its expiry: beside a `Max-Age` § 5.2.2 reads,
    /// § 5.3 takes the expiry from that, and the finding says so. A `Max-Age`
    /// that is itself ignored sets nothing, and the session sentence stands.
    #[rstest]
    #[case("Sat, 31 Feb 2026 00:00:00 GMT", "", true)]
    #[case("Sat, 31 Feb 2026 00:00:00 GMT", "; Max-Age=60", false)]
    #[case("Saturday, 31-Dec-16 23:59:60 GMT", "; Max-Age=60", false)]
    #[case("Sat, 01 Jan 1600 00:00:00 GMT", "; Max-Age=60", false)]
    #[case("Sat, 01 Jan 1600 00:00:00 GMT", "; Max-Age=soon", true)]
    fn an_ignored_expires_beside_a_max_age_is_not_a_session_cookie(
        #[case] expires: &str,
        #[case] rest: &str,
        #[case] session: bool,
    ) {
        let found: Vec<_> = all_set_cookie(&format!("n=1; Expires={expires}{rest}"))
            .into_iter()
            .filter(|v| v.violation == "cookie_expires_date_malformed")
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        let message = &found[0].message;
        assert_eq!(message.contains("for the session"), session, "{message}");
        assert_eq!(message.contains("line's Max-Age"), !session, "{message}");
    }

    /// Which zones move the expiry: an offset from Universal Time in RFC
    /// 5322's form or ISO 8601's, the short `GMT-2` a prefix makes an
    /// offset, or a North American name; not a zero offset, a bare short
    /// number, or a zone RFC 5322 reads as Universal Time.
    #[rstest]
    #[case("Sat, 15-Apr-17 21:01:22 GMT-0400", Some("-0400"))]
    #[case("Sat, 15-Apr-17 21:01:22 GMT-2", Some("-2"))]
    #[case("Sat, 15 Apr 2017 21:01:22 UTC+10", Some("+10"))]
    #[case("Sat, 15 Apr 2017 21:01:22 +01:00", Some("+01:00"))]
    #[case("Sat, 15 Apr 2017 21:01:22 GMT+05:30", Some("+05:30"))]
    #[case("Sat, 15 Apr 2017 21:01:22 EDT", Some("EDT"))]
    #[case("Sat, 15 Apr 2017 21:01:22 GMT+0", None)]
    #[case("Sat, 15 Apr 2017 21:01:22 +00:00", None)]
    #[case("Sat, 15 Apr 2017 21:01:22 -2", None)]
    #[case("Sat, 15 Apr 2017 21:01:22 CET", None)]
    #[case("Sat, 15-Apr-17 21:01:22 GMT", None)]
    fn the_zones_that_move_an_expiry(#[case] value: &str, #[case] zone: Option<&str>) {
        assert_eq!(zone_discarded(value), zone, "{value}");
    }

    /// A date § 5.1.1 refuses is ignored by a user agent *following it*,
    /// and the sentence says so: Chromium's parser sets no year floor and
    /// reads a five-digit year, so "a user agent ignores the attribute" was
    /// not true of every one. Below 1601 the sentence names what Chromium
    /// does instead.
    #[rstest]
    #[case(
        "Sat, 01 Jan 1600 00:00:00 GMT",
        Some("Chromium's, which sets no such floor")
    )]
    #[case("Sat, 01 Jan 10000 00:00:00 GMT", None)]
    #[case("Sat, 31 Feb 2026 00:00:00 GMT", None)]
    fn a_refused_cookie_date_names_the_user_agent_that_refuses_it(
        #[case] expires: &str,
        #[case] chromium: Option<&str>,
    ) {
        let found: Vec<_> = all_set_cookie(&format!("n=1; Expires={expires}"))
            .into_iter()
            .filter(|v| v.violation == "cookie_expires_date_malformed")
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        let message = &found[0].message;
        assert!(
            message.contains("a user agent following it ignores"),
            "{message}"
        );
        if let Some(chromium) = chromium {
            assert!(message.contains(chromium), "{message}");
        }
    }

    /// The parsing algorithm's two length limits: a name and value past 4096
    /// octets together ignore the line, and an attribute value past 1024
    /// ignores that attribute. Each limit is met exactly by the control.
    #[rstest]
    #[case(4096, 0, None)]
    #[case(4097, 0, Some(("cookie_pair_invalid", "4097 octets")))]
    #[case(1, 1024, None)]
    #[case(1, 1025, Some(("cookie_attribute_ignored", "'Path' with a value of 1025 octets")))]
    fn a_cookie_past_the_parsers_lengths_is_ignored(
        #[case] pair: usize,
        #[case] path: usize,
        #[case] expected: Option<(&str, &str)>,
    ) {
        // `n` and a value making the pair `pair` octets; a Path of `path`.
        let mut line = format!("n={}", "v".repeat(pair - 1));
        if path > 0 {
            line.push_str(&format!("; Path=/{}", "p".repeat(path - 1)));
        }
        line.push_str("; Secure; HttpOnly; SameSite=Lax; Max-Age=60");
        let found: Vec<_> = all_set_cookie(&line)
            .into_iter()
            .filter(|v| {
                v.violation == "cookie_pair_invalid" || v.violation == "cookie_attribute_ignored"
            })
            .collect();
        match expected {
            Some((id, part)) => {
                assert_eq!(found.len(), 1, "{found:?}");
                assert_eq!(found[0].violation, id);
                assert!(found[0].message.contains(part), "{}", found[0].message);
            }
            None => assert!(found.is_empty(), "{found:?}"),
        }
    }

    /// A response is allowed to set many cookies, and this rule answers for
    /// each of them.
    ///
    /// `find_map` stood in the walk and stopped at the first line with
    /// anything wrong with it, so a malformed `Max-Age` on one cookie hid an
    /// unrecognised `SameSite` on the next — two different defects on two
    /// different cookies, one of them reported nowhere. Ten `Set-Cookie` lines
    /// is an ordinary response.
    /// § 4.1.1 prints one `SP` after each attribute's `;`. The finding is one
    /// per line and names every attribute written without it; an empty
    /// `cookie-av` and a second space are other shapes and draw nothing here.
    #[rstest]
    #[case(
        "a=b;Path=/;Secure",
        Some("Set-Cookie writes 2 of its 2 attributes with no space after the ';' before it: 'Path=/', 'Secure'; RFC 6265 § 4.1.1 separates each with '; ' (cookie 'a')")
    )]
    #[case(
        "a=b; Path=/;Secure",
        Some("Set-Cookie writes 1 of its 2 attributes with no space after the ';' before it: 'Secure'; RFC 6265 § 4.1.1 separates each with '; ' (cookie 'a')")
    )]
    #[case("a=b; Path=/; Secure", None)]
    #[case("a=b", None)]
    #[case("a=b; Path=/;", None)]
    #[case("a=b;; Path=/", None)]
    #[case("a=b;  Path=/", None)]
    fn an_attribute_separator_is_a_semicolon_and_one_space(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let found: Vec<String> = all_set_cookie(value)
            .into_iter()
            .filter(|v| v.violation == "cookie_attribute_separator_space_missing")
            .map(|v| v.message)
            .collect();
        assert_eq!(found, Vec::from_iter(expected.map(str::to_string)));
    }

    /// A `;` with no attribute after it, once per line and each `;` named by
    /// what it follows. The first is a counted value's shape; a segment
    /// holding only whitespace derives as an `extension-av`, and the line
    /// that writes every `;` with an attribute after it draws nothing.
    #[rstest]
    #[case(
        "a=b; Path=/; Secure;",
        Some("Set-Cookie writes a ';' with no attribute after it, at the end of the line; RFC 6265 § 4.1.1 follows every ';' with a cookie-av, and a user agent ignores one with nothing in it (cookie 'a')")
    )]
    #[case(
        "a=b;",
        Some("Set-Cookie writes a ';' with no attribute after it, at the end of the line; RFC 6265 § 4.1.1 follows every ';' with a cookie-av, and a user agent ignores one with nothing in it (cookie 'a')")
    )]
    #[case(
        "a=b;; Path=/",
        Some("Set-Cookie writes a ';' with no attribute after it, following 'a=b'; RFC 6265 § 4.1.1 follows every ';' with a cookie-av, and a user agent ignores one with nothing in it (cookie 'a')")
    )]
    #[case(
        "a=b; Path=/;;;",
        Some("Set-Cookie writes 3 ';' with no attribute after them: one following 'Path=/', one following another ';', one at the end of the line; RFC 6265 § 4.1.1 follows every ';' with a cookie-av, and a user agent ignores one with nothing in it (cookie 'a')")
    )]
    #[case("a=b; ; Path=/", None)]
    #[case("a=b; Path=/; Secure", None)]
    #[case("a=b", None)]
    fn every_semicolon_is_followed_by_an_attribute(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let found: Vec<String> = all_set_cookie(value)
            .into_iter()
            .filter(|v| v.violation == "cookie_attribute_empty")
            .map(|v| v.message)
            .collect();
        assert_eq!(found, Vec::from_iter(expected.map(str::to_string)));
    }

    /// Whitespace the grammar does not print beside an attribute, read by
    /// the production the attribute is: none at the edges of the pair and of
    /// a fixed form, an `SP` admitted in a `Path` value and in an attribute
    /// nothing names, a tab nowhere. The first two are counted values.
    #[rstest]
    #[case::before_the_separator(
        "a=1; SameSite=None ; Secure",
        Some("before the ';' after 'SameSite=None'")
    )]
    #[case::past_the_one_space(
        "a=1; Secure; Partitioned;  Max-Age=60",
        Some("past the one SP before 'Max-Age=60'")
    )]
    #[case::before_the_equals("a=1; Max-Age =60", Some("before the '=' in 'Max-Age =60'"))]
    #[case::after_the_equals(
        "a=1; Domain=\texample.com",
        Some("after the '=' in 'Domain=\\texample.com'")
    )]
    #[case::a_tab_ending_a_path("a=1; Path=/x\t; Secure", Some("before the ';' after 'Path=/x'"))]
    #[case::a_tab_opening_a_path("a=1; Path=\t/x", Some("after the '=' in 'Path=\\t/x'"))]
    #[case::the_pair_before_the_separator("a=1 ; Path=/", Some("before the ';' after 'a=1'"))]
    #[case::the_pair_before_its_equals("a =1; Path=/", Some("before the '=' in 'a =1'"))]
    #[case::the_pair_after_its_equals("a= 1; Path=/", Some("after the '=' in 'a= 1'"))]
    #[case::a_tab_in_an_extension("a=1; Foo=\tbar", Some("after the '=' in 'Foo=\\tbar'"))]
    // `path-value` and `extension-av` are any CHAR but the CTLs, and SP is one.
    #[case::a_space_ending_a_path("a=1; Path=/x ; Secure", None)]
    #[case::a_space_opening_a_path("a=1; Path= /x", None)]
    #[case::spaces_in_an_extension("a=1; Foo =bar ; Secure", None)]
    #[case::an_extension_opening_with_a_space("a=1;  Foo=bar", None)]
    // The date's spaces are `rfc1123-date`'s own.
    #[case::a_date("a=1; Expires=Wed, 13 Oct 2027 08:00:54 GMT", None)]
    // The line's trailing whitespace is the field value's, a tab where the
    // separator's SP belongs is that entry's, and `;;` an empty cookie-av.
    #[case::ending_the_line("a=1; Secure ", None)]
    #[case::a_tab_for_the_space("a=1;\tSecure", None)]
    #[case::an_empty_attribute("a=1; ; Secure", None)]
    #[case::conforming("a=1; Path=/; Secure; HttpOnly; SameSite=Lax", None)]
    fn whitespace_is_read_by_the_production_beside_it(
        #[case] value: &str,
        #[case] place: Option<&str>,
    ) {
        let found: Vec<String> = all_set_cookie(value)
            .into_iter()
            .filter(|v| v.violation == "cookie_attribute_whitespace_forbidden")
            .map(|v| v.message)
            .collect();
        match place {
            Some(place) => {
                assert_eq!(found.len(), 1, "{value:?}: {found:?}");
                assert!(found[0].contains(place), "{place:?} not in {}", found[0]);
                assert!(found[0].ends_with("(cookie 'a')"), "{}", found[0]);
            }
            None => assert!(found.is_empty(), "{value:?}: {found:?}"),
        }
    }

    /// The whitespace at a cookie-value's edges is § 5.2's to strip, so it is
    /// whitespace beside the pair and not an octet of the value; one inside
    /// the value is the value's, and every user agent keeps it.
    #[rstest]
    #[case::after_the_equals("a= 1", None)]
    #[case::a_tab_after_the_equals("a=\t1", None)]
    #[case::inside_the_value(
        "a=1 2",
        Some("Set-Cookie value '1 2' holds ' ', which is outside cookie-octet; a server storing arbitrary data in a cookie should encode it, for example in Base64 (cookie 'a')")
    )]
    fn a_cookie_value_is_read_without_its_edges(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let found: Vec<String> = all_set_cookie(value)
            .into_iter()
            .filter(|v| v.violation == "cookie_value_character_forbidden")
            .map(|v| v.message)
            .collect();
        assert_eq!(
            found,
            Vec::from_iter(expected.map(str::to_string)),
            "{value:?}"
        );
    }

    /// Every place on one line is named in one finding: the sender made the
    /// line, and the line is what it changes.
    #[test]
    fn whitespace_in_several_places_is_one_finding_naming_each() {
        let found: Vec<Violation> = all_set_cookie("a=1 ; Max-Age =60 ; Secure")
            .into_iter()
            .filter(|v| v.violation == "cookie_attribute_whitespace_forbidden")
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        for place in [
            "before the ';' after 'a=1'",
            "before the '=' in 'Max-Age =60'",
            "before the ';' after 'Max-Age =60'",
        ] {
            assert!(
                found[0].message.contains(place),
                "{place:?} not in {}",
                found[0].message
            );
        }
    }

    /// A tab where the space belongs is not the space, and the sentence shows
    /// the tab rather than trimming it off the attribute it names.
    #[test]
    fn a_tab_after_the_semicolon_is_not_the_space_and_is_shown() {
        let found: Vec<Violation> = all_set_cookie("a=b;\tPath=/")
            .into_iter()
            .filter(|v| v.violation == "cookie_attribute_separator_space_missing")
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            !found[0].message.contains("'Path=/'"),
            "{:?}",
            found[0].message
        );
    }

    #[test]
    fn every_cookie_on_the_response_is_answered_for() {
        use crate::test_helpers::make_test_transaction_with_response;
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("set-cookie", "a=1; Max-Age=soon"),
                ("set-cookie", "b=2; SameSite=maybe"),
            ],
        );
        let rule = CookieAttributeConsistent;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            ["cookie_max_age_malformed", "cookie_same_site_invalid"]
        );
        assert!(
            found[0].message.ends_with("(cookie 'a')"),
            "{:?}",
            found[0].message
        );
        assert!(
            found[1].message.ends_with("(cookie 'b')"),
            "{:?}",
            found[1].message
        );
    }

    /// The same entry twice on one response, which is what a repeated field
    /// makes ordinary: without the cookie's name the two findings are one
    /// sentence written twice, and an operator reading them cannot tell how
    /// many cookies they have to fix or which.
    #[test]
    fn two_findings_of_one_entry_are_told_apart_by_the_cookie() {
        use crate::test_helpers::make_test_transaction_with_response;
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("set-cookie", "session=1; SameSite=None"),
                ("set-cookie", "tracker=2; SameSite=None"),
            ],
        );
        let rule = CookieAttributeConsistent;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|v| v.violation == "cookie_secure_missing"));
        assert_ne!(found[0].message, found[1].message);
        assert!(
            found[0].message.ends_with("(cookie 'session')"),
            "{:?}",
            found[0].message
        );
        assert!(
            found[1].message.ends_with("(cookie 'tracker')"),
            "{:?}",
            found[1].message
        );
    }

    /// Two defective attributes on one cookie are two edits, and each is
    /// named by the attribute it is about.
    ///
    /// `Expires` and `Max-Age` sit beside each other in `cookie-av *( ";" SP
    /// cookie-av )`; neither is inside the other and neither is read out of
    /// the other's text. A walk that answered once for the line told an
    /// operator to fix the date and said nothing about the integer.
    #[test]
    fn two_defective_attributes_of_one_cookie_are_two_findings() {
        let found = all_set_cookie("a=b; Expires=notadate; Max-Age=xyz");
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].violation, "cookie_expires_date_malformed");
        assert!(
            found[0].message.contains("'Expires'"),
            "{:?}",
            found[0].message
        );
        assert_eq!(found[1].violation, "cookie_max_age_malformed");
        assert!(
            found[1].message.contains("'Max-Age'"),
            "{:?}",
            found[1].message
        );
        assert!(
            found.iter().all(|v| v.message.ends_with("(cookie 'a')")),
            "{found:?}"
        );
    }

    /// Three of them, so the count is a count and not the pair the fix was
    /// written against.
    #[test]
    fn three_defective_attributes_of_one_cookie_are_three_findings() {
        let found = all_set_cookie("a=b; SameSite=Bogus; Max-Age=xyz; Secure=1");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec![
                "cookie_same_site_invalid",
                "cookie_max_age_malformed",
                "cookie_flag_value_forbidden",
            ],
            "{found:?}"
        );
    }

    /// **`SameSite=` wrote no value, and its sentence says so.** It used to
    /// quote `''` back as an invalid value, a word nobody wrote; a value that
    /// is a word is still quoted.
    #[rstest]
    #[case("a=b; SameSite=", "is written with nothing after its '='")]
    #[case("a=b; SameSite= ", "is written with nothing after its '='")]
    #[case("a=b; SameSite=Bogus", "has invalid value: 'Bogus'")]
    fn an_empty_same_site_is_named_as_empty(#[case] line: &str, #[case] sentence: &str) {
        let found = all_set_cookie(line);
        assert_eq!(found.len(), 1, "{line}: {found:?}");
        assert_eq!(found[0].violation, "cookie_same_site_invalid");
        assert!(
            found[0].message.contains(sentence),
            "{line}: {}",
            found[0].message
        );
    }

    /// The other direction: a conforming cookie stays silent however many
    /// attributes it carries, so the walk collecting is not the walk reporting.
    #[test]
    fn a_conforming_cookie_with_many_attributes_is_silent() {
        assert!(all_set_cookie(
            "a=b; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Max-Age=60; \
                 Path=/; Domain=example.com; Secure; HttpOnly; SameSite=Lax"
        )
        .is_empty());
    }

    /// An attribute past a defective one is still read for the pairing that
    /// needs two of them. Before the walk collected, the `Secure` on this line
    /// was never reached — the `SameSite` returned first — and `secure_present`
    /// stayed false, so a cookie that *is* `Secure` was about to be told it was
    /// not. The finding the flag's own value draws stands; the pairing does not.
    #[test]
    fn an_attribute_after_a_defective_one_still_counts_for_the_pairing() {
        let found = all_set_cookie("a=b; SameSite=None; Secure=1");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["cookie_flag_value_forbidden"],
            "{found:?}"
        );
    }

    /// A defective `cookie-pair` still answers once: its name and its value
    /// are two readings of one production taken left to right, and the second
    /// reads octets the first has already condemned. `a@b` is outside `token`
    /// and `c,d` is outside `cookie-octet`, and only the first is reported.
    ///
    /// **The `Max-Age` is here on purpose, and it used not to be reported.**
    /// This test asserted the line's whole answer was the pair's one finding,
    /// which is the masking rather than the once-ness: answering once is a
    /// claim about the *pair*, and the attributes beside it are a separate
    /// production that answers for itself.
    #[test]
    fn a_defective_pair_answers_once() {
        let found = all_set_cookie("a@b=c,d; Max-Age=xyz");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec![
                "cookie_name_character_forbidden",
                "cookie_max_age_malformed"
            ],
            "{found:?}"
        );
    }

    /// Each of the five ways a `cookie-pair` can fail to derive, and the
    /// attributes behind it in every one of them.
    ///
    /// The pair's finding used to be the whole line's answer, so the three
    /// attribute entries below were unreachable through any of these five
    /// values — on real traffic, through the last of them: a cookie whose
    /// value is a JSON document carries DQUOTE and comma, and the hyphenated
    /// `Expires` behind it was read by nothing.
    ///
    /// **An empty line names no cookie.** It draws `set_cookie_empty` and
    /// nothing else, written as nothing or as whitespace; a line holding only
    /// a `;`, or attributes from the start, still describes a cookie with no
    /// pair, which is `cookie_pair_missing`. The lone `;` is also one with no
    /// attribute after it, and writing a pair in front would leave that.
    #[rstest]
    #[case::nothing("", &["set_cookie_empty"])]
    #[case::whitespace(" \t ", &["set_cookie_empty"])]
    #[case::a_separator_alone(";", &["cookie_pair_missing", "cookie_attribute_empty"])]
    #[case::attributes_from_the_start("; Path=/", &["cookie_pair_missing"])]
    fn an_empty_line_names_no_cookie(#[case] line: &str, #[case] expected: &[&str]) {
        let found = all_set_cookie(line);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected);
    }

    /// The sixth row is the control. Without it, five green rows would be
    /// consistent with the attributes being unreportable for some other
    /// reason.
    #[rstest]
    #[case("", "cookie_pair_missing")]
    #[case("justaname", "cookie_pair_equals_missing")]
    #[case("=v", "cookie_name_empty")]
    #[case("a b=v", "cookie_name_character_forbidden")]
    #[case(r#"a={"k":"1","j":"2"}"#, "cookie_value_character_forbidden")]
    fn a_pair_that_does_not_derive_leaves_its_attributes_readable(
        #[case] pair: &str,
        #[case] pair_defect: &str,
    ) {
        let found = all_set_cookie(&format!(
            "{pair}; Expires=Sun, 30-Aug-2026 02:23:34 GMT; Max-Age=soon; SameSite=None"
        ));
        let ids = found
            .iter()
            .map(|v| v.violation.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            ids,
            vec![
                pair_defect,
                "cookie_expires_malformed",
                "cookie_max_age_malformed",
                "cookie_secure_missing",
            ],
            "{found:?}"
        );
    }

    /// The control for the five above: the same attributes behind a pair that
    /// derives, which is where the three entries were always reachable.
    #[test]
    fn a_pair_that_derives_contributes_nothing_of_its_own() {
        let found = all_set_cookie(
            "a=v; Expires=Sun, 30-Aug-2026 02:23:34 GMT; Max-Age=soon; SameSite=None",
        );
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec![
                "cookie_expires_malformed",
                "cookie_max_age_malformed",
                "cookie_secure_missing",
            ],
            "{found:?}"
        );
    }

    /// A line with no `=` has no cookie-name to be named by, and the sentence
    /// is left as it is rather than naming a cookie called nothing.
    #[test]
    fn a_line_with_no_name_is_not_named() {
        let v = check_set_cookie("SID").expect("a finding");
        assert_eq!(v.violation, "cookie_pair_equals_missing");
        assert!(!v.message.contains("(cookie"), "{:?}", v.message);
    }

    #[rstest]
    #[case("SID=31d4d96e407aad42; Secure; HttpOnly; Path=/; SameSite=None", false)]
    #[case("sid=abcd; Path=/login; HttpOnly", false)]
    #[case("id=1; SameSite=Strict; Secure", false)]
    #[case("id=1; SameSite=None", true)]
    #[case("id=1; SameSite=none", true)]
    #[case("id=1; SameSite=Weird", true)]
    #[case("=bad; Secure", true)]
    #[case("SID=1; Max-Age=abc", true)]
    #[case("SID=1; Max-Age=10", false)]
    // § 5.2.2's first gate refuses the sign `str::parse` accepts, and no gate
    // asks how wide the DIGITs run.
    #[case("SID=1; Max-Age=+60", true)]
    #[case("SID=1; Max-Age=-", true)]
    #[case("SID=1; Max-Age=99999999999999999999", false)]
    // Read as 60 seconds, and outside § 4.1.1's numeral, which opens with a
    // non-zero digit: advice, cookie_max_age_numeral_malformed.
    #[case("SID=1; Max-Age=0060", true)]
    #[case("SID=1; Expires=NotADate", true)]
    #[case("SID=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT", false)]
    #[case("SID=1; Domain=bad host", true)]
    #[case("SID=1; Secure=1", true)]
    #[case("SID=1; HttpOnly=1", true)]
    #[case("SID=1; SameSite", true)]
    // A bare token with no `=` at all: `cookie-pair` has no alternative
    // without one, so this is not a name with an empty value -- it is no
    // cookie-pair, and the cookie is lost the same way an empty pair loses
    // it. Was silently accepted; see `cookie_pair_equals_missing` below.
    #[case("SID", true)]
    #[case("", true)]
    // `cookie-value`'s own grammar, read for the first time: a comma and a
    // raw space are both outside `cookie-octet`.
    #[case("SID=abc,def", true)]
    #[case("SID=has space", true)]
    // The DQUOTE-wrapped alternative `cookie-value` offers, legal.
    #[case("SID=\"has space\"", true)]
    #[case("SID=\"abcdef\"", false)]
    fn set_cookie_cases(#[case] value: &str, #[case] expect_violation: bool) {
        let v = check_set_cookie(value);
        if expect_violation {
            assert!(v.is_some(), "expected violation for '{}', got none", value);
        } else {
            assert!(v.is_none(), "unexpected violation for '{}': {:?}", value, v);
        }
    }

    /// Which of the two `Expires` ids a value draws, and the rule is whether a
    /// user agent can read it. Every value here but the last two was taken off
    /// the wire from a widely used origin, and each one used to be reported as
    /// naming no instant.
    #[rstest]
    // rfc1123-date, so no finding at all.
    #[case("SID=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT", None)]
    // `obs-date`, RFC 850's spelling. Every user agent reads it, and § 4.1.1
    // asked for `rfc1123-date`: the readable half. Not `http_date_obsolete`,
    // whose MUST binds a timestamp defined as HTTP-date, which `expires-av` is
    // not. This row asserted `None` for as long as the reading was a
    // recipient's, and that entry after it.
    #[case(
        "SID=1; Expires=Monday, 30-Aug-27 01:13:44 GMT",
        Some("cookie_expires_malformed")
    )]
    // `obs-date`'s other half: asctime, whose zone is implicit and whose day of
    // the month is space-padded.
    #[case(
        "SID=1; Expires=Sun Nov  6 08:49:37 1994",
        Some("cookie_expires_malformed")
    )]
    // An `obs-date` with the leap second § 5.6.7 admits and § 5.1.1 refuses.
    #[case(
        "SID=1; Expires=Saturday, 31-Dec-16 23:59:60 GMT",
        Some("cookie_expires_date_malformed")
    )]
    // The one value here that *is* an rfc1123-date: § 4.1.1 got the form it asked
    // for, and the sixth of November 1994 was a Sunday. `cookie_expires_malformed`
    // would say the form is wrong, which is the false half.
    #[case(
        "SID=1; Expires=Mon, 06 Nov 1994 08:49:37 GMT",
        Some("http_date_day_name_conflicting")
    )]
    // An `=` with nothing after it. The bare attribute is `cookie_expires_missing`
    // below; this one wrote the delimiter and then no timestamp.
    #[case("SID=1; Expires=", Some("cookie_expires_empty"))]
    // `-` is a § 5.1.1 delimiter, so this is `30 Aug 2026` to every user agent.
    #[case(
        "SID=1; Expires=Sun, 30-Aug-2026 02:23:34 GMT",
        Some("cookie_expires_malformed")
    )]
    // `year = 2*4DIGIT`, and 0-69 maps onto 20xx: this is 2027.
    #[case(
        "SID=1; Expires=Mon, 30-Aug-27 01:13:44 GMT",
        Some("cookie_expires_malformed")
    )]
    // No production matches the zone, so `UTC` is skipped and step 6 says UTC.
    #[case(
        "SID=1; Expires=Mon, 31 Aug 2026 00:16:39 UTC",
        Some("cookie_expires_malformed")
    )]
    // No time, no month, no year: § 5.1.1 fails too, so it names no instant.
    #[case("SID=1; Expires=NotADate", Some("cookie_expires_date_malformed"))]
    // § 5.1.1 tokenizes this fine and then step 5 rejects the day-of-month.
    #[case(
        "SID=1; Expires=Sun, 32 Aug 2026 00:31:33 GMT",
        Some("cookie_expires_date_malformed")
    )]
    // And the year floor, which is § 5.1.1's own and not the grammar's.
    #[case(
        "SID=1; Expires=Sun, 30-Aug-1500 02:23:34 GMT",
        Some("cookie_expires_date_malformed")
    )]
    // Step 6's abort, which no bound in step 5 can state: every field is in
    // range and the six of them name no day. A user agent fails to parse these
    // and ignores the attribute, so the cookie it was given an expiry for
    // becomes a session cookie — which is `cookie_expires_date_malformed`'s
    // subject and not `cookie_expires_malformed`'s.
    #[case(
        "SID=1; Expires=Sat, 31-Feb-2026 00:00:00 GMT",
        Some("cookie_expires_date_malformed")
    )]
    #[case(
        "SID=1; Expires=Fri, 31-Apr-2026 00:00:00 GMT",
        Some("cookie_expires_date_malformed")
    )]
    // A common year has no 29 February; the leap year below does, and the same
    // reading has to keep it readable.
    #[case(
        "SID=1; Expires=Sun, 29-Feb-2027 00:00:00 GMT",
        Some("cookie_expires_date_malformed")
    )]
    #[case(
        "SID=1; Expires=Thu, 29-Feb-2024 00:00:00 GMT",
        Some("cookie_expires_malformed")
    )]
    // A year before the Unix epoch is an `rfc1123-date` and § 5.1.1 reads it:
    // the year floor there is 1601.
    #[case("SID=1; Expires=Wed, 31 Dec 1969 23:59:59 GMT", None)]
    #[case("SID=1; Expires=Mon, 01 Jan 1900 00:00:00 GMT", None)]
    // And before 1900, which is RFC 5322's floor and not RFC 2616's: still an
    // `rfc1123-date`. § 5.1.1 reads 1899 as itself and 0001 as 2001.
    #[case("SID=1; Expires=Sun, 31 Dec 1899 23:59:59 GMT", None)]
    #[case("SID=1; Expires=Mon, 01 Jan 0001 00:00:00 GMT", None)]
    // Both: a year RFC 2616 admits, and a leap second it does not.
    #[case(
        "SID=1; Expires=Sun, 31 Dec 1899 23:59:60 GMT",
        Some("cookie_expires_date_malformed")
    )]
    // The first of January 0001 was a Monday, so this one names a weekday its
    // date does not fall on, as the 1994 row above does.
    #[case(
        "SID=1; Expires=Sun, 01 Jan 0001 00:00:00 GMT",
        Some("http_date_day_name_conflicting")
    )]
    // § 5.1.1's own floor, under a form § 4.1.1 admits: the attribute is lost.
    #[case(
        "SID=1; Expires=Sat, 01 Jan 1600 00:00:00 GMT",
        Some("cookie_expires_date_malformed")
    )]
    // The leap second is an HTTP-date and not an `rfc1123-date`, and step 5
    // refuses it, so the cookie lasts for the session.
    #[case(
        "SID=1; Expires=Sat, 31 Dec 2016 23:59:60 GMT",
        Some("cookie_expires_date_malformed")
    )]
    // A day September does not have, in the form § 4.1.1 asked for: § 5.1.1
    // finds no such date, and the attribute is lost.
    #[case(
        "SID=1; Expires=Thu, 31 Sep 2026 07:38:00 GMT",
        Some("cookie_expires_date_malformed")
    )]
    // A two-digit year is § 5.1.1's, 70 to 99 in the 1900s, and not § 5.6.7's
    // window, which reads 70 as 2070 today: the epoch-deletion idiom names
    // 1970's weekday and is only an obsolete spelling, and a Friday in
    // September 1970 is a weekday its date does not fall on.
    #[case(
        "SID=1; Expires=Thursday, 01-Jan-70 00:00:00 GMT",
        Some("cookie_expires_malformed")
    )]
    #[case(
        "SID=1; Expires=Friday, 26-Sep-70 10:00:00 GMT",
        Some("http_date_day_name_conflicting")
    )]
    fn expires_reports_what_a_user_agent_can_read(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let found = check_set_cookie(value);
        match expected {
            None => assert!(
                found.is_none(),
                "unexpected violation for '{value}': {found:?}"
            ),
            Some(id) => {
                let found =
                    found.unwrap_or_else(|| panic!("expected {id} for '{value}', got none"));
                assert_eq!(found.violation, id, "wrong id for '{value}'");
            }
        }
    }

    /// A wrong weekday costs a user agent nothing, and the finding says so
    /// beside the repair.
    #[test]
    fn a_wrong_weekday_says_the_cookie_expires_as_written() {
        let found =
            check_set_cookie("SID=1; Expires=Sun, 01 Jan 2027 00:00:00 GMT").expect("a finding");
        assert_eq!(found.violation, "http_date_day_name_conflicting");
        assert!(
            found
                .message
                .contains("so write 'Fri, 01 Jan 2027 00:00:00 GMT'"),
            "{}",
            found.message
        );
        assert!(
            found
                .message
                .contains("changes nothing about when the cookie expires"),
            "{}",
            found.message
        );
    }

    /// A year § 5.1.1 refuses, in the form § 4.1.1 asked for: the finding says
    /// which of the two refused it, and not that the value is no date.
    #[test]
    fn a_year_before_1601_names_the_algorithm_that_refuses_it() {
        let found =
            check_set_cookie("SID=1; Expires=Sat, 01 Jan 1600 00:00:00 GMT").expect("a finding");
        assert!(found.message.contains("is an rfc1123-date"), "{found:?}");
        assert!(found.message.contains("before 1601"), "{found:?}");
    }

    /// The three attributes this rule reads that take a value, each written as
    /// a bare name with no `=` behind it — the shape § 5.2 gives an empty attribute-value, and
    /// the sender gets none of what they asked for.
    ///
    /// `Path` and `Domain` written bare are their own rules' findings, asserted
    /// beside the empty values below.
    ///
    /// One row per attribute because they are independent branches and
    /// were not equally written: `Path`, `Domain` and `SameSite` had a case
    /// apiece asserting only that *something* was reported, and `Expires` and
    /// `Max-Age` had none at all — their only coverage of an absent value was a
    /// malformed *value*, which reaches a different branch entirely. Asserting
    /// the id rather than a boolean is what makes each row say which branch
    /// ran: every value here has a defective cookie-pair reading and a grammar
    /// reading standing ready to answer instead.
    #[rstest]
    #[case("SID=1; Expires", "cookie_expires_missing")]
    #[case("SID=1; Max-Age", "cookie_max_age_missing")]
    #[case("SID=1; SameSite", "cookie_same_site_missing")]
    fn an_attribute_written_with_no_value_says_which_one(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let found = check_set_cookie(value)
            .unwrap_or_else(|| panic!("expected {expected} for '{value}', got none"));
        assert_eq!(found.violation, expected, "wrong id for '{value}'");
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = CookieAttributeConsistent;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules.insert(
            "cookie_attribute_consistent".into(),
            toml::Value::Table(table),
        );

        // validate should succeed without error
        rule.prepare(&cfg)?;
        Ok(())
    }

    #[test]
    fn an_obs_text_octet_is_read_where_it_lands() -> anyhow::Result<()> {
        use crate::http_transaction::ResponseInfo;
        use crate::test_helpers::make_test_transaction;
        use hyper::header::HeaderValue;

        let mut tx = make_test_transaction();
        tx.response = Some(ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hyper::HeaderMap::new(),

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        // A field line holding an octet above %x7F, in the cookie-name half
        // of an otherwise well-formed pair -- the `=` is what keeps this test
        // about the name's own character class rather than about the missing
        // `=` `cookie_pair_equals_missing` now reports first for a bare
        // octet with none.
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .append("set-cookie", HeaderValue::from_bytes(&[0xff, b'=', b'1'])?);

        let rule = CookieAttributeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        // The octet is in the cookie-name, and that is what the finding says
        // now: § 4.1.1 writes the name as a `token`, so an octet above %x7F is
        // a character it does not admit. The verdict this replaces named the
        // field's encoding and stopped before the name was read.
        //
        // The name is also what the finding is about, so it is named twice —
        // once as the character that is wrong and once as the cookie the wrong
        // character belongs to. That reads oddly for a one-octet name and is
        // exactly right beside a second cookie on the same response, which is
        // the case the suffix exists for.
        let v = v.expect("a finding");
        assert_eq!(
            v.message,
            "Set-Cookie cookie-name holds 0xFF, which is not a `tchar`, so it derives from no `token` (cookie '\u{ff}')"
        );
        Ok(())
    }

    /// § 4.1.1 writes `cookie-name = token` and its grammar as a SHOULD NOT,
    /// so the name reports under the cookie subject's entry, at its level, and
    /// not under `token`'s, which states RFC 9110 § 2.2's MUST NOT.
    #[test]
    fn invalid_cookie_name_token_reports_char() {
        let v = check_set_cookie("N@ME=1; Secure").expect("a finding");
        assert_eq!(v.violation, "cookie_name_character_forbidden");
        assert_eq!(v.severity, crate::lint::Severity::Warn);
        assert!(v.message.contains("holds '@'"), "{}", v.message);
    }

    /// `cookie_pair_valid` declares this id on the request side; this is the
    /// same id reported here, on `Set-Cookie`, for the same production.
    #[test]
    fn a_bare_token_with_no_equals_is_no_cookie_pair() {
        let v = check_set_cookie("SID").expect("a finding");
        assert_eq!(v.violation, "cookie_pair_equals_missing");
    }

    /// The other half of `cookie-pair` that had never been read: `Set-Cookie`
    /// validated `cookie-name` and skipped `cookie-value` entirely.
    #[test]
    fn a_cookie_value_octet_outside_cookie_octet_is_reported() {
        let v = check_set_cookie("SID=abc,def").expect("a finding");
        assert_eq!(v.violation, "cookie_value_character_forbidden");
        assert!(v.message.contains("','"), "{}", v.message);
    }

    /// The DQUOTE-wrapped alternative `cookie-value` offers is read the same
    /// way on both sides of the cookie: legal when its content is, illegal
    /// when a forbidden octet -- here, the space -- is inside the quotes too.
    #[test]
    fn a_quoted_cookie_value_is_read_inside_its_quotes() {
        assert!(check_set_cookie("SID=\"abcdef\"").is_none());
        let v = check_set_cookie("SID=\"has space\"").expect("a finding");
        assert_eq!(v.violation, "cookie_value_character_forbidden");
    }

    #[test]
    fn unknown_attribute_is_ignored() {
        // Unknown attribute 'Foo=bar' should not cause a violation
        let v = check_set_cookie("id=1; Foo=bar");
        assert!(v.is_none());
    }

    /// `Version` and `Comment` are the two attributes RFC 2109 gave the field
    /// and RFC 6265 left out: each is reported once, quoted as written,
    /// whatever case it is spelled in and whether or not it carries a value.
    /// An attribute nobody defined is not retired, RFC 2965's `Set-Cookie2`
    /// attributes were never this field's, and the four RFC 6265 kept are not
    /// either.
    #[rstest]
    #[case("a=1; Version=1", &["'Version=1'"])]
    #[case("a=1; version=1; Path=/", &["'version=1'"])]
    #[case("a=1; Comment=\"for privacy\"", &["'Comment=\"for privacy\"'"])]
    #[case("a=1; Version=1; Comment=x", &["'Version=1'", "'Comment=x'"])]
    #[case("a=1; Version", &["'Version'"])]
    #[case("a=1; Foo=bar", &[])]
    #[case("a=1; CommentURL=http://x.test/; Discard; Port=80", &[])]
    #[case("a=1; Path=/; Domain=example.com; Max-Age=60; Secure", &[])]
    fn an_attribute_rfc_2109_defined_and_rfc_6265_left_out(
        #[case] value: &str,
        #[case] quoted: &[&str],
    ) {
        let found: Vec<_> = all_set_cookie(value)
            .into_iter()
            .filter(|v| v.violation == "cookie_attribute_obsolete")
            .collect();
        assert_eq!(found.len(), quoted.len(), "{found:?}");
        for (v, attribute) in found.iter().zip(quoted) {
            assert!(
                v.message
                    .starts_with(&format!("Set-Cookie attribute {attribute} is RFC 2109's")),
                "{}",
                v.message
            );
        }
    }

    #[test]
    fn trailing_empty_attribute_ignored_and_path_ok() {
        // Trailing empty attribute should be skipped; Path value trimmed and checked
        let v = check_set_cookie("SID=1; ; Path= /home ");
        assert!(v.is_none());
    }

    #[test]
    fn secure_with_empty_value_is_accepted_but_secure_with_value_reports() {
        // Secure= (empty) is accepted by current implementation
        let v_ok = check_set_cookie("SID=1; Secure=");
        assert!(v_ok.is_none());

        // Secure=1 with a value is a violation (already covered in parametrized cases)
        let v_bad = check_set_cookie("SID=1; Secure=1");
        assert!(v_bad.is_some());
    }

    #[test]
    fn cookie_value_with_equals_is_valid() {
        // Cookie value containing '=' characters should be accepted
        let v = check_set_cookie("SID=abc=def; Path=/");
        assert!(v.is_none());
    }

    #[test]
    fn multiple_set_cookie_headers_one_invalid_reports_violation() -> anyhow::Result<()> {
        use crate::http_transaction::ResponseInfo;
        use crate::test_helpers::make_test_transaction;
        use hyper::header::HeaderValue;

        let mut tx = make_test_transaction();
        tx.response = Some(ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hyper::HeaderMap::new(),

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        // Append a valid and an invalid Set-Cookie header
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .append("set-cookie", HeaderValue::from_static("SID=1; Path=/"));
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .append("set-cookie", HeaderValue::from_static("=bad; Secure"));

        let rule = CookieAttributeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        Ok(())
    }

    #[test]
    fn samesite_requires_value_reports_message() {
        let v = check_set_cookie("SID=1; SameSite");
        assert!(v.is_some());
        let msg = v.unwrap().message;
        assert!(
            msg.contains("is written with no value") && msg.contains("the default enforcement")
        );
    }

    #[test]
    fn lone_semicolon_is_missing_cookie_pair() {
        let v = check_set_cookie("; Secure");
        assert!(v.is_some());
        let msg = v.unwrap().message;
        assert!(msg.contains("carries no cookie-pair") && msg.contains("so it sets no cookie"));
    }

    /// **A `Path` or `Domain` value is one finding, and it is its own rule's.**
    /// This rule used to read both attributes as far as their presence, their
    /// emptiness, their first character and a space, and answered with the ids
    /// `cookie_path_valid` and `cookie_domain_valid` answer with: every value
    /// below drew one entry twice. Those rules read the attribute in full and
    /// keep it, so this one is asserted silent on each value under any of
    /// those ids, and the neighbour asserted to draw it.
    ///
    /// The ids themselves are the split the catalogue makes for both
    /// attributes alike: `Path=` and `Domain=` are their `_empty` entries,
    /// kept apart from the bare attribute's `_missing` because the operator's
    /// fix differs; the leading-slash entry is about a first character, which
    /// an empty value does not have.
    #[rstest]
    #[case("SID=1; Domain=", "cookie_domain_empty")]
    #[case("SID=1; Domain", "cookie_domain_missing")]
    #[case(
        "SID=1; Domain=exa mple.com",
        "domain_name_whitespace_or_control_forbidden"
    )]
    #[case("SID=1; Path=", "cookie_path_empty")]
    #[case("SID=1; Path", "cookie_path_missing")]
    #[case("SID=1; PATH", "cookie_path_missing")]
    #[case("SID=1; Path=x", "cookie_path_leading_slash_missing")]
    fn a_path_or_domain_value_is_its_own_rules_finding(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        const THEIRS: &[&str] = &[
            "cookie_path_missing",
            "cookie_path_empty",
            "cookie_path_leading_slash_missing",
            "cookie_domain_missing",
            "cookie_domain_empty",
            "domain_name_whitespace_or_control_forbidden",
        ];
        let here: Vec<_> = all_set_cookie(value)
            .into_iter()
            .map(|v| v.violation)
            .filter(|id| THEIRS.contains(&id.as_str()))
            .collect();
        assert!(here.is_empty(), "{value}: {here:?}");

        let owner: &dyn crate::rules::Rule = if value.to_ascii_lowercase().contains("path") {
            &crate::rules::cookie_path_valid::CookiePathValid
        } else {
            &crate::rules::cookie_domain_valid::CookieDomainValid
        };
        let tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("set-cookie", value)]);
        let theirs: Vec<_> = crate::test_helpers::run_rule_all(
            owner,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[owner.id()]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(theirs, [expected], "{value}");
    }

    /// The two entries this rule may not reach, stated as the negative so a
    /// return to either shape fails here rather than in a report. `Domain=`
    /// and `Domain=.` are `cookie_domain_empty`'s values and are reached by
    /// the rule that reads the domain, which is a different one; the
    /// leading-slash claim is about a character that an empty value does not
    /// have.
    #[test]
    fn an_empty_value_is_never_named_as_a_value_of_the_wrong_shape() {
        for line in ["SID=1; Domain=", "SID=1; Domain=."] {
            for v in all_set_cookie(line) {
                assert_ne!(v.violation, "cookie_domain_empty", "{line}: {}", v.message);
            }
        }
        for v in all_set_cookie("SID=1; Path=") {
            assert_ne!(
                v.violation, "cookie_path_leading_slash_missing",
                "an empty Path has no first character: {}",
                v.message
            );
        }
    }

    /// Every finding a response's `Set-Cookie` lines draw, as ids.
    fn ids_for_lines(lines: &[&str]) -> Vec<String> {
        use crate::test_helpers::make_test_transaction_with_response;
        let headers: Vec<(&str, &str)> = lines.iter().map(|l| ("set-cookie", *l)).collect();
        let tx = make_test_transaction_with_response(200, &headers);
        let rule = CookieAttributeConsistent;
        crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect()
    }

    /// A name the line gives twice, whatever case each occurrence is spelled
    /// in and whether or not the name is one § 4.1.1 defines; and the lines
    /// that give each name once.
    #[rstest]
    #[case::two_spellings("a=b; Path=/; Max-Age=60; path=/", 1)]
    #[case::values_differ("a=b; Max-Age=0; Max-Age=3600", 1)]
    #[case::a_flag("a=b; HttpOnly; httponly", 1)]
    #[case::an_extension("a=b; Priority=High; Priority=Low", 1)]
    #[case::three_times_is_one_finding("a=b; Path=/; Path=/; PATH=/", 1)]
    #[case::two_names_twice("a=b; Path=/; Secure; path=/x; secure", 2)]
    #[case::each_once("a=b; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Lax", 0)]
    #[case::expires_and_max_age("a=b; Expires=Sun, 06 Nov 2044 08:49:37 GMT; Max-Age=60", 0)]
    #[case::stray_semicolons("a=b; ; Path=/;", 0)]
    fn an_attribute_name_written_twice(#[case] line: &str, #[case] findings: usize) {
        let ids = ids_for_lines(&[line]);
        let drawn = ids
            .iter()
            .filter(|id| *id == "cookie_attribute_duplicated")
            .count();
        assert_eq!(drawn, findings, "{line}: {ids:?}");
    }

    #[test]
    fn a_repeated_attribute_is_quoted_as_written() {
        let found = all_set_cookie("lmd=1; Path=/; max-age=60; path=/");
        let v = found
            .iter()
            .find(|v| v.violation == "cookie_attribute_duplicated")
            .expect("Path written twice");
        assert_eq!(
            v.message,
            "Set-Cookie writes one attribute 2 times: 'Path=/', 'path=/'; a user agent takes a repeated attribute's value from the last of them, so the earlier ones have no effect (cookie 'lmd')"
        );
    }

    /// A cookie-name set on two lines, under one scope or two; and names that
    /// differ, including only in case, which are two cookies.
    #[rstest]
    #[case::same_scope(&["a=1; Path=/", "a=2; Path=/"], 1)]
    #[case::two_paths(&["a=1; Path=/", "a=2; Path=/x"], 1)]
    #[case::three_lines_one_finding(&["a=1", "a=2", "a=3"], 1)]
    #[case::two_names_each_twice(&["a=1", "b=1", "a=2", "b=2"], 2)]
    #[case::two_names(&["a=1; Path=/", "b=2; Path=/"], 0)]
    #[case::names_differ_in_case(&["a=1; Path=/", "A=2; Path=/"], 0)]
    #[case::no_name_to_compare(&["=1", "=2"], 0)]
    fn a_cookie_name_on_more_than_one_line(#[case] lines: &[&str], #[case] findings: usize) {
        let ids = ids_for_lines(lines);
        let drawn = ids
            .iter()
            .filter(|id| *id == "cookie_name_duplicated")
            .count();
        assert_eq!(drawn, findings, "{lines:?}: {ids:?}");
    }

    #[test]
    fn a_repeated_cookie_name_quotes_each_value() {
        use crate::test_helpers::make_test_transaction_with_response;
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("set-cookie", "is_gdpr_b=CPLgFhD1nAMoAg==; Path=/"),
                ("set-cookie", "other=1"),
                ("set-cookie", "is_gdpr_b=CPLgFhD1nAM=; Path=/"),
            ],
        );
        let rule = CookieAttributeConsistent;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = found
            .iter()
            .find(|v| v.violation == "cookie_name_duplicated")
            .expect("is_gdpr_b set twice");
        assert_eq!(
            v.message,
            "The response sets cookie 'is_gdpr_b' on 2 Set-Cookie lines, with the values 'CPLgFhD1nAMoAg==', 'CPLgFhD1nAM='; a user agent stores them in order, and a line with an earlier one's domain and path replaces it, so under one scope only the last value is kept"
        );
    }

    /// The value is quoted as written: an octet above %x7F that `str::trim`
    /// would take for whitespace stays in it.
    #[test]
    fn a_repeated_cookie_name_keeps_the_octets_of_its_values() -> anyhow::Result<()> {
        use crate::test_helpers::make_test_transaction_with_response;
        use hyper::header::HeaderValue;
        let mut tx = make_test_transaction_with_response(200, &[("set-cookie", "a=2")]);
        let headers = &mut tx.response.as_mut().unwrap().headers;
        let first = headers.remove("set-cookie").unwrap();
        headers.append("set-cookie", HeaderValue::from_bytes(b"a=1\xa0")?);
        headers.append("set-cookie", first);
        let rule = CookieAttributeConsistent;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = found
            .iter()
            .find(|v| v.violation == "cookie_name_duplicated")
            .expect("a set twice");
        assert!(v.message.contains("'1\\u{a0}', '2'"), "{}", v.message);
        Ok(())
    }

    /// An octet `str::trim` takes for whitespace and § 5.2's WSP does not is
    /// part of the segment it ends or starts, and draws what it would draw
    /// anywhere else in it.
    #[rstest]
    #[case::value_tail(b"a=1\xa0", "cookie_value_character_forbidden")]
    #[case::value_tail_x85(b"a=1\x85", "cookie_value_character_forbidden")]
    #[case::name_lead(b"\xa0a=1", "cookie_name_character_forbidden")]
    fn an_obs_text_octet_at_a_segment_edge_is_read(
        #[case] line: &[u8],
        #[case] expected: &str,
    ) -> anyhow::Result<()> {
        use crate::test_helpers::make_test_transaction_with_response;
        use hyper::header::HeaderValue;
        let mut tx = make_test_transaction_with_response(200, &[]);
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .append("set-cookie", HeaderValue::from_bytes(line)?);
        let rule = CookieAttributeConsistent;
        let ids: Vec<String> = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert!(ids.iter().any(|i| i == expected), "{line:?}: {ids:?}");
        Ok(())
    }

    /// The octet a value fails on is named, not printed: %xA0 printed as
    /// itself reads as the space it is not, and an operator looking for a
    /// space in the value finds none.
    #[test]
    fn a_value_octet_is_named_rather_than_printed() -> anyhow::Result<()> {
        use crate::test_helpers::make_test_transaction_with_response;
        use hyper::header::HeaderValue;
        let mut tx = make_test_transaction_with_response(200, &[]);
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .append("set-cookie", HeaderValue::from_bytes(b"a=1\xa0")?);
        let rule = CookieAttributeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, "cookie_value_character_forbidden");
        assert!(v.message.contains("holds 0xA0"), "{}", v.message);
        Ok(())
    }

    /// § 5.2.2 reads a sign, a zero and a leading zero, and § 4.1.1's numeral
    /// refuses each: the advice says what was read. A numeral opening with a
    /// non-zero digit is the grammar's, and the unreadable one is the other
    /// entry's.
    #[rstest]
    #[case("SID=1; Max-Age=-10", Some(("cookie_max_age_numeral_malformed", "a sign")))]
    #[case("SID=; Max-Age=0", Some(("cookie_max_age_numeral_malformed", "a zero")))]
    #[case("SID=1; Max-Age=060", Some(("cookie_max_age_numeral_malformed", "reads it as 60 seconds")))]
    #[case("SID=1; Max-Age=-0", Some(("cookie_max_age_numeral_malformed", "expires the cookie at once")))]
    #[case("SID=1; Max-Age=60", None)]
    #[case("SID=1; Max-Age=+60", Some(("cookie_max_age_malformed", "'+'")))]
    fn a_max_age_is_read_and_measured_against_the_senders_numeral(
        #[case] line: &str,
        #[case] owed: Option<(&str, &str)>,
    ) {
        let v = check_set_cookie(line);
        match owed {
            None => assert!(v.is_none(), "{line}: {v:?}"),
            Some((id, says)) => {
                let v = v.unwrap_or_else(|| panic!("{line}: nothing"));
                assert_eq!(v.violation, id, "{line}");
                assert!(v.message.contains(says), "{line}: {}", v.message);
            }
        }
    }

    /// § 5.7's public-suffix step, for the single label it needs no list for:
    /// refused unless it is the request host itself, and a domain with a dot is
    /// not read here.
    #[rstest]
    #[case("http://shop.example.com/", "id=1; Path=/; Domain=com", true)]
    #[case("http://shop.example.com/", "id=1; Path=/; Domain=.COM", true)]
    #[case("http://shop.example.com/", "id=1; Path=/; Domain=example.com", false)]
    #[case("http://localhost/", "id=1; Path=/; Domain=localhost", false)]
    fn a_single_label_domain_is_a_public_suffix(
        #[case] uri: &str,
        #[case] line: &str,
        #[case] reported: bool,
    ) {
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("set-cookie", line)]);
        tx.request.uri = uri.into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "host",
            uri.trim_start_matches("http://").trim_end_matches('/'),
        )]);
        let found = crate::test_helpers::run_rule_all(
            &CookieAttributeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_attribute_consistent",
            ]),
        )
        .into_iter()
        .filter(|v| v.violation == "cookie_domain_invalid")
        .count();
        assert_eq!(found, usize::from(reported), "{uri} {line}");
    }
}
