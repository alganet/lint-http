// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `NEL` defects — the four ways a network error logging policy is discarded
//! whole, and the transport it is never registered over.
//!
//! **Every entry here costs the entire policy, and that is § 4.2's doing.** The
//! algorithm is a sequence of *abort these steps*: one member of the wrong type
//! and the user agent registers nothing at all, so the origin's error reporting
//! is off and no report says so. That is the same harm
//! [`structured_fields`](crate::violations::structured_fields) states for a
//! field a Structured Fields parse refuses, and the wording here is deliberately
//! its sibling — the finding is not that a member is wrong, it is that the
//! policy is gone.
//!
//! **The field's syntax is not this document's.** § 4.2 hands parsing to
//! Section 4 of HTTP-JFV, which combines the field lines, wraps them in `[` and
//! `]` and runs a JSON parser over the result — so the value is a *list* of
//! objects and only the first is read, and a bare object is that list with one
//! element. `nel_malformed` is that step's failure and carries `Grammar`; the
//! other three quote a `MUST` or a `REQUIRED` of NEL's own and carry `Must`.
//! Both land at `error`, and the split records which evidence each rests on.
//!
//! **`max_age` of 0 is not a defective policy but a withdrawal**, and it is why
//! `nel_report_to_missing` is conditional. § 4.2 removes any cached policy for
//! the origin at that point and *skips the remaining steps*, so the member
//! § 4.1.1 calls REQUIRED is expressly optional there — its own sentence says
//! so, "OPTIONAL if the intent is to remove a previous registration".
//!
//! **One member has no entry at all.** § 4.1.3 says a value of
//! `include_subdomains` that is not `true` simply does not enable the policy
//! for subdomains; no step aborts on it and nothing is discarded, so a
//! non-boolean there is not a finding however wrong it looks beside the others.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field's own production, and the two sentences that bound what an array
/// element has to be.
pub const NEL_4_1: SpecRef = SpecRef {
    spec: "Network Error Logging",
    section: Some("4.1"),
    url: "https://www.w3.org/TR/network-error-logging/#nel-response-header",
    note: "NEL response header — `NEL = json-field-value`, the array of JSON objects it is interpreted as, and the MUST that a valid field carries one object with every REQUIRED member",
};

/// The header, and the parse it defers to another document for.
pub const NEL_4_2: SpecRef = SpecRef {
    spec: "Network Error Logging",
    section: Some("4.2"),
    url: "https://www.w3.org/TR/network-error-logging/#process-policy-headers",
    note: "Process policy headers — the sequence of *abort these steps* that makes any one of these defects cost the whole policy, and the `max_age` of 0 that removes it and skips the rest",
};

/// `report_to`: required to register a policy, optional to remove one.
pub const NEL_4_1_1: SpecRef = SpecRef {
    spec: "Network Error Logging",
    section: Some("4.1.1"),
    url: "https://www.w3.org/TR/network-error-logging/#the-report_to-member",
    note: "The report_to member — REQUIRED to register a NEL policy, OPTIONAL to remove one, and a MUST that its value is a string",
};

/// `max_age`: required, a non-negative integer, and 0 means remove.
pub const NEL_4_1_2: SpecRef = SpecRef {
    spec: "Network Error Logging",
    section: Some("4.1.2"),
    url: "https://www.w3.org/TR/network-error-logging/#the-max_age-member",
    note: "The max_age member — REQUIRED, a MUST that its value is a non-negative integer, and the 0 that removes the policy",
};

/// The two sampling rates, and the closed interval their values live in.
pub const NEL_4_1_4: SpecRef = SpecRef {
    spec: "Network Error Logging",
    section: Some("4.1.4"),
    url: "https://www.w3.org/TR/network-error-logging/#the-success_fraction-member",
    note: "The success_fraction member — a MUST that its value is a number between 0.0 and 1.0 inclusive, \"any other value will result in a parse error\"",
};

/// The other sampling rate, written in the same words.
pub const NEL_4_1_5: SpecRef = SpecRef {
    spec: "Network Error Logging",
    section: Some("4.1.5"),
    url: "https://www.w3.org/TR/network-error-logging/#the-failure_fraction-member",
    note:
        "The failure_fraction member — the same MUST as success_fraction, for the other direction",
};

/// The two header-name lists a report may carry.
pub const NEL_4_1_6: SpecRef = SpecRef {
    spec: "Network Error Logging",
    section: Some("4.1.6"),
    url: "https://www.w3.org/TR/network-error-logging/#the-request_headers-member",
    note: "The request_headers member — a MUST that its value is a list of strings; `response_headers` in § 4.1.7 is the same sentence",
};

/// Where the field's syntax actually lives, pinned to the revision NEL names.
pub const JFV_4: SpecRef = SpecRef {
    spec: "draft-reschke-http-jfv-07",
    section: Some("4"),
    url: "https://datatracker.ietf.org/doc/html/draft-reschke-http-jfv-07#section-4",
    note: "Recipient Requirements — combine the field lines, add a leading \"[\" and a trailing \"]\", run a JSON parser; pinned to -07 because the unversioned draft is now a stub with no § 4 in it",
};

defects! {
    /// A `NEL` field value that does not parse as HTTP-JFV's list of JSON
    /// objects, or that parses to an empty list.
    ///
    /// **The whole policy goes, not the malformed part.** § 4.2's third step
    /// aborts on a parse error or an empty list, before any member is looked
    /// at, so the origin registers no network error logging at all and the
    /// response that carried the field is indistinguishable from one that
    /// never had it.
    ///
    /// **What a real origin gets wrong is the string delimiter**: JSON writes
    /// a string with DQUOTE and an apostrophe starts nothing, so
    /// `{'report_to':'default'}` is refused entire. That is the same mistake
    /// `structured_field_malformed` reports on `Reporting-Endpoints`, in the
    /// same corner of the same deployments.
    ///
    /// **A list of two is not this defect.** § 4 wraps the value in brackets,
    /// so the comma form is a well-formed list; § 4.2 reads its first element
    /// and ignores the rest, which is a policy that says less than its author
    /// meant and not a value a recipient refuses.
    ///
    /// `Grammar`, and the production is NEL's own: § 4.1 writes
    /// `NEL = json-field-value` and says the value is interpreted as an array
    /// of JSON objects. A value that survives neither derives from that
    /// production, and the delegated algorithm below is how it is decided.
    ///
    // cite(Network Error Logging § 4.1, label: NEL grammar): "NEL = json-field-value"
    // cite(Network Error Logging § 4.1): "The header's value is interpreted as an array of JSON objects, as defined"
    // cite(Network Error Logging § 4.2): "Let list be the result of executing the algorithm defined in Section 4 of [HTTP-JFV] on header. If that algorithm results in an error, or if list is empty, abort these steps."
    // cite(draft-reschke-http-jfv-07 § 4): "add a leading begin-array ("[") octet and a trailing end-array ("]") octet, then"
    NEL_MALFORMED = {
        id: "nel_malformed",
        title: "NEL does not parse, so the origin registers no policy",
        message: "",
        default_severity: Severity::Error,
        spec: &[NEL_4_1, NEL_4_2, JFV_4],
        strength: Strength::Grammar,
    }

    /// A `NEL` policy object with no `max_age` member.
    ///
    /// § 4.1.2 calls it REQUIRED and § 4.2 aborts where it is absent, so a
    /// policy without it is not a policy with a default lifetime — it is no
    /// policy.
    ///
    /// **Absence only.** A `max_age` a sender wrote and got wrong is
    /// [`NEL_MEMBER_INVALID`], because this entry's title is a claim about the
    /// value and a member that is present contradicts it.
    ///
    // cite(Network Error Logging § 4.2): "If item has no member named max_age, or that member's value is not a number, abort these steps."
    // cite(Network Error Logging § 4.1.2): "The REQUIRED max_age member specifies the"
    NEL_MAX_AGE_MISSING = {
        id: "nel_max_age_missing",
        title: "NEL states no max_age, and the policy is discarded",
        message: "",
        default_severity: Severity::Error,
        spec: &[NEL_4_1_2, NEL_4_2],
        strength: Strength::Must,
    }

    /// A `NEL` policy that registers a lifetime and names no endpoint group to
    /// send reports to.
    ///
    /// **Conditional on `max_age`, and the condition is the whole entry.**
    /// § 4.2 removes any cached policy for the origin when the value of
    /// `max_age` is 0 -- `0.0` included, since a JSON number is read by its
    /// value -- and skips every remaining step, so nothing asks for `report_to` there —
    /// § 4.1.1 says as much in its own sentence, REQUIRED to register and
    /// OPTIONAL to remove. Asking unconditionally would report the documented
    /// way to withdraw a policy.
    ///
    /// **Absence only**, for [`NEL_MAX_AGE_MISSING`]'s reason.
    ///
    // cite(Network Error Logging § 4.2): "If item has no member named report_to, or that member's value is not a string, abort these steps."
    // cite(Network Error Logging § 4.1.1): "The report_to member is REQUIRED to register a NEL policy,"
    NEL_REPORT_TO_MISSING = {
        id: "nel_report_to_missing",
        title: "NEL registers a policy and names no endpoint group",
        message: "",
        default_severity: Severity::Error,
        spec: &[NEL_4_1_1, NEL_4_2],
        strength: Strength::Must,
    }

    /// A `NEL` member a sender wrote whose value is not what its own section
    /// requires — a `max_age` that is not a non-negative integer, a
    /// `report_to` that is not a string, a sampling fraction outside the
    /// closed interval `0.0` to `1.0`, or a header list that is not a list of
    /// strings.
    ///
    /// **One entry, because there is one repair**: give the member the value
    /// its definition prints. The message names which member and what it
    /// should have been, which is the half only the reading knows — the same
    /// division `structured_field_malformed` makes, and the reason that entry
    /// is one id for every way a Structured Field can fail.
    ///
    /// **Separate from the two `_missing` entries beside it, and that is not
    /// tidiness.** A `_missing` id is a claim about the value: told about a
    /// `max_age` of `-1`, it would name a member the sender did write and send
    /// its reader looking for an absence that is not there.
    ///
    /// **`max_age` is stricter here than the recipient's algorithm is.** § 4.2
    /// aborts only where the value "is not a number", which `1.5` is; § 4.1.2
    /// binds the *sender* to a non-negative integer, and it is the sender this
    /// catalogue reports. A fraction of a second of policy lifetime is a value
    /// no user agent was promised. The message says what § 4.2 does with such
    /// a value -- registers it, and a negative one already expired -- rather
    /// than the discarded policy every other member costs.
    ///
    /// **And it is read by value.** A JSON number has one grammar, so
    /// `6.048e5` and a twenty-digit integer are non-negative integers, and are
    /// not reported.
    ///
    /// **Beside a `max_age` of 0 a wrong member costs nothing**, since the
    /// withdrawal skips every step that reads it; the sender still wrote a
    /// value its section refuses, and the message says it changes nothing.
    ///
    // cite(Network Error Logging § 4.1.2): "Its value MUST be an non-negative integer; any other type will result in a parse error."
    // cite(Network Error Logging § 4.1.1): "If present, its value MUST be a string; any other type will result in a parse error."
    // cite(Network Error Logging § 4.1.4): "its value MUST be a number between 0.0 and"
    // cite(Network Error Logging § 4.1.6): "about this origin. If present, its value MUST be a list of"
    NEL_MEMBER_INVALID = {
        id: "nel_member_invalid",
        title: "A NEL member carries a value its definition refuses",
        message: "",
        default_severity: Severity::Error,
        spec: &[NEL_4_1_1, NEL_4_1_2, NEL_4_1_4, NEL_4_1_5, NEL_4_1_6, NEL_4_2],
        strength: Strength::Must,
    }

    /// A `NEL` policy, one that would register, on a response to a request
    /// whose target is a plain `http` URL to a host other than the user
    /// agent's own machine.
    ///
    /// § 4.2's first condition aborts before the field is read at all when the
    /// request's origin is not potentially trustworthy, so the origin
    /// registers no policy and no network error is ever reported for it,
    /// while the field reads to every operator as though it were. **Read only
    /// where the target says so**, as `accept_ch_conflicting` is: an
    /// origin-form request states no scheme, and a request to the user
    /// agent's own machine is to a potentially trustworthy origin (Secure
    /// Contexts § 3.1).
    ///
    /// **A withdrawal is not this entry.** A `max_age` of 0 over `http`
    /// removes nothing, since no policy can have been registered for that
    /// origin, and asking for it there costs nothing.
    ///
    /// **`_conflicting`**: the field and the transport the response answered
    /// disagree, and neither is wrong on its own.
    ///
    /// `warn`, and `Unstated`, the level `accept_ch_conflicting` takes for
    /// the same cost: no sentence binds the server, and what is lost is the
    /// reporting the field asks for, while nothing the user agent stores is
    /// discarded. The origin's `https` answers register the policy when they
    /// carry it.
    ///
    // cite(Network Error Logging § 4.2): "Abort these steps if any of the following conditions are true: The result of executing the "Is origin potentially trustworthy?" algorithm on request's origin is not Potentially Trustworthy."
    NEL_CONFLICTING = {
        id: "nel_conflicting",
        title: "NEL is sent on a response a user agent ignores it on",
        message: "",
        default_severity: Severity::Warn,
        spec: &[NEL_4_2],
        strength: Strength::Unstated,
    }
}
