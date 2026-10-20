// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! User-Agent Client Hints defects — a `Sec-CH-UA` field written in a type
//! the WICG draft does not give it.
//!
//! Each field is a Structured Field, so whether it parses is the Structured
//! Fields subject's, reported by the rule that parses every Structured Field
//! once the draft has typed it. What is left is the type of the value: the
//! draft writes each as "a Structured Header whose value MUST be" a list, a
//! string or a boolean, and `Sec-CH-UA`'s list items as strings, in
//! capitals, binding the user agent that sends the request.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The eleven request fields, each with the Structured Type it is written in.
pub const UA_CLIENT_HINTS_3: SpecRef = SpecRef {
    spec: "UA Client Hints",
    section: Some("3"),
    url: "https://wicg.github.io/ua-client-hints/#http-ua-hints",
    note: "User Agent Hints — each Sec-CH-UA request field is a Structured Header whose value MUST be a list, a string or a boolean, and Sec-CH-UA's list items MUST be strings",
};

defects! {
    /// A `Sec-CH-UA` field whose value is not of the type the draft gives
    /// it: `Sec-CH-UA-Mobile: 1`, `Sec-CH-UA-Platform: Linux`, or a
    /// `Sec-CH-UA` member that is not a String, as `Chromium;v="130"`.
    ///
    /// `Sec-CH-UA-Mobile` and `Sec-CH-UA-WoW64` are Booleans; `-Arch`,
    /// `-Bitness`, `-Full-Version`, `-Model`, `-Platform` and
    /// `-Platform-Version` are Strings; `Sec-CH-UA` is a List whose items are
    /// Strings. A value of another type is one a server reading the hint
    /// cannot use. The two other Lists, `-Full-Version-List` and
    /// `-Form-Factors`, state no item type in a sentence and are not read.
    ///
    /// `error`, from the MUST.
    ///
    // cite(UA Client Hints § 3.1): "It is a Structured Header whose value MUST be a list [rfc9651]. The list’s items MUST be string."
    // cite(UA Client Hints § 3.7): "It is a Structured Header whose value MUST be a boolean [rfc9651]."
    // cite(UA Client Hints § 3.9): "It is a Structured Header whose value MUST be a string [rfc9651]."
    SEC_CH_UA_VALUE_INVALID = {
        id: "sec_ch_ua_value_invalid",
        title: "A Sec-CH-UA field is written in a type the draft does not give it",
        message: "",
        default_severity: Severity::Error,
        spec: &[UA_CLIENT_HINTS_3],
        strength: Strength::Must,
    }

    /// A `Sec-CH-UA-Form-Factors` whose values are not in lexical order:
    /// `"XR", "Desktop"`, where `"Desktop", "XR"` is the order.
    ///
    /// The draft fixes the order so that the field's spelling carries no
    /// entropy beyond the set it names, and compares case-sensitively, so
    /// `"desktop"` sorts after `"XR"`. A String is compared by its content,
    /// any other item as written.
    ///
    /// `error`, from the MUST.
    ///
    // cite(UA Client Hints § 3.4): "In order to avoid providing additional fingerprinting entropy, the header’s values MUST be given in lexical order, and values are case-sensitive."
    SEC_CH_UA_FORM_FACTORS_ORDER_INVALID = {
        id: "sec_ch_ua_form_factors_order_invalid",
        title: "Sec-CH-UA-Form-Factors values are not in lexical order",
        message: "",
        default_severity: Severity::Error,
        spec: &[UA_CLIENT_HINTS_3],
        strength: Strength::Must,
    }
}
