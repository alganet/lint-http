// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Critical-CH` defects — a critical hint the response does not ask for, or
//! does not say it varies on.
//!
//! **One sentence, two fields, and two costs.** The draft defining the field
//! asks each hint it names to be in `Accept-CH` and in `Vary` too. Missing
//! from `Accept-CH`, the hint is one the user agent does not send, so the
//! retry `Critical-CH` exists to trigger never happens. Missing from `Vary`,
//! the response varies on a request field it does not name, so a cache
//! storing it hands the variant chosen for one client to every other. The two
//! are separate entries because the repair, and the reader hurt, differ.
//!
//! **Only hints are read.** A member that is no client hints token by its
//! shape (neither `save-data` nor a `sec-ch-` name) is never sent, so neither
//! field's absence costs anything for it; its `Accept-CH` copy is
//! `accept_ch_member_ignored`'s.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field, and the sentence addressed to the server sending it.
pub const CLIENT_HINT_RELIABILITY_3: SpecRef = SpecRef {
    spec: "draft-davidben-http-client-hint-reliability-03",
    section: Some("3"),
    url: "https://datatracker.ietf.org/doc/html/draft-davidben-http-client-hint-reliability-03#section-3",
    note: "The Critical-CH Response Header Field: an sf-list of tokens naming the client hints a response's content depends on, each of which SHOULD also be in Accept-CH and Vary",
};

defects! {
    /// A `Critical-CH` hint the same response's `Accept-CH` does not name:
    /// `Critical-CH: Sec-CH-Prefers-Color-Scheme` beside an `Accept-CH` that
    /// lacks it.
    ///
    /// **The retry never happens.** A user agent first processes `Accept-CH`,
    /// then retries only if a critical hint would now be sent and was not; a
    /// hint the response does not opt in to is one it would not send, so the
    /// request is never retried and the content is chosen without it.
    ///
    /// `warn`, from the SHOULD, which binds the server sending the field.
    ///
    // cite(draft-davidben-http-client-hint-reliability-03 § 3): "Each token listed in the Critical-CH header SHOULD additionally be present in the Accept-CH and Vary response headers."
    CRITICAL_CH_ACCEPT_CH_MISSING = {
        id: "critical_ch_accept_ch_missing",
        title: "A Critical-CH hint is not in the response's Accept-CH, so it is never sent",
        message: "",
        default_severity: Severity::Warn,
        spec: &[CLIENT_HINT_RELIABILITY_3],
        strength: Strength::Should,
    }

    /// A `Critical-CH` hint the same response's `Vary` does not name.
    ///
    /// **The response says its content depends on a request field and does
    /// not tell caches.** A cache selects a stored response by the fields
    /// `Vary` names, so one storing this response serves the variant chosen
    /// for one client's hint to a client whose hint differs. A `Vary: *`
    /// names every field and is not this, and neither is a response no cache
    /// may store, which mixes no variants.
    ///
    /// `warn`, from the SHOULD.
    ///
    // cite(draft-davidben-http-client-hint-reliability-03 § 3): "Each token listed in the Critical-CH header SHOULD additionally be present in the Accept-CH and Vary response headers."
    CRITICAL_CH_VARY_MISSING = {
        id: "critical_ch_vary_missing",
        title: "A Critical-CH hint is not in the response's Vary, so caches mix its variants",
        message: "",
        default_severity: Severity::Warn,
        spec: &[CLIENT_HINT_RELIABILITY_3],
        strength: Strength::Should,
    }
}
