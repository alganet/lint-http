// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Change password URL defects — the well-known URL a password manager opens
//! to send a user to the page where a password is changed.
//!
//! **The URL is an indirection, and the draft keeps it one.** It points at
//! the real page by redirect, so the page can move while every client keeps
//! asking the same well-known URL. A permanent redirect says the opposite:
//! that the well-known URL itself has moved and that future references ought
//! to use the target.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The URL, and what a server answers for it.
pub const CHANGE_PASSWORD_URL_3: SpecRef = SpecRef {
    spec: "Change Password URL",
    section: Some("3"),
    url: "https://w3c.github.io/webappsec-change-password-url/#semantics",
    note: "Change Password URLs — the server redirects the URL with 302, 303 or 307, and its note says that restricts it to temporary codes",
};

/// What a permanent redirect licenses a client to do with its reference.
pub const RFC_9110_15_4_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.2",
    note: "301 Moved Permanently — future references ought to use the target, and a user agent with link-editing capability can replace its reference",
};

defects! {
    /// A GET or HEAD for `/.well-known/change-password` answered with a
    /// permanent redirect, `301` or `308`.
    ///
    /// **The draft names the three codes it asks for and says why**: its note
    /// reads the sentence as restricting servers to temporary redirects. A
    /// permanent one tells a client the well-known URL itself has moved: RFC
    /// 9110 § 15.4.2 says future references ought to use the target, and
    /// suggests that a user agent able to edit links replace its reference,
    /// after which it no longer asks the URL whose purpose is that the page
    /// behind it can change. The same section says the suggestion is usually
    /// ignored, so the sentence claims what the status says, not what every
    /// client does with it.
    ///
    /// **Nothing is claimed about caching.** A 301 is heuristically cacheable,
    /// but the deployed ones carry `no-cache` or `max-age=0`, so the sentence
    /// rests on what the status says, not on how long a cache keeps it.
    ///
    /// **`_invalid`**: the status is outside the set the draft names. `warn`,
    /// from the draft's "should", which its conformance section reads as
    /// RFC 2119's SHOULD written in lower case.
    ///
    // cite(Change Password URL § 3): "Servers should redirect HTTP requests for an origin’s change password url to the actual page on which users may change their password by returning a response with a redirect status of 302, 303, or 307, and a Location header."
    // cite(Change Password URL § 3): "The above paragraph restricts servers to using temporary redirect codes."
    CHANGE_PASSWORD_STATUS_INVALID = {
        id: "change_password_status_invalid",
        title: "The change password URL redirects permanently, where the draft asks for a temporary redirect",
        message: "",
        default_severity: Severity::Warn,
        spec: &[CHANGE_PASSWORD_URL_3],
        strength: Strength::Should,
    }
}
