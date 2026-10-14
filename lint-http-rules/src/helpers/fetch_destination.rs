// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! What a request's destination is, as far as its `Sec-Fetch-Dest` says.
//!
//! A response header that declares a policy for a Document or a worker is read
//! only where the response becomes one, and Fetch names the requests whose
//! responses never do: the subresource requests, whose destination is a
//! script, an image, a stylesheet or a `fetch()` call's empty string. A
//! finding that states what a browser does with such a header — ignores it,
//! leaves the document at the default — states it of a response no browser
//! reads it on, when the request was one of those.
//!
//! **The answer is `None` wherever the request does not say.** A client that
//! sends no `Sec-Fetch-Dest` (anything but a browser, and a browser fetching a
//! URL that is not potentially trustworthy) may have been navigating, and so
//! may a value naming a destination outside Fetch's subresource list; neither
//! is read as a subresource request.
// cite(Fetch Metadata § 2.1): "HTTP request header exposes a request’s destination to a server"
// cite(Fetch Metadata § 2.1): "If r’s destination is the empty string, set header’s value to the string "empty"."
// cite(Fetch § 2.2.5): "A subresource request is a request whose destination is "audio", "audioworklet", "font", "image", "json", "manifest", "paintworklet", "script", "style", "text", "track", "video", "xslt", or the empty string."

/// The destination `Sec-Fetch-Dest` names, as written, when it is one of the
/// subresource destinations Fetch lists; `None` when the field is absent or
/// names anything else. The token is the Item's bare item, its parameters set
/// aside, and is compared as written, since a Structured Field token keeps its
/// case.
pub fn subresource(request: &hyper::HeaderMap) -> Option<String> {
    const SUBRESOURCE: [&str; 14] = [
        "audio",
        "audioworklet",
        "font",
        "image",
        "json",
        "manifest",
        "paintworklet",
        "script",
        "style",
        "text",
        "track",
        "video",
        "xslt",
        "empty",
    ];
    let line = super::headers::first_field_line_as_written(request, "sec-fetch-dest")?;
    let dest = super::structured_fields::item_bare(&line)?;
    SUBRESOURCE.contains(&dest).then(|| dest.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case(Some("empty"), Some("empty"))]
    #[case(Some("image"), Some("image"))]
    #[case(Some("manifest"), Some("manifest"))]
    #[case(Some(" script "), Some("script"))]
    // The navigation destinations, and the workers, whose responses become
    // a Document or a worker's environment.
    #[case(Some("document"), None)]
    #[case(Some("iframe"), None)]
    #[case(Some("object"), None)]
    #[case(Some("worker"), None)]
    #[case(Some("serviceworker"), None)]
    // The destination is the Item's bare item, and a parameter after it is
    // the Item's; one that does not parse fails the field.
    #[case(Some("image;x=1"), Some("image"))]
    #[case(Some("script;x=\"a, b;c\""), Some("script"))]
    #[case(Some("image;X=1"), None)]
    // A token Fetch does not list, and one in another case, say nothing.
    #[case(Some("Image"), None)]
    #[case(Some("speculation"), None)]
    #[case(None, None)]
    fn a_subresource_request_is_one_fetch_lists(
        #[case] dest: Option<&str>,
        #[case] expected: Option<&str>,
    ) {
        let mut headers = hyper::HeaderMap::new();
        if let Some(dest) = dest {
            headers.insert("sec-fetch-dest", dest.parse().unwrap());
        }
        assert_eq!(subresource(&headers).as_deref(), expected, "{dest:?}");
    }
}
