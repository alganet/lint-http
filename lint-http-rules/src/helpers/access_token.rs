// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Whether a response's content is an OAuth 2.0 access token response.
//!
//! **The token is read from the content, because the sentence that binds such a
//! response is about the content**: RFC 6749 § 5.1 asks its caching fields of
//! "any response containing tokens". The same section says what that content
//! is: the parameters at the top level of a JSON object, two of them REQUIRED.
//! So an object carrying `access_token` and `token_type` is that response
//! whatever its status or its `Content-Type` say, and the request that asked for
//! it is not consulted.
//!
//! **Anything the capture cannot read as that object is not shown to be one**:
//! content the exchange does not carry, octets a coding the capture did not
//! undo, a body cut short by the capture limit or by the connection, a body that
//! is not a JSON object. A caller treats that as "no token here", which is the
//! answer a reader of those octets would reach too.

use crate::http_transaction::{HttpTransaction, ResponseInfo};

/// Whether `resp`'s content is RFC 6749 § 5.1's token response: a JSON object
/// carrying `access_token` and `token_type` at its top level, each a string
/// with something in it.
///
/// **The two keys are not the token.** A serializer that writes every member
/// of a response class puts `"access_token": null` into a § 5.2 error, and an
/// empty string is no more a token issued by the server than the null is. § 5.1
/// makes the values JSON strings, and an error carrying neither has nothing a
/// cache could keep and hand to the next client.
// cite(RFC 6749 § 5.1): "The parameters are serialized into a JavaScript Object Notation (JSON) structure by adding each parameter at the highest structure level."
// cite(RFC 6749 § 5.1): "access_token REQUIRED."
// cite(RFC 6749 § 5.1): "token_type REQUIRED."
// cite(RFC 6749 § 5.1): "Parameter names and string values are included as JSON strings."
pub fn issued_in(tx: &HttpTransaction, resp: &ResponseInfo) -> bool {
    readable(tx, resp)
        && tx.response_body.as_ref().is_some_and(|b| {
            let issued = |o: &serde_json::Map<String, serde_json::Value>, member: &str| {
                o.get(member)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| !value.is_empty())
            };
            matches!(
                serde_json::from_slice::<serde_json::Value>(b),
                Ok(serde_json::Value::Object(ref o))
                    if issued(o, "access_token") && issued(o, "token_type")
            )
        })
}

/// Whether the exchange is an RFC 6749 token request answered with the error
/// § 5.2 fixes for it.
///
/// **The request names the protocol, and the response is read only for the
/// shape § 5.2 gives it.** Every grant's token request is a POST whose
/// form-encoded content carries `grant_type`, which § 4.1.3, § 4.3.2, § 4.4.2
/// and § 6 each make required; an `error` member in a JSON object names
/// nothing on its own, since a great many applications write one. So the
/// request has to carry a `grant_type` parameter, and the response content has
/// to be a JSON object whose `error` is a string, read under the same
/// conditions [`issued_in`] reads a token under.
///
/// Parameter names are compared as written, the way the code-flow reading
/// compares a query's: no client escapes the octets of `grant_type`.
// cite(RFC 6749 § 4.1.3): "The client makes a request to the token endpoint by sending the following parameters using the "application/x-www-form-urlencoded" format per Appendix B with a character encoding of UTF-8 in the HTTP request entity-body:"
// cite(RFC 6749 § 5.2): "The authorization server responds with an HTTP 400 (Bad Request) status code (unless specified otherwise) and includes the following parameters with the response:"
// cite(RFC 6749 § 5.2): "The parameters are included in the entity-body of the HTTP response using the "application/json" media type as defined by [RFC4627]."
pub fn token_error_in(tx: &HttpTransaction, resp: &ResponseInfo) -> bool {
    let request_is_token_request = tx.request.method == "POST"
        && !tx.request_body_over_limit
        && !tx.request.body_interrupted
        && crate::helpers::headers::first_field_line_as_written(
            &tx.request.headers,
            "content-type",
        )
        .is_some_and(|ct| {
            crate::helpers::media_type::parse_media_type(&ct).is_ok_and(|mt| {
                mt.type_.eq_ignore_ascii_case("application")
                    && mt.subtype.eq_ignore_ascii_case("x-www-form-urlencoded")
            })
        })
        && tx.request_body.as_ref().is_some_and(|b| {
            b.split(|&o| o == b'&')
                .any(|pair| pair.split(|&o| o == b'=').next() == Some(b"grant_type".as_slice()))
        });
    request_is_token_request
        && readable(tx, resp)
        && tx.response_body.as_ref().is_some_and(|b| {
            matches!(
                serde_json::from_slice::<serde_json::Value>(b),
                Ok(serde_json::Value::Object(ref o))
                    if o.get("error").is_some_and(serde_json::Value::is_string)
            )
        })
}

/// Whether the response's octets are the document its label names, so that
/// what a reader would find in them is what is read here.
fn readable(tx: &HttpTransaction, resp: &ResponseInfo) -> bool {
    super::response_content::response_content(&tx.request.method, resp.status, &resp.headers)
        == super::response_content::ResponseContent::Labelled
        && !tx.response_body_over_limit
        && !resp.body_interrupted
        && !super::content_coding::captured_octets_coded(&resp.headers)
}

/// The value of the `access_token` parameter in a request target's query, or
/// `None` where the query carries no such parameter.
///
/// RFC 6750 § 2.3 writes it as a parameter of the query component among
/// others separated by `&`, so the query is the text after the first `?` and
/// before any `#`, each member's name is what precedes its first `=`, and a
/// member with no `=` is a name with an empty value. The name is compared as
/// written: `access%5Ftoken` decodes to it, and no client spells it so.
// cite(RFC 6750 § 2.3): "The HTTP request URI query can include other request-specific parameters, in which case the "access_token" parameter MUST be properly separated from the request-specific parameters using "&" character(s) (ASCII code 38)."
pub fn in_query(target: &str) -> Option<&str> {
    let (_, query) = target.split_once('?')?;
    let query = query.split('#').next().unwrap_or("");
    query.split('&').find_map(|member| {
        let (name, value) = member.split_once('=').unwrap_or((member, ""));
        if name == "access_token" {
            Some(value)
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case::token_response(
        "POST",
        200,
        None,
        br#"{"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"example","expires_in":3600}"#,
        true
    )]
    #[case::whatever_the_status(
        "POST",
        400,
        None,
        br#"{"access_token":"a","token_type":"bearer"}"#,
        true
    )]
    #[case::error_response("POST", 400, None, br#"{"error":"invalid_request"}"#, false)]
    #[case::error_with_null_members(
        "POST",
        400,
        None,
        br#"{"access_token":null,"token_type":null,"error":"invalid_grant"}"#,
        false
    )]
    #[case::error_with_empty_members(
        "POST",
        400,
        None,
        br#"{"access_token":"","token_type":"","error":"invalid_grant"}"#,
        false
    )]
    #[case::a_member_that_is_not_a_string(
        "POST",
        200,
        None,
        br#"{"access_token":12345,"token_type":"bearer"}"#,
        false
    )]
    #[case::one_required_member("POST", 200, None, br#"{"access_token":"a"}"#, false)]
    #[case::nested_not_top_level(
        "POST",
        200,
        None,
        br#"{"data":{"access_token":"a","token_type":"bearer"}}"#,
        false
    )]
    #[case::not_an_object("POST", 200, None, br#"["access_token","token_type"]"#, false)]
    #[case::coded_octets(
        "POST",
        200,
        Some("gzip"),
        br#"{"access_token":"a","token_type":"bearer"}"#,
        false
    )]
    #[case::head_carries_no_content(
        "HEAD",
        200,
        None,
        br#"{"access_token":"a","token_type":"bearer"}"#,
        false
    )]
    fn a_token_response_is_read_from_its_content(
        #[case] method: &str,
        #[case] status: u16,
        #[case] content_encoding: Option<&str>,
        #[case] body: &[u8],
        #[case] expected: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.request.method = method.into();
        let mut pairs = vec![("content-type", "application/json")];
        if let Some(coding) = content_encoding {
            pairs.push(("content-encoding", coding));
        }
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&pairs);
        tx.response_body = Some(bytes::Bytes::copy_from_slice(body));
        assert_eq!(issued_in(&tx, tx.response.as_ref().unwrap()), expected);
    }

    /// A body the capture stopped keeping is a prefix, and a prefix of a token
    /// response is not a JSON document; nothing is claimed about it.
    #[test]
    fn a_body_past_the_capture_limit_is_not_read() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response_body = Some(bytes::Bytes::from_static(
            br#"{"access_token":"a","token_type":"bearer"}"#,
        ));
        tx.response_body_over_limit = true;
        assert!(!issued_in(&tx, tx.response.as_ref().unwrap()));
    }
}
