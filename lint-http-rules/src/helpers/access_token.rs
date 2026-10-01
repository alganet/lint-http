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
    let readable =
        super::response_content::response_content(&tx.request.method, resp.status, &resp.headers)
            == super::response_content::ResponseContent::Labelled
            && !tx.response_body_over_limit
            && !resp.body_interrupted
            && !super::content_coding::captured_octets_coded(&resp.headers);
    readable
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
