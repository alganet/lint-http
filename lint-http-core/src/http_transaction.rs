// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Canonical HTTP transaction struct used across the pipeline.

use crate::lint::Violation;
use crate::state::ClientIdentifier;
use hyper::HeaderMap;
use serde::{Deserialize, Serialize};

use bytes::Bytes;
use uuid::Uuid;

/// Subset of timing information for the transaction.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct TimingInfo {
    pub duration_ms: u64,
}

/// Request portion of an HTTP transaction.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RequestInfo {
    pub method: String,
    /// The **target URI**, on every version — not the request-target.
    ///
    /// The two are the same value for exactly one of the four forms. A
    /// request-target in absolute-form *is* the target URI and is written here
    /// as the sender wrote it; a CONNECT's authority-form target is likewise
    /// recorded as written, being the whole of what that request names. The
    /// other two are RFC 9112 § 3.3's reconstruction: the scheme comes from the
    /// connection, the authority from the `Host` field, and the combined path
    /// and query from the request-target — which is empty for the asterisk-form,
    /// so a server-wide `OPTIONS` is recorded as the origin and nothing after
    /// it. Over HTTP/2 and HTTP/3 there is no request-target at all and this is
    /// what the transport reassembled from `:scheme`, `:authority` and `:path`.
    ///
    /// **§ 3.3's empty authority is written as an empty authority**: a request
    /// whose `Host` is absent, blank, repeated or not an authority reconstructs
    /// to `http:///path`, a URI naming no host, and the readers make exactly
    /// that of it. It is not filled in from anywhere — a stand-in host would be
    /// this file claiming the client named something it did not.
    ///
    /// **So a rule cannot ask which form the sender used, and one that tries is
    /// reading a reconstruction.** `https://example.com/p` is written by a
    /// client talking to a proxy in absolute-form and by a client inside a
    /// tunnel in origin-form, and the two records are identical. The form is
    /// evidence the capture does not carry; what it carries is the resource the
    /// request was about, which is what every rule keying on a resource needs
    /// and what the request-target alone could not give them.
    pub uri: String,
    /// The HTTP version this message arrived under, written as an
    /// `HTTP-version` token, e.g. "HTTP/1.1". Required.
    ///
    /// Only an HTTP/1.x message carries this as a field — it is the last
    /// element of the request-line, and there is no start-line in the other two
    /// versions. For those, this holds the protocol version their own
    /// specifications state in words: "2.0" for every HTTP/2 message (RFC 9113
    /// §8.3.1) and "3.0" for every HTTP/3 one (RFC 9114 §4.3.1), each written
    /// with the minor digit RFC 9110 §2.5 supplies for a major version that
    /// defines none of its own. Read the digits rather than the string —
    /// `lint_http_core::http_version` owns the production.
    pub version: String,
    #[serde(
        serialize_with = "crate::serde_helpers::serialize_headers",
        deserialize_with = "crate::serde_helpers::deserialize_headers"
    )]
    pub headers: HeaderMap,
    /// Length in bytes of the captured (decoded) request body, if available.
    pub body_length: Option<u64>,
    /// True when the body's transfer ended before end-of-stream: the peer went
    /// away, the stream errored, or the exchange failed before anything read
    /// the body at all, as when the upstream could not be reached -- a reading
    /// that stopped, which says nothing about where the sender stopped.
    /// `body_length` then counts only the octets
    /// that arrived, which is a lower bound on the body and not the message's
    /// framing, so a rule comparing it against a declared length is measuring
    /// the interruption rather than the sender. Distinct from
    /// [`HttpTransaction::request_body_over_limit`], which says the retained
    /// *prefix* is short while the count stays exact.
    #[serde(default)]
    pub body_interrupted: bool,
    /// Trailer fields received after the request body (chunked transfer encoding).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::serde_helpers::serialize_optional_headers",
        deserialize_with = "crate::serde_helpers::deserialize_optional_headers"
    )]
    pub trailers: Option<HeaderMap>,
}

/// Response portion of an HTTP transaction (may be absent for failed upstreams).
///
/// **One response, and it is the final one.** A request may be answered by
/// several messages, and this holds the last of them; there is no slot for an
/// interim response, so a `1xx` recorded here says the interim response was the
/// answer this exchange ended on. `status_103_early_hints_before_final`
/// reports that for `103`, and the absence of a slot is why no rule can compare
/// a `103`'s fields against the final response's.
// cite(RFC 9110 § 15): "A single request can have multiple associated responses: zero or more "interim" (non-final) responses with status codes in the "informational" (1xx) range, followed by exactly one "final" response with a status code in one of the other ranges."
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ResponseInfo {
    pub status: u16,
    /// The HTTP version this response arrived under, written as an
    /// `HTTP-version` token, e.g. "HTTP/1.1". Required. The first element of an
    /// HTTP/1.x status-line; for HTTP/2 and HTTP/3, which have no status-line,
    /// the implicit protocol version those specifications state ("2.0", RFC
    /// 9113 §8.3.2; "3.0", RFC 9114 §4.3.2). See [`RequestInfo::version`].
    pub version: String,
    #[serde(
        serialize_with = "crate::serde_helpers::serialize_headers",
        deserialize_with = "crate::serde_helpers::deserialize_headers"
    )]
    pub headers: HeaderMap,
    /// Length in bytes of the captured (decoded) body, if available.
    pub body_length: Option<u64>,
    /// True when the body's transfer ended before end-of-stream: the client went
    /// away, or the stream errored. `body_length` then counts only the octets
    /// that arrived, which is a lower bound on the body and not the message's
    /// framing, so a rule comparing it against a declared length is measuring
    /// the interruption rather than the sender. Distinct from
    /// [`HttpTransaction::response_body_over_limit`], which says the retained
    /// *prefix* is short while the count stays exact.
    #[serde(default)]
    pub body_interrupted: bool,
    /// Trailer fields received after the response body (chunked transfer encoding).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::serde_helpers::serialize_optional_headers",
        deserialize_with = "crate::serde_helpers::deserialize_optional_headers"
    )]
    pub trailers: Option<HeaderMap>,
}

/// Canonical transaction that flows through parsing -> linting -> capture.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HttpTransaction {
    pub id: Uuid,
    /// When the exchange was assembled, once its response had ended -- not
    /// when the request was sent. The proxy builds the record after the body
    /// completes, so records arrive, and are stamped, in the order their
    /// answers did; the request left `timing.duration_ms` earlier, which
    /// [`HttpTransaction::departed`] reads. A judgement about what the client
    /// knew or chose when it sent the request asks that instant.
    #[serde(with = "crate::time::stamp")]
    pub timestamp: jiff::Timestamp,

    pub client: ClientIdentifier,

    pub request: RequestInfo,
    pub response: Option<ResponseInfo>,

    /// Captured request body bytes, transfer-decoded (chunked framing removed)
    /// but **not** content-decoded: any `Content-Encoding` the sender applied is
    /// still on these octets, so a rule that parses them must read that field
    /// first. Skipped during normal serialization; the capture writer may
    /// include these when configured to do so.
    #[serde(skip)]
    pub request_body: Option<Bytes>,

    /// Captured response body bytes, transfer-decoded (chunked framing removed)
    /// but **not** content-decoded: any `Content-Encoding` the sender applied is
    /// still on these octets, so a rule that parses them must read that field
    /// first. Skipped during normal serialization; the capture writer may
    /// include these when configured to do so.
    #[serde(skip)]
    pub response_body: Option<Bytes>,

    pub timing: TimingInfo,

    /// Connection identifier for correlating multiple transactions on the same
    /// TCP connection (enables pipelining/multiplexing analysis).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<Uuid>,

    /// Zero-based sequence number of this request within its connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<u32>,

    /// Whether the server responded with 101 Switching Protocols.
    #[serde(default)]
    pub was_upgraded: bool,

    /// True when the `response` on this record was written by **this proxy**
    /// rather than by the origin: a 502 for an upstream that could not be
    /// reached, a 413 for a request body over the limit, a 503 at connection
    /// capacity. The upstream produced nothing this proxy could read: nothing
    /// at all, or an answer its parser refused, whose reason
    /// `upstream_unparseable` keeps.
    ///
    /// **The record keeps the response anyway, and the flag is why that is
    /// safe.** What the client was told is a fact worth recording, and
    /// dropping it would leave an error exchange with no status at all. But the
    /// response half of this record is then not the origin's message, and a
    /// rule reading it would report the proxy's own reply as the origin's — a
    /// headerless one, at that, which is every "response is missing field X"
    /// rule in the catalogue firing at once and being attributed to a peer that
    /// never spoke. So the engine treats such a transaction as response-less
    /// for dispatch: see [`Rule::needs_response`] and the dispatch site in
    /// `engine.rs`.
    ///
    /// **One record has no response at all:** the client went away before the
    /// origin answered (a timeout, a closed tab), so nobody was told anything.
    /// The flag is set there too, and `response` is `None`.
    ///
    /// [`Rule::needs_response`]: https://docs.rs/lint-http-rules
    #[serde(default)]
    pub upstream_never_answered: bool,

    /// Why the origin's answer could not be read, when it answered with a
    /// message no HTTP parser here accepts: `invalid content-length parsed`
    /// for two differing `Content-Length` lines, an unparseable status line.
    /// Never a refusal for size, which is this proxy's limit and no defect of
    /// the origin's.
    ///
    /// **Set only beside `upstream_never_answered`, and it narrows that
    /// flag's sentence.** The response half is still this proxy's own 502, as
    /// RFC 9112 § 6.3 has a proxy send one in place of a response whose
    /// framing it cannot trust, so no rule reads it as the origin's. But the
    /// origin did speak, and what it said is a defect of its own; without
    /// this the record read as an origin that never answered, and the defect
    /// drew nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_unparseable: Option<String>,

    /// Why the response body's reading stopped, when the origin's framing is
    /// what stopped it: a chunk-size line or a chunk ending no grammar
    /// derives. Set only beside a `body_interrupted` response, and telling
    /// that interruption apart from one the network caused: both left the
    /// client a body cut short, and only this one is the origin's to fix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body_malformed: Option<String>,

    /// The request's counterpart of `response_body_malformed`: the decoder's
    /// reason when the client's chunked body broke its framing, which the
    /// origin then received cut short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_malformed: Option<String>,

    /// True when the captured request body is incomplete: either it was rejected
    /// for exceeding `max_body_bytes`, or (when streaming) `request_body` holds
    /// only a truncated prefix of `captures_max_body_bytes`. Rules that need the
    /// whole body should not treat a present `request_body` as complete when set.
    #[serde(default)]
    pub request_body_over_limit: bool,

    /// True when the captured response body is incomplete: either it was rejected
    /// for exceeding `max_body_bytes`, or (when streaming) `response_body` holds
    /// only a truncated prefix of `captures_max_body_bytes`. Rules that need the
    /// whole body should not treat a present `response_body` as complete when set.
    #[serde(default)]
    pub response_body_over_limit: bool,

    /// The protocol negotiated via the Upgrade header (e.g. "websocket", "h2c").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_protocol: Option<String>,

    /// Why this proxy answered the client `502` in place of `response`, when
    /// it did: the origin's answer is one the client's connection cannot be
    /// told of, such as a transfer coding beneath `chunked` on a hop that
    /// cannot carry `Transfer-Encoding`.
    ///
    /// **`response` stays the origin's message**, since the linting is about
    /// it, and the record is judged as such. What the client was handed is
    /// the 502, so a later exchange reads this one as
    /// [`Self::as_the_client_received_it`] gives it: a client that kept its
    /// old cookie was never sent the new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld_from_client: Option<String>,

    pub violations: Vec<Violation>,
}

impl HttpTransaction {
    /// Create a minimal transaction skeleton for tests or construction sites.
    ///
    /// Stamped now, which is the record's meaning only when the caller builds
    /// it once the response has ended, as the proxy does.
    pub fn new(client: ClientIdentifier, method: String, uri: String) -> Self {
        Self {
            id: Uuid::new_v4(),
            timestamp: jiff::Timestamp::now(),
            client,
            request: RequestInfo {
                method,
                uri,
                version: "HTTP/1.1".into(),
                headers: HeaderMap::new(),
                body_length: None,
                body_interrupted: false,
                trailers: None,
            },
            request_body: None,
            response_body: None,
            response: None,
            timing: TimingInfo { duration_ms: 0 },
            connection_id: None,
            sequence_number: None,
            was_upgraded: false,
            upstream_never_answered: false,
            upstream_unparseable: None,
            response_body_malformed: None,
            request_body_malformed: None,
            request_body_over_limit: false,
            response_body_over_limit: false,
            upgrade_protocol: None,
            withheld_from_client: None,
            violations: Vec::new(),
        }
    }

    /// This exchange as a later one reads it in the history: the response the
    /// client was handed. That is the recorded one unless this proxy
    /// [withheld it](Self::withheld_from_client), and then it is the proxy's
    /// own `502`, marked as the proxy's, carrying none of the origin's fields.
    pub fn as_the_client_received_it(&self) -> std::borrow::Cow<'_, Self> {
        if self.withheld_from_client.is_none() {
            return std::borrow::Cow::Borrowed(self);
        }
        let mut handed = self.clone();
        handed.upstream_never_answered = true;
        handed.response_body = None;
        if let Some(resp) = handed.response.as_mut() {
            resp.status = 502;
            resp.headers = HeaderMap::new();
            resp.body_length = None;
            resp.body_interrupted = false;
            resp.trailers = None;
        }
        std::borrow::Cow::Owned(handed)
    }

    /// When this request left.
    ///
    /// `timestamp` is set when the exchange is assembled, once the response is
    /// in, and `timing.duration_ms` runs from the request's departure; so the
    /// request left `duration_ms` before its own timestamp. A record whose
    /// timestamp is later than this one's departure was answered while this
    /// request was on the wire, which two overlapping requests are -- and a
    /// browser overlaps its requests on every page. A duration too large to
    /// subtract leaves the earliest instant there is, before every answer.
    pub fn departed(&self) -> jiff::Timestamp {
        let duration = i64::try_from(self.timing.duration_ms).unwrap_or(i64::MAX);
        self.timestamp
            .checked_sub(jiff::SignedDuration::from_millis(duration))
            .ok()
            .unwrap_or(jiff::Timestamp::MIN)
    }

    /// The earliest instant this request may have left.
    ///
    /// A record states its duration in whole milliseconds, and the proxy
    /// writes the elapsed time truncated, so the request left within the
    /// millisecond before [`Self::departed`] and not at it: `departed` is the
    /// latest instant the record allows. A reading asking what may have
    /// happened by the time the request left asks `departed`; one asking what
    /// had certainly happened asks this, or an answer stamped inside that
    /// millisecond is read as one the client had, though the request may have
    /// left before it completed.
    pub fn departed_earliest(&self) -> jiff::Timestamp {
        self.departed()
            .checked_sub(jiff::SignedDuration::from_millis(1))
            .ok()
            .unwrap_or(jiff::Timestamp::MIN)
    }

    /// Whether this exchange's answer had certainly ended before `request`
    /// left: its record is stamped by the earliest instant `request` may have
    /// left.
    ///
    /// **A claim that `request`'s sender had this answer rests on this.** An
    /// answer whose own request left first may have handed its header
    /// section already, which is what a reading that excuses the sender asks
    /// ([`TransactionHistory::departed_by`](crate::transaction_history::TransactionHistory::departed_by));
    /// one whose body was still arriving when `request` left may not have
    /// reached it, so it is no evidence that the sender held what it said, or
    /// ignored it.
    pub fn complete_before(&self, request: &HttpTransaction) -> bool {
        self.timestamp <= request.departed_earliest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::make_test_transaction;

    /// The request left its duration before its record was stamped, and a
    /// duration too large to subtract leaves the earliest instant there is.
    #[rstest]
    #[case(0, 0)]
    #[case(1500, 1500)]
    fn departed_is_the_stamp_less_the_duration(#[case] duration_ms: u64, #[case] earlier_ms: i64) {
        let mut tx = make_test_transaction();
        tx.timing.duration_ms = duration_ms;
        assert_eq!(
            tx.departed(),
            tx.timestamp - jiff::SignedDuration::from_millis(earlier_ms)
        );
    }

    /// A duration in whole milliseconds puts the departure in the millisecond
    /// before `departed`, whose start is the earliest instant there is when
    /// nothing earlier exists.
    #[rstest]
    #[case(0)]
    #[case(1500)]
    fn the_earliest_departure_is_a_millisecond_before_the_latest(#[case] duration_ms: u64) {
        let mut tx = make_test_transaction();
        tx.timing.duration_ms = duration_ms;
        assert_eq!(
            tx.departed_earliest(),
            tx.departed() - jiff::SignedDuration::from_millis(1)
        );
        tx.timing.duration_ms = u64::MAX;
        assert_eq!(tx.departed_earliest(), jiff::Timestamp::MIN);
    }

    #[test]
    fn a_duration_too_large_to_subtract_departs_before_everything() {
        let mut tx = make_test_transaction();
        tx.timing.duration_ms = u64::MAX;
        assert_eq!(tx.departed(), jiff::Timestamp::MIN);
    }
    use hyper::header::HeaderValue;
    use rstest::rstest;

    #[rstest]
    #[case("x-test", "1", Some("1"))]
    #[case(
        "content-type",
        "text/plain; charset=utf-8",
        Some("text/plain; charset=utf-8")
    )]
    #[case("x-quote", "\"a\"", Some("\"a\""))]
    fn serde_roundtrip_headers(
        #[case] key: &str,
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) -> anyhow::Result<()> {
        let mut tx = make_test_transaction();
        let name = hyper::header::HeaderName::from_bytes(key.as_bytes())?;
        tx.request.headers.insert(name, value.parse()?);

        let s = serde_json::to_string(&tx)?;
        let tx2: HttpTransaction = serde_json::from_str(&s)?;

        assert_eq!(
            tx2.request.headers.get(key).and_then(|v| v.to_str().ok()),
            expected
        );
        Ok(())
    }

    #[test]
    fn over_limit_flags_roundtrip_and_default_false() -> anyhow::Result<()> {
        let mut tx = make_test_transaction();
        tx.request_body_over_limit = true;
        tx.response_body_over_limit = true;

        let s = serde_json::to_string(&tx)?;
        let tx2: HttpTransaction = serde_json::from_str(&s)?;
        assert!(tx2.request_body_over_limit);
        assert!(tx2.response_body_over_limit);

        // Records written before the flags existed deserialize to false.
        let mut v: serde_json::Value = serde_json::from_str(&s)?;
        let obj = v.as_object_mut().expect("transaction serializes as object");
        obj.remove("request_body_over_limit");
        obj.remove("response_body_over_limit");
        let tx3: HttpTransaction = serde_json::from_value(v)?;
        assert!(!tx3.request_body_over_limit);
        assert!(!tx3.response_body_over_limit);
        Ok(())
    }

    #[test]
    fn serde_roundtrip_preserves_non_utf8_header_values() -> anyhow::Result<()> {
        let mut tx = make_test_transaction();

        let mut req_headers = HeaderMap::new();
        req_headers.insert("x-good", "ok".parse()?);
        // Create a non-UTF8 header value
        let bad = HeaderValue::from_bytes(&[0xff]).expect("should construct non-utf8 header");
        req_headers.insert("x-bad", bad);
        tx.request.headers = req_headers;

        let s = serde_json::to_string(&tx)?;
        let tx2: HttpTransaction = serde_json::from_str(&s)?;

        // Good header should be present
        assert_eq!(
            tx2.request
                .headers
                .get("x-good")
                .and_then(|v| v.to_str().ok()),
            Some("ok")
        );
        // Non-UTF8 header round-trips byte-for-byte (base64-encoded on the wire).
        assert_eq!(
            tx2.request.headers.get("x-bad").map(|v| v.as_bytes()),
            Some(&[0xff][..])
        );

        Ok(())
    }

    #[test]
    fn serde_roundtrip_preserves_multi_value_headers() -> anyhow::Result<()> {
        let mut tx = make_test_transaction();
        tx.request.headers.append("set-cookie", "a=1".parse()?);
        tx.request.headers.append("set-cookie", "b=2".parse()?);

        let s = serde_json::to_string(&tx)?;
        let tx2: HttpTransaction = serde_json::from_str(&s)?;

        let cookies: Vec<&str> = tx2
            .request
            .headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(cookies, vec!["a=1", "b=2"]);

        Ok(())
    }

    #[test]
    fn serde_roundtrip_full_transaction() -> anyhow::Result<()> {
        let mut tx = make_test_transaction();
        tx.response = Some(ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("etag", "\"abc\"")]),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let s = serde_json::to_string(&tx)?;
        let tx2: HttpTransaction = serde_json::from_str(&s)?;

        assert_eq!(tx.id, tx2.id);
        assert_eq!(tx.request.method, tx2.request.method);
        let resp = tx2.response.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.headers.get("etag").and_then(|v| v.to_str().ok()),
            Some("\"abc\"")
        );
        Ok(())
    }

    /// `body_interrupted` survives a round trip, and a record written before the
    /// field existed still reads.
    ///
    /// **Absence reading as complete is a choice, and not an inference.** It
    /// was justified here by the claim that every producer which never said the
    /// count was partial had read the body to the end. That is not true, and
    /// this proxy is the counterexample: it wrote captures before this field
    /// existed, and an interrupted read left a `body_length` short of the
    /// declared `Content-Length` with nothing on the record to say so. Such a
    /// capture reads back as complete, and the length comparisons then report
    /// the *sender's* framing for a shortfall that was the reading's.
    ///
    /// The choice stands anyway, because the alternative is worse in the
    /// direction that matters. Declining wherever a record cannot answer would
    /// silence those comparisons for every producer that does not write the
    /// field — which is every capture this proxy did not write — trading a
    /// bounded set of stale records for permanent blindness on all of them. The
    /// error the default admits is confined to captures older than the field
    /// and shrinks as they age out; the error it avoids would not.
    ///
    /// The signal itself is not lost, for anyone who needs it later: the field
    /// serializes unconditionally, so a record *lacking* the key was written by
    /// a producer that predates it, and one carrying `false` was written by a
    /// producer that looked and found the body complete. What is chosen here is
    /// only what to do with that difference, and the answer is nothing.
    #[test]
    fn body_interrupted_roundtrips_and_absence_reads_as_complete() -> anyhow::Result<()> {
        let mut tx = make_test_transaction();
        tx.request.body_length = Some(7);
        tx.request.body_interrupted = true;
        tx.response = Some(ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: HeaderMap::new(),
            body_length: Some(3),
            body_interrupted: true,
            trailers: None,
        });

        let tx2: HttpTransaction = serde_json::from_str(&serde_json::to_string(&tx)?)?;
        assert!(tx2.request.body_interrupted);
        assert!(tx2.response.expect("response").body_interrupted);

        // A capture from before the field existed: the key is simply absent.
        let mut value = serde_json::to_value(&tx)?;
        value["request"]
            .as_object_mut()
            .expect("request object")
            .remove("body_interrupted");
        value["response"]
            .as_object_mut()
            .expect("response object")
            .remove("body_interrupted");
        let older: HttpTransaction = serde_json::from_value(value)?;
        assert!(!older.request.body_interrupted);
        assert!(!older.response.expect("response").body_interrupted);

        Ok(())
    }
}
