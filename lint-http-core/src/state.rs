// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! State management for cross-transaction HTTP analysis.
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Identifies a client by IP address and User-Agent string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClientIdentifier {
    pub ip: IpAddr,
    pub user_agent: String,
}

impl ClientIdentifier {
    pub fn new(ip: IpAddr, user_agent: String) -> Self {
        Self { ip, user_agent }
    }
}

/// Key for indexing state records by client and resource.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ResourceKey {
    client: ClientIdentifier,
    resource: String,
}

/// The name a request target is filed under: the target with RFC 9110
/// § 4.2.3's normalizations applied, so that two spellings of one resource
/// share one history.
///
/// **Filed as written, `https://h:443/p` had not seen the validator
/// `https://h/p` sent**, and a conditional request carrying it was told no
/// response for the resource had been recorded. The proxy reconstructs the
/// targets it records in normal form, so only a capture written elsewhere
/// spelled a resource two ways; § 4.2.3 lets any component treat equivalent
/// URIs as one resource, and the history stands in for what the client has
/// seen of the resource, not for a cache key a cache may compare as a string.
///
/// Applied: the scheme and host in lowercase (a userinfo keeps its case), a
/// port that is the scheme's default dropped, an empty path written `/`, and a
/// percent-encoded octet decoded where it is an unreserved character and
/// written with uppercase hex digits where it is not. A target in any other
/// form keeps its spelling but for the percent-encoding.
// cite(RFC 9110 § 4.2.3): "Two HTTP URIs that are equivalent after normalization (using any method) can be assumed to identify the same resource, and any HTTP component MAY perform normalization."
// cite(RFC 9110 § 4.2.3): "The scheme and host are case-insensitive and normally provided in lowercase; all other components are compared in a case-sensitive manner."
// cite(RFC 9110 § 4.2.3): "If the port is equal to the default port for a scheme, the normal form is to omit the port subcomponent."
// cite(RFC 9110 § 4.2.3): "When not being used as the target of an OPTIONS request, an empty path component is equivalent to an absolute path of "/", so the normal form is to provide a path of "/" instead."
// cite(RFC 9110 § 4.2.3): "Characters other than those in the "reserved" set are equivalent to their percent-encoded octets: the normal form is to not encode them (see Sections 2.1 and 2.2 of [URI])."
fn resource_key(target: &str) -> String {
    let is_scheme = |s: &str| {
        s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    };
    let (head, rest) = match target.split_once("://") {
        Some((scheme, after)) if is_scheme(scheme) => {
            let end = after.find(['/', '?', '#']).unwrap_or(after.len());
            let (authority, rest) = after.split_at(end);
            let scheme = scheme.to_ascii_lowercase();
            let (userinfo, hostport) = match authority.rsplit_once('@') {
                Some((userinfo, hostport)) => (format!("{userinfo}@"), hostport),
                None => (String::new(), authority),
            };
            let mut hostport = hostport.to_ascii_lowercase();
            let default = match scheme.as_str() {
                "http" => Some(":80"),
                "https" => Some(":443"),
                _ => None,
            };
            if let Some(port) = default.filter(|port| hostport.ends_with(port)) {
                hostport.truncate(hostport.len() - port.len());
            }
            let rest = if rest.is_empty() || rest.starts_with(['?', '#']) {
                format!("/{rest}")
            } else {
                rest.to_string()
            };
            (format!("{scheme}://{userinfo}{hostport}"), rest)
        }
        _ => (String::new(), target.to_string()),
    };
    format!("{head}{}", percent_encoding_normalized(&rest))
}

/// `s` with each `%XX` decoded where it names an unreserved character, and
/// written with uppercase hex digits where it does not.
// cite(RFC 3986 § 2.3): "unreserved  = ALPHA / DIGIT / "-" / "." / "_" / "~""
fn percent_encoding_normalized(s: &str) -> String {
    let bytes = s.as_bytes();
    let hex = |b: u8| (b as char).to_digit(16);
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                let octet = u8::try_from(h * 16 + l).unwrap_or(0);
                if octet.is_ascii_alphanumeric() || b"-._~".contains(&octet) {
                    out.push(char::from(octet));
                } else {
                    out.push('%');
                    out.push(char::from(bytes[i + 1].to_ascii_uppercase()));
                    out.push(char::from(bytes[i + 2].to_ascii_uppercase()));
                }
                i += 3;
                continue;
            }
        }
        let ch = s[i..].chars().next().expect("a char at a char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// A stored transaction, shared via `Arc` so the deques and every read clone a
/// refcount bump rather than deep-copying the whole transaction. Reads hand
/// these out; rules still observe `&HttpTransaction` through `TransactionHistory`.
pub type SharedTransaction = Arc<crate::http_transaction::HttpTransaction>;

/// The store map plus its secondary indexes, guarded by a **single** lock so
/// every mutation updates all of them atomically. With separate locks, a
/// `cleanup_expired` racing a `record_transaction` that re-creates a
/// just-removed key could prune the fresh index entry and leave live store
/// data invisible to the index-backed reads.
struct Inner {
    store: HashMap<ResourceKey, VecDeque<SharedTransaction>>,
    /// Index mapping resource string to list of clients that have entries for
    /// that resource.  Used to efficiently support cross-client history
    /// queries without scanning every key in `store`.
    resource_index: HashMap<String, Vec<ClientIdentifier>>,
    /// Index mapping connection UUID to the resource keys whose entries belong
    /// to that connection.  Used by `get_history_for_connection`.
    connection_index: HashMap<Uuid, Vec<ResourceKey>>,
    /// Index mapping client to the resource strings it has entries for.  Lets
    /// `collect_for_client` (behind the origin-scoped queries) read just that
    /// client's keys instead of scanning every key in `store`.
    ///
    /// **Ordered, and that is the whole of why it is a `BTreeSet`.**
    /// `collect_for_client` walks this set to build one client's history, and a
    /// `HashSet` walks it in an order Rust randomizes per *process* — so the
    /// history handed to a rule was in a different order in every run. The
    /// timestamp sort the origin-scoped queries apply is stable, which means it
    /// preserves that order for every pair of transactions stamped at the same
    /// instant instead of correcting it, and a capture whose records share a
    /// timestamp is entirely such pairs. Four runs in thirty of one such file
    /// reported a different defect for the same request, from the same binary.
    /// A linter's report has to be a function of its input, so the traversal is
    /// ordered by the resource string: arbitrary as a ranking, reproducible as
    /// an order, and that is the property being bought.
    client_index: HashMap<ClientIdentifier, BTreeSet<String>>,
    /// Exchanges whose answer's header section may already have reached the
    /// client and whose record is not written yet, by id.
    ///
    /// **An answer is recorded when its body ends, and a user agent acts on
    /// it when its header section arrives.** It stores a `Set-Cookie` and
    /// keeps an `ETag` then, so a request it sends while the body is still
    /// streaming may carry what that answer handed it, and that request's own
    /// record can be written, and linted, first. Held here until
    /// [`StateStore::record_transaction`] writes the exchange, and read only
    /// through [`TransactionHistory::handed_to`](crate::transaction_history::TransactionHistory::handed_to),
    /// so no reading of what the client *had* sees an answer that may not
    /// have finished.
    in_flight: HashMap<Uuid, SharedTransaction>,
}

/// Thread-safe store for transaction state with bounded history.
///
/// Each `(client, resource)` key maps to a bounded ring-buffer of recent
/// transactions (newest first).  The `queries` module reads from this store;
/// lint rules never access it directly.
pub struct StateStore {
    inner: Arc<RwLock<Inner>>,
    ttl: Duration,
    max_history: usize,
}

impl StateStore {
    pub fn new(ttl_seconds: u64, max_history: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Inner {
                store: HashMap::new(),
                resource_index: HashMap::new(),
                connection_index: HashMap::new(),
                client_index: HashMap::new(),
                in_flight: HashMap::new(),
            })),
            ttl: Duration::from_secs(ttl_seconds),
            max_history,
        }
    }

    /// Record a transaction for future analysis.
    ///
    /// Pushes to the front of the deque (newest first) and evicts the oldest
    /// entry when the bounded capacity is reached. An exchange
    /// [in flight](Self::begin_in_flight) under the same id is recorded now,
    /// and stops being in flight in the same step.
    pub fn record_transaction(&self, tx: &crate::http_transaction::HttpTransaction) {
        let key = ResourceKey {
            client: tx.client.clone(),
            resource: resource_key(&tx.request.uri),
        };

        let mut inner = self.inner.write();
        inner.in_flight.remove(&tx.id);

        let is_new = !inner.store.contains_key(&key);
        let deque = inner.store.entry(key.clone()).or_default();
        // One deep clone into an `Arc`; every later read clones only the
        // `Arc` (a refcount bump) instead of the whole transaction.
        // A later exchange reads what the client was handed.
        deque.push_front(Arc::new(tx.as_the_client_received_it().into_owned()));
        if deque.len() > self.max_history {
            deque.pop_back();
        }

        if is_new {
            let clients = inner
                .resource_index
                .entry(key.resource.clone())
                .or_default();
            if !clients.iter().any(|c| c == &key.client) {
                clients.push(key.client.clone());
            }
            inner
                .client_index
                .entry(key.client.clone())
                .or_default()
                .insert(key.resource.clone());
        }

        if let Some(conn_id) = tx.connection_id {
            let keys = inner.connection_index.entry(conn_id).or_default();
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }

    /// Hold `tx` as an exchange whose answer's header section has arrived and
    /// whose record is not written yet: the live proxy at the response's
    /// header section, a replay at a record whose request left before the one
    /// it is reading. [`Self::record_transaction`] with the same id ends it.
    pub fn begin_in_flight(&self, tx: &crate::http_transaction::HttpTransaction) {
        self.inner
            .write()
            .in_flight
            .insert(tx.id, Arc::new(tx.as_the_client_received_it().into_owned()));
    }

    /// Stop holding the exchange `id` in flight without recording it: its
    /// record will never be written.
    pub fn abandon_in_flight(&self, id: Uuid) {
        self.inner.write().in_flight.remove(&id);
    }

    /// Every exchange in flight, in no order. The queries filter it with the
    /// predicate they apply to the recorded ones.
    pub fn in_flight(&self) -> Vec<SharedTransaction> {
        self.inner.read().in_flight.values().cloned().collect()
    }

    /// Retrieve the most recent transaction for this client+resource, if any.
    pub fn get_previous(
        &self,
        client: &ClientIdentifier,
        resource: &str,
    ) -> Option<SharedTransaction> {
        let key = ResourceKey {
            client: client.clone(),
            resource: resource_key(resource),
        };

        // Newest by *timestamp*, which is not the deque's front — see
        // `get_history` below for why insertion order is completion order. This
        // is the accessor literally named for the question that comment poses,
        // so it answering it differently from its sibling was a trap waiting
        // for the next rule to reach for the obvious name.
        self.inner
            .read()
            .store
            .get(&key)
            .and_then(|dq| dq.iter().max_by_key(|tx| tx.timestamp).cloned())
    }

    /// Retrieve the full bounded history for this client+resource (newest first).
    pub fn get_history(&self, client: &ClientIdentifier, resource: &str) -> Vec<SharedTransaction> {
        let key = ResourceKey {
            client: client.clone(),
            resource: resource_key(resource),
        };

        let mut entries: Vec<SharedTransaction> = self
            .inner
            .read()
            .store
            .get(&key)
            .map(|dq| dq.iter().cloned().collect())
            .unwrap_or_default();
        // Insertion order is *completion* order, and that is not timestamp
        // order. A transaction is recorded when it finishes, so two requests
        // for the same resource that overlap are recorded in the order they
        // came back rather than the order they went out — which a browser does
        // constantly and a sequential client never does. The deque's
        // `push_front` therefore yields newest-*recorded* first, and
        // `TransactionHistory` requires newest-*stamped* first: without this
        // sort a rule asking for the previous response to a resource can be
        // handed one that came after it. Its two siblings below and in
        // `by_connection` already sort for the same reason; this one did not.
        entries.sort_by_key(|tx| std::cmp::Reverse(tx.timestamp));
        entries
    }
    /// Retrieve the full bounded history across **all clients** for the given
    /// resource string.  The returned vector is sorted newest-first by
    /// timestamp.  This is useful for rules that need to observe behaviour that
    /// crosses client boundaries, such as ensuring `private` responses are not
    /// reused by other clients.
    pub fn get_history_for_resource(&self, resource: &str) -> Vec<SharedTransaction> {
        let mut entries = Vec::new();
        {
            let inner = self.inner.read();
            let resource = resource_key(resource);
            let Some(clients) = inner.resource_index.get(&resource) else {
                return Vec::new();
            };
            for client in clients {
                let key = ResourceKey {
                    client: client.clone(),
                    resource: resource.clone(),
                };
                if let Some(dq) = inner.store.get(&key) {
                    for tx in dq.iter() {
                        entries.push(tx.clone());
                    }
                }
            }
        }
        // ensure newest-first ordering by timestamp (entries from different
        // clients may be interleaved)
        entries.sort_by_key(|tx| std::cmp::Reverse(tx.timestamp));
        entries
    }
    /// Collect all transactions for a given client across all resources (newest first per resource).
    ///
    /// Used by origin-based queries that need to scan across URIs. Reads the
    /// client's resource list from `client_index`, so the cost scales with that
    /// client's history rather than the whole store.
    pub fn collect_for_client(&self, client: &ClientIdentifier) -> Vec<SharedTransaction> {
        let inner = self.inner.read();
        let Some(resources) = inner.client_index.get(client) else {
            return Vec::new();
        };

        let mut entries = Vec::new();
        // One reusable key: the client is cloned once and each resource string
        // is copied into the same buffer, instead of a fresh key per lookup.
        let mut key = ResourceKey {
            client: client.clone(),
            resource: String::new(),
        };
        for resource in resources {
            key.resource.clone_from(resource);
            if let Some(dq) = inner.store.get(&key) {
                entries.extend(dq.iter().cloned());
            }
        }
        entries
    }

    /// Retrieve all transactions that share the given `connection_id`.
    pub fn get_history_for_connection(&self, connection_id: Uuid) -> Vec<SharedTransaction> {
        let inner = self.inner.read();
        let Some(keys) = inner.connection_index.get(&connection_id) else {
            return Vec::new();
        };

        let mut entries = Vec::new();
        for key in keys {
            if let Some(dq) = inner.store.get(key) {
                for tx in dq.iter() {
                    if tx.connection_id == Some(connection_id) {
                        entries.push(tx.clone());
                    }
                }
            }
        }
        entries
    }

    /// Remove expired entries from the store.
    pub fn cleanup_expired(&self) {
        self.cleanup_expired_at(jiff::Timestamp::now());
    }

    /// [`cleanup_expired`](Self::cleanup_expired) with the sweep's instant
    /// supplied, so a caller can age entries without waiting for them to age.
    ///
    /// The public entry point reads the clock once and hands it here — the same
    /// single-instant guarantee, now with the instant nameable. Tests used to
    /// establish it by sleeping past the TTL: four `thread::sleep(2s)` across
    /// this crate, eight seconds of wall clock spent proving arithmetic, and a
    /// test that cannot be made faster than the thing it measures cannot test a
    /// long TTL at all.
    ///
    /// Not `#[cfg(test)]`: a caller replaying a capture is doing exactly this —
    /// sweeping at the recording's time rather than at its own — and the method
    /// is honest about the store not owning a clock.
    pub fn cleanup_expired_at(&self, now: jiff::Timestamp) {
        let mut removed_keys: Vec<ResourceKey> = Vec::new();

        // One write lock across expiry and index pruning: a record_transaction
        // interleaved between the two could otherwise re-create a key whose
        // fresh index entries this pass then wrongly prunes.
        let mut inner = self.inner.write();
        let ttl = jiff::SignedDuration::try_from(self.ttl).unwrap_or(jiff::SignedDuration::ZERO);

        // `now` is the caller's, read once above the lock. It used to be read
        // inside the closure below, where it advanced as the pass walked the
        // store — two entries with the same timestamp judged against different
        // instants, the later deque held to a stricter deadline for no reason
        // but its position in a HashMap iteration. A sweep is one moment.
        for deque in inner.store.values_mut() {
            deque.retain(|tx| {
                let age = now.duration_since(tx.timestamp);
                // If timestamp is in the future (age < 0), treat as expired (remove)
                if age < jiff::SignedDuration::ZERO {
                    return false;
                }
                age <= ttl
            });
        }
        // An exchange whose record was never written ages out like one that
        // was: a capture that never resolved leaves nothing behind.
        inner
            .in_flight
            .retain(|_, tx| now.duration_since(tx.timestamp) <= ttl);
        // identify empties so we can update indexes after removal
        inner.store.retain(|key, dq| {
            if dq.is_empty() {
                removed_keys.push(key.clone());
                false
            } else {
                true
            }
        });

        if !removed_keys.is_empty() {
            for key in &removed_keys {
                if let Some(clients) = inner.resource_index.get_mut(&key.resource) {
                    clients.retain(|c| c != &key.client);
                    if clients.is_empty() {
                        inner.resource_index.remove(&key.resource);
                    }
                }
                if let Some(resources) = inner.client_index.get_mut(&key.client) {
                    resources.remove(&key.resource);
                    if resources.is_empty() {
                        inner.client_index.remove(&key.client);
                    }
                }
            }

            // Set lookup keeps this prune O(entries) instead of
            // O(entries × removed).
            let removed: HashSet<&ResourceKey> = removed_keys.iter().collect();
            inner.connection_index.retain(|_conn_id, keys| {
                keys.retain(|k| !removed.contains(k));
                !keys.is_empty()
            });
        }
    }

    /// Seed the StateStore from a transaction record.
    /// Extracts user-agent from headers and uses localhost IP as placeholder.
    /// Skips transactions without responses.
    pub fn seed_from_transaction(&self, tx: &crate::http_transaction::HttpTransaction) {
        let user_agent = tx
            .request
            .headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .unwrap_or_else(|| "unknown".to_string());

        let client_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        let client = ClientIdentifier::new(client_ip, user_agent);

        if tx.response.is_some() {
            let mut seeded = tx.clone();
            seeded.client = client;
            self.record_transaction(&seeded);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::HeaderMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::thread;

    fn make_client() -> ClientIdentifier {
        ClientIdentifier::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            "test-agent/1.0".to_string(),
        )
    }

    /// RFC 9110 § 4.2.3's equivalences each file a target under one name,
    /// and the name is a fixed point, since a key the client index hands back
    /// is looked up again.
    #[rstest::rstest]
    #[case::default_port("https://h.example:443/p", "https://h.example/p")]
    #[case::http_default_port("http://h.example:80/p", "http://h.example/p")]
    #[case::another_port_kept("https://h.example:8443/p", "https://h.example:8443/p")]
    #[case::port_80_under_https_kept("https://h.example:80/p", "https://h.example:80/p")]
    #[case::scheme_and_host_case("HTTPS://H.Example/P", "https://h.example/P")]
    #[case::userinfo_keeps_its_case("http://Ann@H.example/p", "http://Ann@h.example/p")]
    #[case::empty_path("https://h.example", "https://h.example/")]
    #[case::empty_path_before_a_query("https://h.example?q=1", "https://h.example/?q=1")]
    #[case::unreserved_decoded("https://h.example/%7Ep%2d", "https://h.example/~p-")]
    #[case::reserved_kept_in_uppercase("https://h.example/a%2fb%3F", "https://h.example/a%2Fb%3F")]
    #[case::origin_form("/a%7e?x", "/a~?x")]
    #[case::not_a_uri("*", "*")]
    #[case::a_stray_percent("https://h.example/50%", "https://h.example/50%")]
    fn a_target_is_filed_under_its_normal_form(#[case] target: &str, #[case] key: &str) {
        assert_eq!(resource_key(target), key);
        assert_eq!(resource_key(key), key);
    }

    /// A conditional request spelling the resource another way reads the
    /// history the first spelling recorded.
    #[test]
    fn two_spellings_of_one_resource_share_its_history() {
        let store = StateStore::new(300, 10);
        let client = make_client();
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"v1\"")]);
        tx.client = client.clone();
        tx.request.uri = "https://h.example/p".to_string();
        store.record_transaction(&tx);
        for spelling in [
            "https://h.example:443/p",
            "HTTPS://H.EXAMPLE/p",
            "https://h.example/%70",
        ] {
            assert!(
                store.get_previous(&client, spelling).is_some(),
                "{spelling}"
            );
            assert_eq!(store.get_history(&client, spelling).len(), 1, "{spelling}");
            assert_eq!(
                store.get_history_for_resource(spelling).len(),
                1,
                "{spelling}"
            );
        }
    }

    #[test]
    fn record_and_retrieve_transaction() -> anyhow::Result<()> {
        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/resource";

        use crate::test_helpers::make_test_transaction_with_response;
        let mut tx = make_test_transaction_with_response(
            200,
            &[("etag", "\"abc123\""), ("cache-control", "max-age=3600")],
        );
        tx.client = client.clone();
        tx.request.uri = resource.to_string();

        store.record_transaction(&tx);

        let prev = store.get_previous(&client, resource);
        assert!(prev.is_some());
        let prev = prev.ok_or_else(|| anyhow::anyhow!("expected record to exist"))?;
        let resp = prev
            .response
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("expected response"))?;
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.headers.get("etag").and_then(|v| v.to_str().ok()),
            Some("\"abc123\"")
        );
        assert_eq!(
            resp.headers
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("max-age=3600")
        );
        Ok(())
    }

    #[test]
    fn different_clients_have_separate_state() -> anyhow::Result<()> {
        let store = StateStore::new(300, 10);
        let client1 = ClientIdentifier::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            "client-1".to_string(),
        );
        let client2 = ClientIdentifier::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            "client-2".to_string(),
        );
        let resource = "http://example.com/resource";

        use crate::test_helpers::make_test_transaction_with_response;
        let mut tx1 = make_test_transaction_with_response(200, &[("etag", "\"etag1\"")]);
        tx1.client = client1.clone();
        tx1.request.uri = resource.to_string();
        store.record_transaction(&tx1);

        let mut tx2 = make_test_transaction_with_response(200, &[("etag", "\"etag2\"")]);
        tx2.client = client2.clone();
        tx2.request.uri = resource.to_string();
        store.record_transaction(&tx2);

        let record1 = store
            .get_previous(&client1, resource)
            .ok_or_else(|| anyhow::anyhow!("expected record1 to exist"))?;
        let record2 = store
            .get_previous(&client2, resource)
            .ok_or_else(|| anyhow::anyhow!("expected record2 to exist"))?;

        assert_eq!(
            record1
                .response
                .as_ref()
                .and_then(|r| r.headers.get("etag"))
                .and_then(|v| v.to_str().ok()),
            Some("\"etag1\"")
        );
        assert_eq!(
            record2
                .response
                .as_ref()
                .and_then(|r| r.headers.get("etag"))
                .and_then(|v| v.to_str().ok()),
            Some("\"etag2\"")
        );
        Ok(())
    }

    /// The same question `get_history` answers, asked of the accessor named for
    /// it — and answered the same way.
    #[test]
    fn get_previous_is_the_newest_stamped_not_the_last_recorded() {
        use crate::test_helpers::make_test_transaction_with_response;

        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/res";
        let now = jiff::Timestamp::now();

        let mut earlier = make_test_transaction_with_response(200, &[("etag", "\"early\"")]);
        earlier.client = client.clone();
        earlier.request.uri = resource.to_string();
        earlier.timestamp = now;

        let mut later = make_test_transaction_with_response(200, &[("etag", "\"late\"")]);
        later.client = client.clone();
        later.request.uri = resource.to_string();
        later.timestamp = now + jiff::SignedDuration::from_secs(1);

        // Completion order: the later-stamped one came back first.
        store.record_transaction(&later);
        store.record_transaction(&earlier);

        let previous = store.get_previous(&client, resource).expect("a history");
        assert_eq!(previous.timestamp, later.timestamp);
        // And it agrees with the sibling.
        assert_eq!(
            previous.timestamp,
            store.get_history(&client, resource)[0].timestamp
        );
    }

    /// Concurrent requests for one resource are recorded in the order they
    /// *finished*, which is not the order they started. The history rules read
    /// must still be newest-first by timestamp, or a rule comparing a response
    /// against "the previous one" compares it against a later one.
    #[test]
    fn get_history_is_newest_first_even_when_recorded_out_of_order() {
        use crate::test_helpers::make_test_transaction_with_response;

        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/res";

        let now = jiff::Timestamp::now();
        // Started first, finished last: recorded second.
        let mut earlier = make_test_transaction_with_response(200, &[("etag", "\"early\"")]);
        earlier.client = client.clone();
        earlier.request.uri = resource.to_string();
        earlier.timestamp = now;

        let mut later = make_test_transaction_with_response(200, &[("etag", "\"late\"")]);
        later.client = client.clone();
        later.request.uri = resource.to_string();
        later.timestamp = now + jiff::SignedDuration::from_secs(1);

        // Completion order: the later-stamped one came back first.
        store.record_transaction(&later);
        store.record_transaction(&earlier);

        let history = store.get_history(&client, resource);
        assert_eq!(history.len(), 2);
        assert!(
            history[0].timestamp >= history[1].timestamp,
            "history was not newest-first: {:?} then {:?}",
            history[0].timestamp,
            history[1].timestamp
        );
    }

    #[test]
    fn get_history_for_resource_includes_all_clients() {
        let store = StateStore::new(300, 10);
        let client1 =
            ClientIdentifier::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), "a".to_string());
        let client2 =
            ClientIdentifier::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), "b".to_string());
        let resource = "http://example.com/res";

        use crate::test_helpers::make_test_transaction_with_response;
        let mut tx1 = make_test_transaction_with_response(200, &[("etag", "\"e1\"")]);
        tx1.client = client1;
        tx1.request.uri = resource.to_string();
        tx1.timestamp = jiff::Timestamp::now();
        store.record_transaction(&tx1);

        let mut tx2 = make_test_transaction_with_response(200, &[("etag", "\"e2\"")]);
        tx2.client = client2;
        tx2.request.uri = resource.to_string();
        tx2.timestamp = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(1);
        store.record_transaction(&tx2);

        let history = store.get_history_for_resource(resource);
        assert_eq!(history.len(), 2);
        // newest-first should show tx2 first
        assert_eq!(
            history[0]
                .response
                .as_ref()
                .unwrap()
                .headers
                .get("etag")
                .unwrap()
                .to_str()
                .unwrap(),
            "\"e2\""
        );
    }

    /// An exchange held in flight is handed out until its record is written
    /// under the same id, or until it is abandoned, or until it has outlived
    /// the TTL a recorded one would have; it is never a recorded one.
    #[test]
    fn an_exchange_in_flight_ends_when_its_record_is_written() {
        let store = StateStore::new(1, 10);
        let client = make_client();
        let resource = "http://example.com/resource";
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.to_string();
        let ids = |store: &StateStore| -> Vec<Uuid> {
            store.in_flight().iter().map(|tx| tx.id).collect()
        };

        store.begin_in_flight(&tx);
        assert_eq!(ids(&store), vec![tx.id]);
        assert!(store.get_history(&client, resource).is_empty());
        store.record_transaction(&tx);
        assert!(ids(&store).is_empty());
        assert_eq!(store.get_history(&client, resource).len(), 1);

        let abandoned = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        store.begin_in_flight(&abandoned);
        store.abandon_in_flight(abandoned.id);
        assert!(ids(&store).is_empty());

        let never_written = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        store.begin_in_flight(&never_written);
        store.cleanup_expired_at(jiff::Timestamp::now() + jiff::SignedDuration::from_millis(500));
        assert_eq!(ids(&store), vec![never_written.id]);
        store.cleanup_expired_at(jiff::Timestamp::now() + jiff::SignedDuration::from_secs(2));
        assert!(ids(&store).is_empty());
    }

    #[test]
    fn cleanup_removes_expired_entries() {
        let store = StateStore::new(1, 10); // 1 second TTL
        let client = make_client();
        let resource = "http://example.com/resource";
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.to_string();
        store.record_transaction(&tx);
        // index should contain mapping
        {
            let inner = store.inner.read();
            assert!(inner
                .resource_index
                .get(resource)
                .map(|v| v.contains(&client))
                .unwrap_or(false));
        } // read lock dropped here

        // Sweep two seconds after the fact rather than two seconds later. The
        // TTL is one second, so this is the same arithmetic without the wait.
        // A sweep *inside* the TTL keeps the entry. This half could not be
        // written while expiry was established by sleeping: proving "still
        // fresh after 0.5s" meant sleeping 0.5s and racing the assertion.
        store.cleanup_expired_at(jiff::Timestamp::now() + jiff::SignedDuration::from_millis(500));
        assert!(
            store.get_previous(&client, resource).is_some(),
            "an entry inside its TTL survives the sweep"
        );

        // Sweep two seconds after the fact rather than two seconds later. The
        // TTL is one second, so this is the same arithmetic without the wait.
        store.cleanup_expired_at(jiff::Timestamp::now() + jiff::SignedDuration::from_secs(2));
        assert!(store.get_previous(&client, resource).is_none());
        // index should no longer have resource
        let inner2 = store.inner.read();
        assert!(!inner2.resource_index.contains_key(resource));
    }

    /// The TTL boundary itself, which no sleeping test could sit on: `age <=
    /// ttl` keeps an entry at exactly the TTL and drops it one millisecond
    /// later. Reaching that instant by waiting is a coin flip.
    #[test]
    fn the_ttl_boundary_is_inclusive() {
        let store = StateStore::new(60, 10);
        let client = make_client();
        let resource = "http://example.com/edge";
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.to_string();
        let recorded_at = jiff::Timestamp::now();
        tx.timestamp = recorded_at;
        store.record_transaction(&tx);

        store.cleanup_expired_at(recorded_at + jiff::SignedDuration::from_secs(60));
        assert!(
            store.get_previous(&client, resource).is_some(),
            "an entry exactly at the TTL is not yet expired"
        );

        store.cleanup_expired_at(recorded_at + jiff::SignedDuration::from_millis(60_001));
        assert!(
            store.get_previous(&client, resource).is_none(),
            "one millisecond past the TTL it is"
        );
    }

    /// A timestamp in the future is treated as expired rather than as
    /// infinitely fresh — the clock-skew guard. Also unreachable by sleeping.
    #[test]
    fn a_future_timestamp_is_swept() {
        let store = StateStore::new(3600, 10);
        let client = make_client();
        let resource = "http://example.com/future";
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.to_string();
        tx.timestamp = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
        store.record_transaction(&tx);

        store.cleanup_expired_at(jiff::Timestamp::now());
        assert!(
            store.get_previous(&client, resource).is_none(),
            "a future timestamp is swept, not treated as fresh forever"
        );
    }

    #[test]
    fn get_history_for_resource_uses_index() {
        let store = StateStore::new(300, 10);
        let client1 = make_client();
        let mut client2 = client1.clone();
        client2.user_agent = "other".to_string();
        let resource = "http://example.com/res";

        let mut tx1 =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"a\"")]);
        tx1.client = client1;
        tx1.request.uri = resource.to_string();
        store.record_transaction(&tx1);

        let mut tx2 =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"b\"")]);
        tx2.client = client2;
        tx2.request.uri = resource.to_string();
        store.record_transaction(&tx2);

        let history = store.get_history_for_resource(resource);
        assert_eq!(history.len(), 2);
    }

    use rstest::rstest;

    #[rstest]
    #[case(60, -30, true)]
    #[case(60, -120, false)]
    #[case(60, 60, false)]
    fn cleanup_expiry_cases(
        #[case] ttl_secs: u64,
        #[case] offset_secs: i64,
        #[case] expect_present: bool,
    ) {
        let store = StateStore::new(ttl_secs, 10);
        let client = make_client();
        let resource = format!("http://example.com/cleanup/{}", offset_secs);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.clone();
        tx.timestamp = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(offset_secs);
        store.record_transaction(&tx);

        store.cleanup_expired();

        if expect_present {
            assert!(store.get_previous(&client, &resource).is_some());
        } else {
            assert!(store.get_previous(&client, &resource).is_none());
        }
    }

    #[test]
    fn concurrent_access_is_safe() -> anyhow::Result<()> {
        let store = Arc::new(StateStore::new(300, 10));
        let client = make_client();
        let resource = "http://example.com/resource";

        let store1 = store.clone();
        let client1 = client.clone();
        let resource1 = resource.to_string();
        let handle1 = thread::spawn(move || {
            for i in 0..100 {
                let mut tx = crate::test_helpers::make_test_transaction();
                tx.client = client1.clone();
                tx.request.uri = resource1.clone();
                tx.response = Some(crate::http_transaction::ResponseInfo {
                    status: 200 + i,
                    version: "HTTP/1.1".into(),
                    headers: HeaderMap::new(),

                    body_length: None,
                    body_interrupted: false,
                    trailers: None,
                });
                store1.record_transaction(&tx);
            }
        });

        let store2 = store.clone();
        let client2 = client.clone();
        let resource2 = resource.to_string();
        let handle2 = thread::spawn(move || {
            for _ in 0..100 {
                let _ = store2.get_previous(&client2, &resource2);
            }
        });

        if let Err(e) = handle1.join() {
            panic!("thread1 panicked: {:?}", e);
        }
        if let Err(e) = handle2.join() {
            panic!("thread2 panicked: {:?}", e);
        }

        // Should complete without panicking
        let record = store.get_previous(&client, resource);
        assert!(record.is_some());
        Ok(())
    }

    #[rstest]
    #[case(Some("test-client/1.0"), true, true)]
    #[case(None, true, true)]
    #[case(Some("other"), false, false)]
    fn test_seed_from_transaction(
        #[case] user_agent: Option<&str>,
        #[case] has_response: bool,
        #[case] expect_seeded: bool,
    ) -> anyhow::Result<()> {
        let store = StateStore::new(300, 10);
        let uri = "http://example.com/resource";

        let mut tx = if has_response {
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"123\"")])
        } else {
            crate::test_helpers::make_test_transaction()
        };

        if let Some(ua) = user_agent {
            tx.request.headers.insert("user-agent", ua.parse()?);
        } else {
            tx.request.headers.remove("user-agent");
        }
        tx.request.uri = uri.to_string();

        store.seed_from_transaction(&tx);

        let expected_ua = user_agent.unwrap_or("unknown");
        let client = ClientIdentifier::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            expected_ua.to_string(),
        );

        let prev = store.get_previous(&client, uri);
        if expect_seeded {
            assert!(
                prev.is_some(),
                "Should have seeded for UA={}, has_resp={}",
                expected_ua,
                has_response
            );
        } else {
            assert!(
                prev.is_none(),
                "Should NOT have seeded for UA={}, has_resp={}",
                expected_ua,
                has_response
            );
        }
        Ok(())
    }

    #[test]
    fn bounded_history_evicts_oldest() {
        let store = StateStore::new(300, 3);
        let client = make_client();
        let resource = "http://example.com/resource";

        for i in 0..5u16 {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200 + i, &[]);
            tx.client = client.clone();
            tx.request.uri = resource.to_string();
            store.record_transaction(&tx);
        }

        let history = store.get_history(&client, resource);
        assert_eq!(history.len(), 3);
        // Newest first: 204, 203, 202
        assert_eq!(history[0].response.as_ref().unwrap().status, 204);
        assert_eq!(history[1].response.as_ref().unwrap().status, 203);
        assert_eq!(history[2].response.as_ref().unwrap().status, 202);
    }

    /// An answer the proxy withheld is in the history as the 502 the client
    /// was handed, both while in flight and once recorded: its `Set-Cookie`
    /// was never sent to the client. One it relayed is kept as it is.
    #[rstest]
    #[case::withheld(Some("a coding the client cannot be told of"), 502, false)]
    #[case::relayed(None, 200, true)]
    fn the_history_holds_what_the_client_was_handed(
        #[case] withheld: Option<&str>,
        #[case] status: u16,
        #[case] cookie_kept: bool,
    ) {
        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/coded";
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("set-cookie", "sid=2")],
        );
        tx.client = client.clone();
        tx.request.uri = resource.to_string();
        tx.withheld_from_client = withheld.map(str::to_string);

        store.begin_in_flight(&tx);
        let held = store.in_flight();
        store.record_transaction(&tx);
        let history = store.get_history(&client, resource);
        for seen in [&held[0], &history[0]] {
            let resp = seen.response.as_ref().expect("a response");
            assert_eq!(resp.status, status);
            assert_eq!(resp.headers.contains_key("set-cookie"), cookie_kept);
        }
        // The record itself is the origin's, for the rules judging it.
        assert_eq!(tx.response.as_ref().unwrap().status, 200);
    }

    #[test]
    fn get_history_returns_newest_first() {
        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/resource";

        for i in 0..3u16 {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200 + i, &[]);
            tx.client = client.clone();
            tx.request.uri = resource.to_string();
            store.record_transaction(&tx);
        }

        let history = store.get_history(&client, resource);
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].response.as_ref().unwrap().status, 202);
        assert_eq!(history[1].response.as_ref().unwrap().status, 201);
        assert_eq!(history[2].response.as_ref().unwrap().status, 200);
    }

    #[test]
    fn collect_for_client_returns_all_resources() {
        let store = StateStore::new(300, 10);
        let client = make_client();

        let mut tx1 = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx1.client = client.clone();
        tx1.request.uri = "http://example.com/a".to_string();
        store.record_transaction(&tx1);

        let mut tx2 = crate::test_helpers::make_test_transaction_with_response(201, &[]);
        tx2.client = client.clone();
        tx2.request.uri = "http://example.com/b".to_string();
        store.record_transaction(&tx2);

        let all = store.collect_for_client(&client);
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn collect_for_client_excludes_other_clients() {
        let store = StateStore::new(300, 10);
        let client1 = make_client();
        let client2 =
            ClientIdentifier::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "other".to_string());

        let mut tx1 = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx1.client = client1.clone();
        tx1.request.uri = "http://example.com/a".to_string();
        store.record_transaction(&tx1);

        let mut tx2 = crate::test_helpers::make_test_transaction_with_response(201, &[]);
        tx2.client = client2;
        tx2.request.uri = "http://example.com/a".to_string();
        store.record_transaction(&tx2);

        let c1_txs = store.collect_for_client(&client1);
        assert_eq!(c1_txs.len(), 1);
        assert_eq!(c1_txs[0].response.as_ref().unwrap().status, 200);
    }

    #[test]
    fn get_history_for_connection_returns_matching_transactions() {
        let store = StateStore::new(300, 10);
        let client = make_client();
        let conn_id = uuid::Uuid::new_v4();

        let mut tx1 = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx1.client = client.clone();
        tx1.request.uri = "http://example.com/a".to_string();
        tx1.connection_id = Some(conn_id);
        store.record_transaction(&tx1);

        let mut tx2 = crate::test_helpers::make_test_transaction_with_response(201, &[]);
        tx2.client = client.clone();
        tx2.request.uri = "http://example.com/b".to_string();
        tx2.connection_id = Some(conn_id);
        store.record_transaction(&tx2);

        // Different connection
        let mut tx3 = crate::test_helpers::make_test_transaction_with_response(202, &[]);
        tx3.client = client;
        tx3.request.uri = "http://example.com/c".to_string();
        tx3.connection_id = Some(uuid::Uuid::new_v4());
        store.record_transaction(&tx3);

        let history = store.get_history_for_connection(conn_id);
        assert_eq!(history.len(), 2);
        let statuses: Vec<u16> = history
            .iter()
            .map(|t| t.response.as_ref().unwrap().status)
            .collect();
        assert!(statuses.contains(&200));
        assert!(statuses.contains(&201));
    }

    #[test]
    fn get_history_for_connection_returns_empty_for_unknown() {
        let store = StateStore::new(300, 10);
        let history = store.get_history_for_connection(uuid::Uuid::new_v4());
        assert!(history.is_empty());
    }

    #[test]
    fn connection_index_updated_on_record() {
        let store = StateStore::new(300, 10);
        let client = make_client();
        let conn_id = uuid::Uuid::new_v4();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client;
        tx.request.uri = "http://example.com/x".to_string();
        tx.connection_id = Some(conn_id);
        store.record_transaction(&tx);

        let inner = store.inner.read();
        assert!(inner.connection_index.contains_key(&conn_id));
        assert!(!inner.connection_index.get(&conn_id).unwrap().is_empty());
    }

    #[test]
    fn cleanup_expired_prunes_connection_index() {
        let store = StateStore::new(1, 10); // 1-second TTL
        let client = make_client();
        let conn_id = uuid::Uuid::new_v4();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client;
        tx.request.uri = "http://example.com/conn-cleanup".to_string();
        tx.connection_id = Some(conn_id);
        store.record_transaction(&tx);

        // connection_index should have an entry
        {
            let inner = store.inner.read();
            assert!(inner.connection_index.contains_key(&conn_id));
        }

        // Expire by naming the instant, not by waiting for it.
        store.cleanup_expired_at(jiff::Timestamp::now() + jiff::SignedDuration::from_secs(2));

        // connection_index should be pruned
        let inner = store.inner.read();
        assert!(
            !inner.connection_index.contains_key(&conn_id),
            "connection_index should be pruned after cleanup"
        );
    }

    #[test]
    fn cleanup_expired_prunes_client_index() {
        let store = StateStore::new(1, 10); // 1-second TTL
        let client = make_client();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = "http://example.com/client-cleanup".to_string();
        store.record_transaction(&tx);

        {
            let inner = store.inner.read();
            assert!(inner.client_index.contains_key(&client));
        }

        // Expire by naming the instant, not by waiting for it.
        store.cleanup_expired_at(jiff::Timestamp::now() + jiff::SignedDuration::from_secs(2));

        let inner = store.inner.read();
        assert!(
            !inner.client_index.contains_key(&client),
            "client_index should be pruned after cleanup"
        );
        drop(inner);
        assert!(store.collect_for_client(&client).is_empty());
    }

    /// One client's history comes back in an order the input decides, not one
    /// the process does.
    ///
    /// **Eight resources recorded at one instant.** Every transaction here
    /// carries the same timestamp, so the stable sort the origin-scoped queries
    /// apply preserves whatever order this function produced — it corrects
    /// nothing and cannot. With a `HashSet` behind `client_index` that order was
    /// Rust's per-process hash seed: one file, one binary, a different report in
    /// four runs of thirty, because a rule that reconstructs state from history
    /// by last-write-wins was handed the writes in a different sequence.
    ///
    /// Eight is chosen so the assertion cannot pass by luck: one of 40320
    /// orderings is the sorted one.
    #[test]
    fn one_clients_history_is_ordered_by_its_input_and_not_by_a_hash_seed() {
        let store = StateStore::new(300, 10);
        let client = make_client();
        let at = jiff::Timestamp::now();

        // Inserted in an order that is neither sorted nor reversed, so a
        // traversal borrowing insertion order fails this too.
        for path in ["/d", "/a", "/h", "/c", "/f", "/b", "/g", "/e"] {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.client = client.clone();
            tx.request.uri = format!("http://example.com{path}");
            tx.timestamp = at;
            store.record_transaction(&tx);
        }

        let uris: Vec<String> = store
            .collect_for_client(&client)
            .iter()
            .map(|tx| tx.request.uri.clone())
            .collect();
        assert_eq!(
            uris,
            [
                "http://example.com/a",
                "http://example.com/b",
                "http://example.com/c",
                "http://example.com/d",
                "http://example.com/e",
                "http://example.com/f",
                "http://example.com/g",
                "http://example.com/h",
            ],
        );
    }

    #[test]
    fn client_index_no_duplicate_resources() {
        let store = StateStore::new(300, 10);
        let client = make_client();

        // Two transactions on the same resource → one index entry.
        for i in 0..2u16 {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200 + i, &[]);
            tx.client = client.clone();
            tx.request.uri = "http://example.com/dup".to_string();
            store.record_transaction(&tx);
        }

        let inner = store.inner.read();
        assert_eq!(inner.client_index.get(&client).map(|r| r.len()), Some(1));
        drop(inner);
        assert_eq!(store.collect_for_client(&client).len(), 2);
    }

    #[test]
    fn connection_index_no_duplicate_keys() {
        let store = StateStore::new(300, 10);
        let client = make_client();
        let conn_id = uuid::Uuid::new_v4();

        // Record two transactions on the same connection + resource
        for i in 0..2u16 {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200 + i, &[]);
            tx.client = client.clone();
            tx.request.uri = "http://example.com/x".to_string();
            tx.connection_id = Some(conn_id);
            store.record_transaction(&tx);
        }

        let inner = store.inner.read();
        // Should only have one key entry (same resource key)
        assert_eq!(inner.connection_index.get(&conn_id).unwrap().len(), 1);
    }
}
