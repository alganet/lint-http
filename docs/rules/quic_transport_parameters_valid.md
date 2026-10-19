<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# QUIC Transport Parameters

## Description

Validates that the QUIC transport parameters advertised for HTTP/3 are reasonable. The proxy emits a `QuicTransportParams` event for the parameters **it advertises on its own client-facing HTTP/3 endpoint**, and this rule checks those. It does **not** validate a remote origin's parameters on the upstream leg: the QUIC stack exposes no way to read a peer's transport parameters, so an origin's are not observable and go unchecked here. The checks:

* **Bidirectional streams allowed** — `initial_max_streams_bidi` should be non-zero (RFC 9114 §6.1) so that at least one HTTP/3 request stream can be opened; only an explicit 0 is flagged, not an absent value or a value below the §6.1 floor of 100.
* **Connection flow control** — `initial_max_data` should be non-zero so that data can actually be transferred (a reasonableness check; RFC 9000 §18.2 permits 0, raisable via MAX_DATA).
* **Stream flow control** — the per-stream windows should be non-zero so streams can carry data: `initial_max_stream_data_bidi_remote` for the client's request streams (RFC 9114 §6.1) and `initial_max_stream_data_uni` for the control/QPACK streams, which RFC 9114 §6.2 asks to be at least 1,024 bytes. `initial_max_stream_data_bidi_local` governs server-initiated bidirectional streams, which HTTP/3 does not use, so its non-zero check is a reasonableness heuristic.
* **Idle timeout** — `max_idle_timeout_ms` should be set (non-zero) to prevent idle connections from consuming server resources indefinitely, and should not be excessively large (>10 minutes); both are reasonableness heuristics, since 0/absent legally disables the timeout (RFC 9000 §18.2).

## Violations

- [quic_connection_flow_control_invalid](../violations/quic_connection_flow_control_invalid.md) — QUIC parameters advertise no connection-level flow control
- [quic_control_stream_limit_invalid](../violations/quic_control_stream_limit_invalid.md) — QUIC parameters leave no room for HTTP/3's control streams
- [quic_idle_timeout_invalid](../violations/quic_idle_timeout_invalid.md) — QUIC idle timeout reclaims nothing
- [quic_request_stream_limit_invalid](../violations/quic_request_stream_limit_invalid.md) — QUIC parameters leave no room for an HTTP/3 request stream

## Specifications

- [RFC 9000 §18.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2): Transport Parameter Definitions — what each initial limit means, and that a zero or absent value is legal with a defined effect rather than a defect
- [RFC 9114 §6.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1): Bidirectional Streams — an HTTP/3 server SHOULD configure non-zero minimums for the number of permitted streams and the initial stream flow-control window, and HTTP/3 does not use server-initiated bidirectional streams
- [RFC 9114 §6.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2): Unidirectional Streams — restricting the number or the flow-control window of these streams makes the peer reach the limit early and block, which for HTTP/3 means the control and QPACK streams

## Configuration

```toml
[rules.quic_transport_parameters_valid]
enabled = true
```

## Examples

### ✅ Good

```http
initial_max_streams_bidi = 256
initial_max_data = 4194304       (4 MiB)
max_idle_timeout_ms = 30000         (30 seconds)
initial_max_stream_data_bidi_local = 1048576   (1 MiB)
initial_max_stream_data_bidi_remote = 1048576  (1 MiB)
initial_max_stream_data_uni = 1048576          (1 MiB)
```

### ❌ Bad (zero bidirectional streams)

```http
initial_max_streams_bidi = 0
# Violation: an HTTP/3 server should permit request streams (RFC 9114 §6.1)
```

### ❌ Bad (no idle timeout)

```http
max_idle_timeout = 0
# Violation: connections may remain idle indefinitely
```

### ❌ Bad (excessive idle timeout)

```http
max_idle_timeout = 3600000  (1 hour)
# Violation: excessively large idle timeout wastes server resources
```
