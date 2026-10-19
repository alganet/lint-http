<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# quic_control_stream_limit_invalid

QUIC parameters leave no room for HTTP/3's control streams

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 9114 §6.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2): Unidirectional Streams — restricting the number or the flow-control window of these streams makes the peer reach the limit early and block, which for HTTP/3 means the control and QPACK streams

## Configuration

```toml
[violations.quic_control_stream_limit_invalid]
# QUIC parameters leave no room for HTTP/3's control streams
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [quic_transport_parameters_valid](../rules/quic_transport_parameters_valid.md)
