<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# permessage-deflate Response Parameters Valid

## Description

Reads the `permessage-deflate` extension a `101` accepts in `Sec-WebSocket-Extensions` for the parameters RFC 7692 §7 gives it. RFC 6455 §9.1 leaves an extension's parameters to the extension's own document, and RFC 7692 has the client *Fail the WebSocket Connection* over a response meeting any of three conditions this rule reads: **a parameter not defined for a response**, **a parameter with an invalid value**, and **one parameter written twice**. The four defined parameters are `server_no_context_takeover` and `client_no_context_takeover`, which take no value, and `server_max_window_bits` and `client_max_window_bits`, which in a response take a decimal from 8 to 15 without leading zeroes. Names are compared without regard to case, and a value written as a `quoted-string` is read after unescaping.

**And `client_max_window_bits` only where the offer carried it.** §7.1.2.2: a response to an offer without the parameter MUST NOT include it, since carrying it is how a client says it supports being limited. This is read only when the request offered `permessage-deflate` at all, and a response is compared with every such offer it could be answering: the finding needs none of them to carry the parameter.

**What this rule does not decide.** Whether the field derives from §9.1's grammar is `sec_websocket_extensions_syntax`'s finding, and a value that does not unescape is not read here; whether the server accepted an extension the client never offered is `websocket_handshake_valid`'s. A response that is not a `101` accepts nothing, and the client's offer is not read: §7 has a server decline a malformed offer, which costs the compression and not the connection.

## Violations

- [permessage_deflate_client_max_window_bits_forbidden](../violations/permessage_deflate_client_max_window_bits_forbidden.md) — A permessage-deflate response limits a client window the offer did not let it limit
- [permessage_deflate_parameter_duplicated](../violations/permessage_deflate_parameter_duplicated.md) — An accepted permessage-deflate names one parameter twice
- [permessage_deflate_parameter_invalid](../violations/permessage_deflate_parameter_invalid.md) — An accepted permessage-deflate carries a parameter or value RFC 7692 does not define

## Specifications

- [RFC 7692 §7](https://www.rfc-editor.org/rfc/rfc7692.html#section-7): The "permessage-deflate" Extension — four extension parameters, and the response a client MUST fail the connection over
- [RFC 7692 §7.1.1.1](https://www.rfc-editor.org/rfc/rfc7692.html#section-7.1.1.1): The "server_no_context_takeover" Extension Parameter — it has no value in a response
- [RFC 7692 §7.1.1.2](https://www.rfc-editor.org/rfc/rfc7692.html#section-7.1.1.2): The "client_no_context_takeover" Extension Parameter — it has no value in a response
- [RFC 7692 §7.1.2.1](https://www.rfc-editor.org/rfc/rfc7692.html#section-7.1.2.1): The "server_max_window_bits" Extension Parameter — in a response, a decimal integer from 8 to 15 without leading zeroes
- [RFC 7692 §7.1.2.2](https://www.rfc-editor.org/rfc/rfc7692.html#section-7.1.2.2): The "client_max_window_bits" Extension Parameter — in a response, a decimal integer from 8 to 15, and never when the offer lacked it

## Configuration

```toml
[rules.permessage_deflate_response_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; server_max_window_bits=10
```

### ❌ Bad one parameter written twice, which the client fails the connection over

```http
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; server_no_context_takeover
```

### ❌ Bad a window of 2^16 bytes, where RFC 7692 allows 8 to 15

```http
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=16
```

### ❌ Bad a limit on the client's window, which an offer without client_max_window_bits did not let the server set

```http
GET /chat HTTP/1.1
Host: example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
Sec-WebSocket-Extensions: permessage-deflate

HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits=10
```
