<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# origin_agent_cluster_malformed

Origin-Agent-Cluster carries something that is not a boolean

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [HTML §7.1.2](https://html.spec.whatwg.org/multipage/browsers.html#origin-keyed-agent-clusters): `Origin-Agent-Cluster` — a structured-header boolean; only the `?1` true value requests an origin-keyed agent cluster

## Configuration

```toml
[violations.origin_agent_cluster_malformed]
# Origin-Agent-Cluster carries something that is not a boolean
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [origin_isolated_header_valid](../rules/origin_isolated_header_valid.md)
