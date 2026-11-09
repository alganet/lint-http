<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# origin_agent_cluster_empty

Origin-Agent-Cluster is written with no boolean on it

## Message

Origin-Agent-Cluster is written with no value, which a browser ignores as it ignores an absent header, so the field requests neither agent cluster: write `?1` for an origin-keyed one, or `?0` for a site-keyed one

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [HTML §7.1.2](https://html.spec.whatwg.org/multipage/browsers.html#origin-keyed-agent-clusters): `Origin-Agent-Cluster` — a structured-header boolean; only the `?1` true value requests an origin-keyed agent cluster

## Configuration

```toml
[violations.origin_agent_cluster_empty]
# Origin-Agent-Cluster is written with no boolean on it
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [origin_isolated_header_valid](../rules/origin_isolated_header_valid.md)
