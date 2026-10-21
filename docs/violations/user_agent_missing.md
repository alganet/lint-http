<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# user_agent_missing

A request does not say what sent it

## Message

Request carries no User-Agent, so the server is not told which software sent it, which is what it uses to scope reported interoperability problems and to work around a client's limitations; a user agent sends one unless it was configured not to

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9110 §10.1.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.5): `A user agent SHOULD send a User-Agent header field in each request unless specifically configured not to do so.` The exception is a fact about the sender's configuration rather than about the request, so a conforming suppression and a plain omission are the same absence here and both are reported

## Configuration

```toml
[violations.user_agent_missing]
# A request does not say what sent it
severity = "info"
```

## Reported By

- [user_agent_present](../rules/user_agent_present.md)
