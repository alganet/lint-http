// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Origin-Agent-Cluster` defects — a response header whose whole value is one
//! structured-field boolean, and the ways a sender writes something that is
//! not one.
//!
//! **The first subject here that exists for a single rule.** Every other one is
//! shared: a production several fields write their values in, a field two
//! mirrored rules read from opposite ends of the exchange, a sentence nineteen
//! rules word nineteen ways. This one is read by
//! `origin_isolated_header_valid` and by nothing else, and it is written down
//! anyway — because a violation id is what an operator configures, and an
//! operator configures a *defect in the traffic*, not the internal arrangement
//! of the crate that noticed it.
//!
//! **The subject is the field, and this field is the argument for that.** The
//! rule is named `origin_isolated_header_valid`, after the `Origin-Isolation`
//! proposal that never shipped; the header browsers honour is
//! `Origin-Agent-Cluster`. An id built from the rule would make an operator
//! silence a defect under the name of a header that does not exist, and would
//! move the day the rule is renamed or absorbed — neither of which is a fact
//! about the traffic. So the ids here name the field, exactly as
//! `docs/development.md` says and for the reason it gives, and the long tail of
//! rules whose findings are their own document's statements needs no new kind
//! of subject: it needs the field spelled out.
//!
//! **What HTML asks of the value, in one sentence and one consequence.** The
//! value must be a boolean, which is an Item and not a List; and any value that
//! is not the true value `?1` is ignored. The first is a grammar, so writing a
//! list, writing nothing, or writing something a boolean's production does not
//! admit breaks it, and those are the entries here.
//!
//! **`?0` is not reported.** It is a well-formed boolean, and it is not the
//! no-op HTML's sentence makes it: a browser keying documents by origin when
//! the header is absent, as Chromium does by default, reads `?0` as a request
//! for a site-keyed agent cluster, the one that lets `document.domain` relax
//! the same-origin check, and MDN documents it as that request. An entry that
//! said `?0` asks for what an absent header gives was retired for it.
//!
//! **`unsafe-none` is not that, and used to be filed as though it were.** The
//! two entries divided the value by whether it was written once, so `?0` and
//! `unsafe-none` arrived under one id and one sentence calling each of them
//! invalid — while RFC 9651 § 4.2.8 admits exactly two strings and `?0` is one
//! of them.

use crate::lint::{Severity, Strength};
use crate::rules::SpecRef;
use crate::violations::defects;

/// Where the header is defined, what it requests, and the two sentences the
/// entries below enforce.
pub const HTML_7_1_2: SpecRef = SpecRef {
    spec: "HTML",
    section: Some("7.1.2"),
    url: "https://html.spec.whatwg.org/multipage/browsers.html#origin-keyed-agent-clusters",
    note: "`Origin-Agent-Cluster` — a structured-header boolean; only the `?1` true value requests an origin-keyed agent cluster",
};

defects! {
    /// The header is written and no boolean is written on it: an empty value,
    /// or one made of nothing but the commas of a list.
    ///
    /// An empty value is a server that meant to state a preference and emitted
    /// nothing — a template that expanded to nothing, or a proxy that dropped
    /// the value and kept the line.
    ///
    /// `error`, off the keyword: HTML binds the sender to a boolean, and a
    /// recipient handed none ignores the header, so the origin-keyed agent
    /// cluster it was written to request is not requested — the way
    /// [`cross_origin_opener_policy_invalid`](crate::violations::cross_origin)
    /// leaves a deployment without the isolation it wrote a header for.
    ///
    // cite(HTML § 7.1.2, label: Origin-Agent-Cluster is a boolean): "This header is a structured header whose value must be a boolean."
    ORIGIN_AGENT_CLUSTER_EMPTY = {
        id: "origin_agent_cluster_empty",
        title: "Origin-Agent-Cluster is written with no boolean on it",
        message: "Origin-Agent-Cluster is written with no value, which a browser ignores as it ignores an absent header, so the field requests neither agent cluster: write `?1` for an origin-keyed one, or `?0` for a site-keyed one",
        default_severity: Severity::Error,
        spec: &[HTML_7_1_2],
        strength: Strength::Must,
    }

    /// What is written on the line is not a boolean, in either of the two ways
    /// that can happen. `?1, ?1` is a List, and a List is not a boolean however
    /// true each of its members is; `unsafe-none` is one Item and the boolean's
    /// production never admits it. Both are the grammar being broken rather
    /// than a preference being refused, and in both a recipient is left with a
    /// field it has no sentence for — which member to read, or what value it
    /// read at all.
    ///
    /// The message is the site's, because the operator's next question is which
    /// value arrived and the two shapes answer it differently.
    ///
    /// `error`, for [`ORIGIN_AGENT_CLUSTER_EMPTY`]'s reason: the same sentence
    /// binds the sender, and the header is ignored the same way.
    ///
    // cite(HTML § 7.1.2, label: Origin-Agent-Cluster is a boolean): "This header is a structured header whose value must be a boolean."
    ORIGIN_AGENT_CLUSTER_MALFORMED = {
        id: "origin_agent_cluster_malformed",
        title: "Origin-Agent-Cluster carries something that is not a boolean",
        message: "",
        default_severity: Severity::Error,
        spec: &[HTML_7_1_2],
        strength: Strength::Must,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The subject is the field and not the rule, and the ids say so — a rule
    /// named for a proposal that never shipped reports defects named for the
    /// header that did.
    #[test]
    fn every_id_names_the_field_rather_than_the_rule_that_reads_it() {
        for def in [&ORIGIN_AGENT_CLUSTER_EMPTY, &ORIGIN_AGENT_CLUSTER_MALFORMED] {
            assert!(
                def.id.starts_with("origin_agent_cluster_"),
                "{} is not spelled for the field",
                def.id,
            );
            assert!(
                !def.id.contains("isolated"),
                "{} is spelled for the rule",
                def.id,
            );
        }
    }

    /// An entry leaves its message to the site exactly when the value that
    /// reaches it is not known here. `_malformed` is that one — a list or a
    /// token, and the operator's next question is which — while `_empty` has
    /// nothing to quote back.
    #[test]
    fn an_entry_leaves_its_message_to_the_site_when_the_value_is_not_known_here() {
        assert!(!ORIGIN_AGENT_CLUSTER_EMPTY.message.is_empty());
        assert!(ORIGIN_AGENT_CLUSTER_MALFORMED.message.is_empty());
    }
}
