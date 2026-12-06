// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The descriptor budget a proxy needs.
//!
//! A proxy holds two descriptors for each connection it carries: the client's
//! and the upstream one opened for it. A login session commonly starts every
//! process with a soft limit of 1024 under a hard one hundreds of times larger,
//! so 600 clients an origin serves directly ran the proxy out: new connections
//! waited unaccepted and upstream connects failed into `502`s. The soft limit
//! is the process's to raise up to the hard one, and it is raised here.
//!
//! **A child keeps the limit it would have had.** Some programs close every
//! descriptor up to the soft limit before they exec a helper, and a limit of a
//! million makes that a pause of seconds. So `run` and `use` raise the limit
//! only once their command has been spawned with the one they inherited, and
//! `proxy-start`, which spawns nothing, raises it as it starts.

/// Raise the soft limit on open descriptors to the hard limit. Idempotent, and
/// silent where it cannot: the proxy then runs within the limit it was given,
/// as it always did.
#[cfg(unix)]
pub fn raise_soft_limit() {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

    let limit = getrlimit(Resource::Nofile);
    // `None` is unlimited, which nothing raises.
    let Some(current) = limit.current else {
        return;
    };
    // The hard limit first. macOS refuses a soft limit on descriptors above
    // OPEN_MAX (10240) however high the hard one is, so that is the second.
    for wanted in [limit.maximum, Some(10_240)] {
        if wanted.is_some_and(|w| w <= current) {
            continue;
        }
        let raised = Rlimit {
            current: wanted,
            maximum: limit.maximum,
        };
        if setrlimit(Resource::Nofile, raised).is_ok() {
            tracing::debug!(from = current, to = ?wanted, "raised the soft limit on open descriptors");
            return;
        }
    }
}

/// Windows has no per-process descriptor limit to raise.
#[cfg(not(unix))]
pub fn raise_soft_limit() {}
