// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! A wrapped command keeps the descriptor limit it was started with, and the
//! proxy wrapping it takes the hard limit.
//!
//! Its own test binary because it moves the process's soft limit, which every
//! test sharing the process would see.

#![cfg(target_os = "linux")]

use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

use lint_http::config::Config;

#[tokio::test]
async fn a_wrapped_command_keeps_its_limit_and_the_proxy_takes_the_hard_one() -> anyhow::Result<()>
{
    let start = getrlimit(Resource::Nofile);
    let Some(hard) = start.maximum else {
        // An unlimited hard limit has no number to compare against.
        return Ok(());
    };
    // A login session's soft limit, below its hard one: the shape that ran
    // the proxy out. Nothing in this binary holds more than a few dozen.
    let session = 1024.min(hard);
    if session == hard {
        return Ok(());
    }
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(session),
            maximum: Some(hard),
        },
    )?;

    let dir = std::env::temp_dir().join(format!("lint-http-nofile-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let told = dir.join("limit");
    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    let run = lint_http::proxied_run::run_proxied(
        cfg,
        "sh",
        &[
            "-c".to_string(),
            format!("ulimit -Sn > '{}'", told.display()),
        ],
        None,
        true,
    )
    .await?;
    let child = std::fs::read_to_string(&told)?;
    let after = getrlimit(Resource::Nofile).current;
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(run.exit_code, Some(0));
    assert_eq!(
        child.trim(),
        session.to_string(),
        "the command was started with another limit"
    );
    assert_eq!(after, Some(hard), "the proxy kept the session's soft limit");
    Ok(())
}
