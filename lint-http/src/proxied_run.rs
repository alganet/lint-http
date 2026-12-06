// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! One command, run against a proxy that exists only for it.
//!
//! The question this answers: *how does an arbitrary program get linted without
//! anyone configuring anything?* The proxy already lints everything that
//! crosses it, so nothing here knows about rules — the whole job is to stand a
//! proxy up on a port nobody chose, tell the child where it is, and take it
//! down again with the captures flushed.
//!
//! **Nothing outlives the run.** The CA is generated into a temporary directory
//! and deleted with it, so wrapping a command never leaves an interception CA
//! on the machine and never asks anyone to install one. That is the reason a
//! fresh CA per run is right rather than merely acceptable: the child is handed
//! the certificate directly, so the CA has no reason to persist, and a CA that
//! does not persist cannot be used against the machine later.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::capture::{self, CaptureRecord, CaptureWriter};
use crate::client_env;
use crate::config::Config;
use crate::proxy;

/// A temporary directory that is removed when the run ends, however it ends.
///
/// The same ownership argument the test guard makes, for the same reason: the
/// paths are handed out in one place and cleaned up in another, and every path
/// between them runs through `?`.
struct RunDir(PathBuf);

impl RunDir {
    /// Create it private to this user.
    ///
    /// `0700`, and that is load-bearing rather than tidy: the directory holds
    /// `ca.key`, the private key of a CA the child is being told to trust, and
    /// it lives in a directory every local user can write. The default `0755`
    /// from `create_dir_all` would let any of them read that key while the run
    /// is in flight and mint certificates the wrapped process would accept.
    /// The mode goes on the directory rather than the file because the file is
    /// written by `ca.rs`, which cannot know it is being used this way.
    fn new() -> anyhow::Result<Self> {
        let path = std::env::temp_dir().join(format!("lint-http-run-{}", uuid::Uuid::new_v4()));
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        Ok(Self(path))
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        // Best-effort: a run that cannot clean up its own temp directory has
        // nothing useful to say about it, and saying it would land on top of
        // the report the user is actually reading.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a wrapped run produced: how the child ended, and what crossed the proxy
/// while it ran.
#[derive(Debug)]
pub struct WrappedRun {
    /// The child's exit code, or `None` when a signal ended it.
    pub exit_code: Option<i32>,
    /// Every capture record the run committed, in the order they were written.
    pub records: Vec<CaptureRecord>,
    /// Lines of the capture file this run could not read back as records.
    ///
    /// Carried beside them rather than dropped, so the report can say that it
    /// describes less than the session produced.
    pub unread: usize,
    /// Where the captures were written, when the caller asked to keep them.
    pub captures_path: Option<PathBuf>,
    /// The last lines the child wrote to the stderr it was not shown, when it
    /// was hidden; see [`ChildStderr`].
    pub stderr_tail: Vec<String>,
}

/// How many of a hidden stderr's last lines are kept, and how long each may be.
const STDERR_TAIL_LINES: usize = 20;
const STDERR_LINE_CHARS: usize = 300;

/// A child's stderr when it is not shown: drained as it is written, so the
/// child never blocks on a full pipe, and its last lines kept.
///
/// It used to go to the void. A wrapped command that failed then left a report
/// and an exit status and no reason: Node's fetch, refused by the proxy, wrote
/// its error there, and `lint-http run -- npm test` loses a test runner's. The
/// report can now say what the command said last, when it failed.
pub struct ChildStderr(Option<tokio::task::JoinHandle<Vec<String>>>);

impl ChildStderr {
    /// Pipe `command`'s stderr unless it is to be shown.
    pub fn hide(command: &mut tokio::process::Command, show: bool) -> bool {
        if !show {
            command.stderr(std::process::Stdio::piped());
        }
        !show
    }

    /// Start draining the spawned child's piped stderr, if it has one.
    pub fn drain(child: &mut tokio::process::Child) -> Self {
        use tokio::io::AsyncBufReadExt;
        Self(child.stderr.take().map(|stderr| {
            tokio::spawn(async move {
                let mut tail = std::collections::VecDeque::with_capacity(STDERR_TAIL_LINES);
                let mut lines = tokio::io::BufReader::new(stderr).split(b'\n');
                while let Ok(Some(line)) = lines.next_segment().await {
                    let line = String::from_utf8_lossy(&line);
                    let line: String = line
                        .trim_end_matches('\r')
                        .chars()
                        .take(STDERR_LINE_CHARS)
                        .collect();
                    if tail.len() == STDERR_TAIL_LINES {
                        tail.pop_front();
                    }
                    tail.push_back(line);
                }
                tail.into_iter().collect()
            })
        }))
    }

    /// The lines kept, once the child has exited.
    pub async fn tail(self) -> Vec<String> {
        match self.0 {
            Some(task) => tokio::time::timeout(std::time::Duration::from_secs(2), task)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default(),
            None => Vec::new(),
        }
    }
}

/// What to print after a report when the wrapped command failed and its
/// stderr was hidden: its exit, the last lines it wrote, and how to see all of
/// them. Empty when it succeeded, or wrote nothing there.
pub fn failed_child_note(exit_code: Option<i32>, tail: &[String]) -> String {
    if exit_code == Some(0) || tail.is_empty() {
        return String::new();
    }
    let how = match exit_code {
        Some(code) => format!("exited {code}"),
        None => "was ended by a signal".to_string(),
    };
    let mut note = format!(
        "\nthe command {how}; the last {} of what it wrote to stderr, which is hidden \
         (--show-child-stderr shows it all):\n",
        if tail.len() == 1 {
            "line".to_string()
        } else {
            format!("{} lines", tail.len())
        }
    );
    for line in tail {
        note.push_str("  ");
        note.push_str(line);
        note.push('\n');
    }
    note
}

/// A proxy that exists for the length of one child process.
///
/// Split out of [`run_proxied`] because `browse` needs the same three things —
/// an ephemeral port, a throwaway CA, and captures scoped to this session — and
/// differs only in how it starts the child and how it tells that child where
/// the proxy is. A command is told through the environment; a browser is told
/// through its command line. Everything before and after that is here.
pub struct ProxySession {
    /// Removed when the session drops, with the CA inside it.
    dir: RunDir,
    /// Where the proxy is listening.
    pub addr: SocketAddr,
    /// The CA certificate the proxy signs with, once it has written one.
    /// `None` when TLS interception is off.
    pub ca_cert: Option<PathBuf>,
    /// The CA and the platform roots together, for a child that trusts through
    /// a file. `None` for the same reason as `ca_cert`.
    pub trust_bundle: Option<PathBuf>,
    captures_path: PathBuf,
    /// Byte length of the capture file when this session started — the cheap
    /// half of "which records are mine".
    carried_over: u64,
    /// The exact half: stamped onto every record this session writes.
    session_id: uuid::Uuid,
    shutdown: CancellationToken,
    proxy_task: tokio::task::JoinHandle<anyhow::Result<()>>,
    events: tokio::sync::broadcast::Sender<Arc<crate::capture::CaptureEnvelope>>,
    /// The CA's private key, kept so the pin can be read without re-deriving
    /// the path — and without the chance of naming a file that is not there.
    ca_key: Option<PathBuf>,
}

impl ProxySession {
    /// Bind a proxy, generate a CA, and wait until both are ready to be used.
    ///
    /// `cfg` supplies the rule table and transport policy; the listen address,
    /// the captures path and the CA paths in it are overridden, because all
    /// three are this session's to choose. `keep_captures` names a file to
    /// write to instead of the temporary one — the only thing a session can
    /// leave behind, and only when asked.
    pub async fn start(mut cfg: Config, keep_captures: Option<&Path>) -> anyhow::Result<Self> {
        let dir = RunDir::new()?;

        // Port zero, and the address is read back rather than assumed: the
        // whole point is not to collide with whatever else the developer is
        // running, and a fixed port would be a fixed way to fail on a busy
        // machine.
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr: SocketAddr = listener.local_addr()?;

        let captures_path = match keep_captures {
            Some(path) => path.to_path_buf(),
            None => dir.join("captures.jsonl"),
        };

        cfg.general.listen = addr.to_string();
        cfg.general.captures = captures_path.display().to_string();
        // A per-session CA in the temp directory. Overridden even when the
        // config names paths: a config's `ca.crt` is the long-lived CA a
        // `proxy-start` session wants, and reusing it here would persist
        // exactly what these commands exist not to persist.
        let ca_cert = dir.join("ca.crt");
        let ca_key = dir.join("ca.key");
        // What a file-trusting child is pointed at is not the CA but a bundle
        // containing it — see `write_trust_bundle`.
        let bundle = dir.join("trust-bundle.crt");
        cfg.tls.ca_cert_path = Some(ca_cert.display().to_string());
        cfg.tls.ca_key_path = Some(ca_key.display().to_string());

        // HTTP/3 listening is a long-running proxy's feature and needs a second
        // bound socket; a session has one child and one moment, so it is off
        // regardless of what the config says. Upstream H3 is untouched — that
        // is the origin-facing leg and costs the child nothing.
        cfg.general.h3_listen = None;

        let tls_enabled = cfg.tls.enabled;
        if !tls_enabled {
            warn!("TLS interception is disabled in this configuration: HTTPS will be tunnelled unlinted");
        }

        // The capture file is opened for append, so a `--captures` path reused
        // across sessions already holds earlier ones' records — and this session
        // must report only its own, or a `--fail-on` gate trips on traffic that
        // already passed its own gate.
        //
        // A byte offset rather than a record count. A count is only correct if
        // nothing else appends while this session runs, and two sessions sharing
        // one path is not exotic — parallel CI jobs, or a Makefile that wraps a
        // command which wraps another. Both would count the file before either
        // wrote, then each read the whole file at the end and claim the other's
        // transactions. An offset taken here is this session's own starting
        // point whatever anyone else does, and records written past it by
        // another session are the only residue, rather than every record either
        // wrote. It is also O(1) where the count parsed the entire history.
        let carried_over = tokio::fs::metadata(&captures_path)
            .await
            .map(|meta| meta.len())
            .unwrap_or(0);

        let cfg = Arc::new(cfg);
        // Every record this session writes carries this, so a `--captures` path
        // shared with a concurrent session still yields a report about this one.
        let session_id = uuid::Uuid::new_v4();
        let writer = CaptureWriter::for_session(
            cfg.general.captures.clone(),
            cfg.general.captures_include_body,
            Some(session_id),
        )
        .await?;
        // Taken before the writer is handed to the proxy, which is the only
        // moment it can be: after this it belongs to the accept loop. A sender
        // rather than a receiver, so a session nobody subscribes to does not
        // switch the tee on or hold the backlog — see `CaptureWriter::events`.
        let events = writer.events();

        let shutdown = CancellationToken::new();
        let proxy_task = tokio::spawn({
            let cfg = Arc::clone(&cfg);
            let shutdown = shutdown.clone();
            async move { proxy::run_proxy_with_shutdown(listener, writer, cfg, shutdown).await }
        });

        // The CA has to be complete before a child is told to trust it. It is
        // written during proxy startup, so the child cannot start until it
        // appears — a child that reads its trust at startup and finds nothing
        // there verifies nothing at all, which reads as a broken proxy rather
        // than a race.
        // The CA and the bundle are two answers, not one. `browse` needs only
        // the CA (it trusts by pin); `run` needs only the bundle. Collapsing a
        // bundle failure into "there is no CA" turned a `run`-only problem into
        // a `browse`-only one: the pin vanished, Chromium launched without it,
        // and every page failed to verify while the warning said traffic was
        // being tunnelled unlinted — the opposite of what was happening.
        let (ca_cert, ca_key, trust_bundle) = if tls_enabled {
            match wait_for_ca(&ca_cert, &ca_key).await {
                Some(ca_pem) => {
                    let trust_bundle = match write_trust_bundle(&bundle, &ca_pem) {
                        Ok(()) => Some(bundle),
                        Err(e) => {
                            warn!(error = %e, "could not build the trust bundle; a wrapped command will not trust intercepted TLS");
                            None
                        }
                    };
                    (Some(ca_cert), Some(ca_key), trust_bundle)
                }
                None => (None, None, None),
            }
        } else {
            (None, None, None)
        };

        Ok(Self {
            dir,
            addr,
            ca_cert,
            trust_bundle,
            captures_path,
            carried_over,
            shutdown,
            proxy_task,
            events,
            ca_key,
            session_id,
        })
    }

    /// A directory private to this session, for a child that needs scratch
    /// space of its own — a browser profile, say.
    pub fn scratch(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// A fresh reader of capture records as they commit, for a session long
    /// enough that waiting for the end to say anything would be unhelpful.
    pub fn subscribe(
        &self,
    ) -> tokio::sync::broadcast::Receiver<Arc<crate::capture::CaptureEnvelope>> {
        self.events.subscribe()
    }

    /// The CA's Chromium public-key pin, when there is a CA.
    ///
    /// Loads the CA back from the files the proxy wrote rather than reaching
    /// into the running proxy for it — with `load`, which fails on a missing
    /// file, and never `load_or_generate`, which would answer one by minting a
    /// second authority *over* the one the proxy is already signing with. The
    /// pin would then match nothing the browser is shown and every page would
    /// fail with an authority error.
    ///
    /// Both paths come from the session, which only holds them once the CA was
    /// observed complete.
    pub async fn spki_pin(&self) -> anyhow::Result<Option<String>> {
        let (Some(cert), Some(key)) = (self.ca_cert.as_deref(), self.ca_key.as_deref()) else {
            return Ok(None);
        };
        let ca = crate::ca::CertificateAuthority::load(cert, key).await?;
        Ok(Some(ca.spki_pin()?))
    }

    /// Stop the proxy, drain it, and return what crossed during this session.
    ///
    /// Awaiting the proxy is what makes the captures complete rather than
    /// nearly complete: the shutdown sequence stops accepting, drains handlers
    /// and flushes the writer, and the records are read from that file.
    ///
    /// The load carries its unreadable-line count as well as its records. A
    /// session reads a file it wrote itself, so that count is ordinarily zero
    /// and is a defect in this program when it is not — which is the reason to
    /// hand it to the report rather than to drop it here.
    pub async fn finish(self) -> anyhow::Result<capture::CaptureLoad> {
        self.shutdown.cancel();
        match self.proxy_task.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!(error = %e, "proxy ended with an error"),
            Err(e) => warn!(error = %e, "proxy task did not join cleanly"),
        }

        // Only what this session wrote: past the offset it started at, and
        // stamped with its own id.
        capture::load_session_records(
            &self.captures_path,
            self.carried_over,
            Some(self.session_id),
        )
        .await
    }
}

/// How a child's run ended.
///
/// A type rather than an `Err` carrying the word "interrupted", because the two
/// callers disagree about what an interrupt means and string-matching an error
/// message to tell them apart is not a decision anyone should have to re-derive.
/// For `run` an interrupt means the wrapped command did not get to finish; for
/// `browse` it is how a browsing session ordinarily ends.
#[derive(Debug)]
pub enum ChildOutcome {
    /// The child exited on its own.
    Exited(std::process::ExitStatus),
    /// Ctrl-C, or a SIGTERM or SIGHUP, ended the wait.
    Interrupted,
}

/// Await a child, letting Ctrl-C end the wait rather than the process.
///
/// Ctrl-C reaches the child through the terminal's process group, and it
/// reaches this process too — where, without this, it would end the session by
/// killing it, and the session directory's cleanup would never run. That would
/// leave `ca.key` behind permanently, which is the one thing these commands promise
/// not to do. Racing the signal against the child lets the ordinary path
/// finish: stop the proxy, drop the directory, report what there was.
pub async fn await_child(
    child: impl std::future::Future<Output = anyhow::Result<std::process::ExitStatus>>,
) -> anyhow::Result<ChildOutcome> {
    tokio::select! {
        // A child that could not be started is still an error: the caller asked
        // for something to run and nothing did.
        status = child => status.map(ChildOutcome::Exited),
        how = crate::proxy::stop_signal() => {
            // Ctrl-C reached the child too, from the terminal; give it a
            // moment to end on its own before tearing the proxy down under it.
            // A SIGTERM or SIGHUP was sent to this process alone, and the
            // child is killed when its future drops (`kill_on_drop`); a
            // child's own children are its to stop, as under any wrapper
            // that signals one process.
            if how == "ctrl-c" {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Ok(ChildOutcome::Interrupted)
        }
    }
}

/// [`await_child`] for a child whose hidden stderr is being kept: the outcome,
/// and the last lines it wrote there once it has exited.
pub async fn await_child_kept(
    child: impl std::future::Future<Output = anyhow::Result<(std::process::ExitStatus, ChildStderr)>>,
) -> anyhow::Result<(ChildOutcome, Vec<String>)> {
    let mut kept = None;
    let outcome = await_child(async {
        let (status, stderr) = child.await?;
        kept = Some(stderr);
        Ok(status)
    })
    .await?;
    let tail = match kept {
        Some(stderr) => stderr.tail().await,
        None => Vec::new(),
    };
    Ok((outcome, tail))
}

/// Run `program` with `args` against a private proxy, and return what crossed
/// it.
pub async fn run_proxied(
    cfg: Config,
    program: &str,
    args: &[String],
    keep_captures: Option<&Path>,
    show_child_stderr: bool,
) -> anyhow::Result<WrappedRun> {
    let session = ProxySession::start(cfg, keep_captures).await?;
    let (status, stderr_tail) = match await_child_kept(spawn_child(
        program,
        args,
        session.addr,
        session.trust_bundle.clone(),
        show_child_stderr,
    ))
    .await
    {
        Ok((outcome, tail)) => (Ok(outcome), tail),
        Err(e) => (Err(e), Vec::new()),
    };

    let load = session.finish().await?;
    // The child's own failure is reported after the proxy is down, so a command
    // that could not start still leaves a tidy machine behind.
    let exit_code = match status? {
        ChildOutcome::Exited(status) => status.code(),
        // `run` puts a wrapper in front of a command someone meant to complete,
        // so an interrupt is a run that did not happen rather than one that
        // finished quietly.
        ChildOutcome::Interrupted => anyhow::bail!("interrupted"),
    };

    Ok(WrappedRun {
        exit_code,
        records: load.records,
        unread: load.unread,
        captures_path: keep_captures.map(|p| p.to_path_buf()),
        stderr_tail,
    })
}

/// Spawn the child with the proxy variables added to its environment.
///
/// Everything else about the environment is inherited, and so are stdin and
/// **stdout**: stdout is the wrapped command's actual output — a body, a test
/// runner's results — and a wrapper that swallowed it would not be one.
///
/// Stderr is shared. Two streams compete for it: the child's, and the report,
/// which is the thing the user ran this command to read, and a report on
/// stdout would corrupt the child's output. `run` lets the child's through
/// (`show_stderr`), because it wraps any command and a test runner's progress
/// and errors are written there; the report is printed after the child exits,
/// so the two do not interleave. `--hide-child-stderr` gives the report stderr
/// to itself, and a failed command's last lines are still shown.
async fn spawn_child(
    program: &str,
    args: &[String],
    addr: SocketAddr,
    ca_path: Option<PathBuf>,
    show_stderr: bool,
) -> anyhow::Result<(std::process::ExitStatus, ChildStderr)> {
    let mut command = tokio::process::Command::new(program);
    command.args(args);
    // Dropping the child's future detaches it by default. This session owns
    // the files that child is reading, so a detached one outlives its own
    // trust bundle — see `await_child`.
    command.kill_on_drop(true);
    ChildStderr::hide(&mut command, show_stderr);
    for (name, value) in client_env::client_env(addr, ca_path.as_deref()) {
        command.env(name, value);
    }
    let mut child = command.spawn().map_err(|e| {
        // The overwhelmingly common failure is a typo'd or missing program, and
        // the raw io error names neither the program nor the fact that this is
        // the *child* failing rather than the proxy.
        anyhow::anyhow!("failed to run `{program}`: {e}")
    })?;
    // The child has its limit, the one it inherited; the proxy now takes the
    // budget it needs.
    crate::descriptors::raise_soft_limit();
    let stderr = ChildStderr::drain(&mut child);
    let status = child.wait().await?;
    Ok((status, stderr))
}

/// Wait until the CA is completely written, and return its certificate PEM.
///
/// Returns `None` if it never arrives, which downgrades the session to
/// routing-only rather than pointing anything at a file that is not there.
/// Generating a P-256 CA takes microseconds; the bound is for the case where
/// startup failed altogether, and then the session is about to report nothing
/// anyway.
///
/// **Both halves are checked for completeness, not existence.** `ca.rs` writes
/// each with a create-then-write pair, so either can be observed at zero length
/// or mid-PEM. The certificate was already checked for its end marker; the key
/// was only checked for existing, and the window between its `create` and its
/// `write_all` was enough to hand `browse` an empty key — which is not a
/// degraded run but a hard abort in `KeyPair::from_pem`, before a browser opens.
async fn wait_for_ca(cert_path: &Path, key_path: &Path) -> Option<String> {
    for _ in 0..100 {
        if let Some(pem) = read_complete_pem(cert_path, "-----END CERTIFICATE-----").await {
            // The key is written after the certificate, so seeing a whole one
            // of each is what makes "the session has a CA" mean the whole of one.
            if read_complete_pem(key_path, "-----END ").await.is_some() {
                return Some(pem);
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    warn!(
        path = %cert_path.display(),
        "CA never appeared; intercepted TLS will not be trusted"
    );
    None
}

/// Read a PEM file only once its closing marker is on disk.
async fn read_complete_pem(path: &Path, end_marker: &str) -> Option<String> {
    let pem = tokio::fs::read_to_string(path).await.ok()?;
    pem.contains(end_marker).then_some(pem)
}

/// Write the per-run CA followed by every platform root certificate.
///
/// **The platform roots are the point.** Each variable in the trust half of the
/// table names a file that *replaces* the child's default trust, it does not
/// add to it — so a bundle holding only the interception CA silently breaks
/// every TLS connection the proxy is not intercepting: a passthrough domain, a
/// host excluded by a pre-set `NO_PROXY`, and anything that is not HTTP at all,
/// such as the database connection a wrapped test suite opens. Wrapping a
/// command must not make it trust *less* than it did unwrapped.
fn write_trust_bundle(dest: &Path, ca_pem: &str) -> anyhow::Result<()> {
    let mut bundle = ca_pem.to_string();
    if !bundle.ends_with('\n') {
        bundle.push('\n');
    }

    let loaded = rustls_native_certs::load_native_certs();
    if !loaded.errors.is_empty() {
        warn!(errors = ?loaded.errors, "errors loading platform certificates for the child's trust bundle");
    }
    // A machine with no platform roots is not a reason to fail the run: the
    // child still needs the interception CA, and it is no worse off than it
    // would have been. It is worth saying out loud, though, because everything
    // the proxy does not intercept is about to stop verifying.
    if loaded.certs.is_empty() {
        warn!("no platform root certificates found; the child will trust only the interception CA");
    }
    for cert in &loaded.certs {
        bundle.push_str(&pem_encode_certificate(cert));
    }

    std::fs::write(dest, bundle)?;
    Ok(())
}

/// DER to a PEM certificate block, 64 characters to the line.
fn pem_encode_certificate(der: &[u8]) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::with_capacity(encoded.len() + 64);
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        // The chunks are ASCII base64 by construction.
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin() -> Config {
        Config::load_builtin().expect("built-in config parses")
    }

    /// The wrapper is a wrapper: the child's exit code is the run's, and a
    /// non-zero one is data rather than an error.
    #[tokio::test]
    async fn child_exit_code_comes_back() -> anyhow::Result<()> {
        let run = run_proxied(
            builtin(),
            "sh",
            &["-c".to_string(), "exit 7".to_string()],
            None,
            false,
        )
        .await?;
        assert_eq!(run.exit_code, Some(7));
        assert!(run.records.is_empty());
        Ok(())
    }

    /// A hidden stderr is kept, its last lines only, so a failed command can be
    /// told why; a shown one is not piped at all.
    #[tokio::test]
    async fn a_hidden_stderr_keeps_its_last_lines() -> anyhow::Result<()> {
        let script = "for i in $(seq 1 30); do echo line $i >&2; done; exit 3";
        let run = run_proxied(
            builtin(),
            "sh",
            &["-c".to_string(), script.to_string()],
            None,
            false,
        )
        .await?;
        assert_eq!(run.exit_code, Some(3));
        assert_eq!(run.stderr_tail.len(), STDERR_TAIL_LINES);
        assert_eq!(run.stderr_tail.first().map(String::as_str), Some("line 11"));
        assert_eq!(run.stderr_tail.last().map(String::as_str), Some("line 30"));

        let shown = run_proxied(
            builtin(),
            "sh",
            &["-c".to_string(), "exit 3".to_string()],
            None,
            true,
        )
        .await?;
        assert!(shown.stderr_tail.is_empty());
        Ok(())
    }

    /// The note says how the command ended, the lines it kept and how to see
    /// them all, and is nothing for a command that succeeded or said nothing.
    #[rstest::rstest]
    #[case(Some(3), &["boom"], Some("the command exited 3; the last line of what it wrote to stderr"))]
    #[case(None, &["a", "b"], Some("the command was ended by a signal; the last 2 lines"))]
    #[case(Some(0), &["noise"], None)]
    #[case(Some(1), &[], None)]
    fn a_failed_command_is_told_with_what_it_said_last(
        #[case] code: Option<i32>,
        #[case] tail: &[&str],
        #[case] opens: Option<&str>,
    ) {
        let tail: Vec<String> = tail.iter().map(|l| l.to_string()).collect();
        let note = failed_child_note(code, &tail);
        match opens {
            Some(opens) => {
                assert!(note.trim_start().starts_with(opens), "{note}");
                assert!(note.contains("--show-child-stderr"), "{note}");
                for line in &tail {
                    assert!(note.contains(&format!("  {line}\n")), "{note}");
                }
            }
            None => assert!(note.is_empty(), "{note}"),
        }
    }

    /// The child really does receive the table, and the routing rows really do
    /// point at the ephemeral port — checked by having the child print one.
    #[tokio::test]
    async fn child_environment_carries_the_proxy() -> anyhow::Result<()> {
        let out = std::env::temp_dir().join(format!("lint-http-env-{}", uuid::Uuid::new_v4()));
        let run = run_proxied(
            builtin(),
            "sh",
            &[
                "-c".to_string(),
                format!(
                    "printf '%s\\n%s\\n' \"$https_proxy\" \"$SSL_CERT_FILE\" > {}",
                    out.display()
                ),
            ],
            None,
            false,
        )
        .await?;
        assert_eq!(run.exit_code, Some(0));

        let seen = std::fs::read_to_string(&out)?;
        let _ = std::fs::remove_file(&out);
        let mut lines = seen.lines();
        let proxy = lines.next().unwrap_or_default();
        let ca = lines.next().unwrap_or_default();

        assert!(
            proxy.starts_with("http://127.0.0.1:"),
            "https_proxy was {proxy:?}"
        );
        assert_ne!(
            proxy, "http://127.0.0.1:0",
            "the ephemeral port leaked as 0"
        );
        // The bundle, not the bare CA — see `write_trust_bundle`.
        assert!(ca.ends_with("trust-bundle.crt"), "SSL_CERT_FILE was {ca:?}");
        Ok(())
    }

    /// A command that does not exist is the child's failure, and the message
    /// says which program could not be run.
    #[tokio::test]
    async fn a_missing_program_names_itself() {
        let err = run_proxied(builtin(), "lint-http-no-such-program", &[], None, false)
            .await
            .expect_err("a missing program is an error");
        let msg = err.to_string();
        assert!(
            msg.contains("lint-http-no-such-program"),
            "message was {msg:?}"
        );
    }

    /// A reused `--captures` path accumulates records, and the report must
    /// still be about *this* run. Two runs over the same file, and the second
    /// must not re-report the first's traffic — a gate that tripped on a
    /// previous run's findings would never go green again.
    #[tokio::test]
    async fn a_reused_capture_file_does_not_re_report_earlier_runs() -> anyhow::Result<()> {
        let caps =
            std::env::temp_dir().join(format!("lint-http-caps-{}.jsonl", uuid::Uuid::new_v4()));
        // Seed the file with a record no run of ours produced.
        std::fs::write(
            &caps,
            format!(
                "{}\n",
                serde_json::to_string(&crate::capture::CaptureEnvelope {
                    schema_version: crate::capture::CAPTURE_SCHEMA_VERSION,
                    session: None,
                    record: crate::capture::CaptureRecord::HttpTransaction(Box::new(
                        lint_http_core::test_helpers::make_test_transaction_with_response(200, &[])
                    )),
                })?
            ),
        )?;

        let run = run_proxied(builtin(), "true", &[], Some(&caps), false).await?;
        let _ = std::fs::remove_file(&caps);
        assert!(
            run.records.is_empty(),
            "the seeded record was re-reported as this run's: {} record(s)",
            run.records.len()
        );
        Ok(())
    }

    /// Two sessions sharing one `--captures` path must each report only their
    /// own traffic. They start before either writes, so both take the same byte
    /// offset — position cannot separate them and only the session stamp can.
    #[tokio::test]
    async fn concurrent_sessions_on_one_capture_file_do_not_claim_each_other() -> anyhow::Result<()>
    {
        let caps =
            std::env::temp_dir().join(format!("lint-http-shared-{}.jsonl", uuid::Uuid::new_v4()));

        // Both sessions start against the same (absent) file, then one of them
        // writes a record. The other must not report it.
        let a = ProxySession::start(builtin(), Some(&caps)).await?;
        let b = ProxySession::start(builtin(), Some(&caps)).await?;

        let record = crate::capture::CaptureRecord::HttpTransaction(Box::new(
            lint_http_core::test_helpers::make_test_transaction_with_response(200, &[]),
        ));
        // Written through `a`'s own writer path: stamp it as `a` would.
        let line = serde_json::to_string(&crate::capture::CaptureEnvelope::for_session(
            record,
            Some(a.session_id),
        ))?;
        std::fs::write(&caps, format!("{line}\n"))?;

        let a_records = a.finish().await?.records;
        let b_records = b.finish().await?.records;
        let _ = std::fs::remove_file(&caps);

        assert_eq!(a_records.len(), 1, "a lost its own record");
        assert!(
            b_records.is_empty(),
            "b claimed {} of a's record(s)",
            b_records.len()
        );
        Ok(())
    }

    /// The bundle handed to the child holds the platform roots as well as the
    /// interception CA. A bundle of one replaces the child's trust rather than
    /// extending it, so everything the proxy does not intercept — a passthrough
    /// domain, a non-HTTP TLS connection — stops verifying.
    #[tokio::test]
    async fn the_child_keeps_the_trust_it_arrived_with() -> anyhow::Result<()> {
        let out = std::env::temp_dir().join(format!("lint-http-bundle-{}", uuid::Uuid::new_v4()));
        let run = run_proxied(
            builtin(),
            "sh",
            &[
                "-c".to_string(),
                format!(
                    "grep -c 'BEGIN CERTIFICATE' \"$SSL_CERT_FILE\" > {}",
                    out.display()
                ),
            ],
            None,
            false,
        )
        .await?;
        assert_eq!(run.exit_code, Some(0));

        let count: usize = std::fs::read_to_string(&out)?.trim().parse()?;
        let _ = std::fs::remove_file(&out);
        assert!(
            count > 1,
            "the child's bundle held {count} certificate(s) — the platform roots are missing"
        );
        Ok(())
    }

    /// Reading the pin must not disturb the CA the proxy is signing with.
    ///
    /// `load_or_generate` answers a missing file by minting a new authority, so
    /// reading the pin through it could replace the key mid-session and hand a
    /// browser a pin matching nothing it is shown. The certificate on disk is
    /// the witness: same bytes before and after, and the same pin twice.
    #[tokio::test]
    async fn reading_the_pin_leaves_the_ca_alone() -> anyhow::Result<()> {
        let session = ProxySession::start(builtin(), None).await?;
        let cert = session.ca_cert.clone().expect("session has a CA");

        let before = std::fs::read(&cert)?;
        let first = session.spki_pin().await?.expect("a CA means a pin");
        let second = session.spki_pin().await?.expect("a CA means a pin");
        let after = std::fs::read(&cert)?;

        assert_eq!(first, second, "the pin changed between reads");
        assert_eq!(before, after, "reading the pin rewrote the CA");
        session.finish().await?;
        Ok(())
    }

    /// A session nobody subscribes to must not behave like one that does: the
    /// writer skips its tee when `receiver_count()` is zero, and a stored
    /// receiver would switch it on for every `run` and pin the backlog.
    #[tokio::test]
    async fn a_session_is_not_a_subscriber_until_someone_subscribes() -> anyhow::Result<()> {
        let session = ProxySession::start(builtin(), None).await?;
        assert_eq!(
            session.events.receiver_count(),
            0,
            "the session subscribed itself"
        );
        let rx = session.subscribe();
        assert_eq!(session.events.receiver_count(), 1);
        drop(rx);
        session.finish().await?;
        Ok(())
    }

    /// The per-run CA is gone once the run returns.
    ///
    /// Asked of *this* run's CA rather than by counting temp directories: the
    /// tests in a binary run concurrently, so a count sees every other run's
    /// directory too and answers a question nobody asked. The child reports the
    /// path it was told to trust, and that exact path is what must not survive.
    #[tokio::test]
    async fn the_per_run_ca_does_not_survive_the_run() -> anyhow::Result<()> {
        let out = std::env::temp_dir().join(format!("lint-http-ca-{}", uuid::Uuid::new_v4()));
        let run = run_proxied(
            builtin(),
            "sh",
            &[
                "-c".to_string(),
                format!("printf '%s' \"$SSL_CERT_FILE\" > {}", out.display()),
            ],
            None,
            false,
        )
        .await?;
        assert_eq!(run.exit_code, Some(0));

        let ca_path = std::fs::read_to_string(&out)?;
        let _ = std::fs::remove_file(&out);
        assert!(!ca_path.is_empty(), "the child was given no CA to trust");
        assert!(
            !std::path::Path::new(&ca_path).exists(),
            "the trust bundle at {ca_path} outlived the run"
        );
        // The directory that held it goes with it.
        let dir = std::path::Path::new(&ca_path).parent().unwrap();
        assert!(
            !dir.exists(),
            "the run directory {} survived",
            dir.display()
        );
        Ok(())
    }
}
