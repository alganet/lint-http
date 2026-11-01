// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Proxy configuration: transport settings layered over the rule table.
//!
//! The `[general]` and `[tls]` sections are transport policy and belong to
//! this crate; the `[rules.*]` table is [`lint_http_core::config::Config`]
//! (`LintConfig` here), captured via `#[serde(flatten)]` so one TOML file
//! feeds both layers. `Deref` exposes the lint surface (`is_enabled`,
//! `get_rule_config`, `rules`) directly on the proxy config, and a
//! `&Config` deref-coerces to `&LintConfig` at rule-layer call sites, so the
//! crate boundary costs nothing at the point of use.

use serde::Deserialize;

pub use lint_http_core::config::Config as LintConfig;

/// `deny_unknown_fields` on this and [`TlsConfig`]: a key either section does
/// not define is a misspelling of one it does, and read as absent it took the
/// default without a word, so `captures_include_bdy = true` captured no bodies
/// and `[tls] enabeld = true` intercepted nothing, while a misspelled rule or
/// violation id was refused with a suggestion.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneralConfig {
    /// Listen address, e.g. 127.0.0.1:3000
    #[serde(default = "default_listen")]
    pub listen: String,

    /// Path to append captures JSONL
    #[serde(default = "default_captures")]
    pub captures: String,

    /// TTL for state entries in seconds (default: 300 = 5 minutes)
    #[serde(default = "default_ttl")]
    pub ttl_seconds: u64,

    /// Maximum number of transactions to keep per (client, resource) key
    #[serde(default = "default_max_history")]
    pub max_history: usize,

    /// Maximum number of protocol events to keep per connection/session key.
    /// Protocol-level rules (e.g. WebSocket frame sequencing) may need a
    /// larger window than `max_history` to detect violations across many
    /// frames.  Defaults to 200.
    #[serde(default = "default_max_protocol_event_history")]
    pub max_protocol_event_history: usize,

    /// Whether to seed StateStore from captures file on startup
    #[serde(default = "default_captures_seed")]
    pub captures_seed: bool,

    /// Whether captured bodies should be included in the serialized captures file.
    /// Bodies are still captured in memory for rules; this flag controls whether
    /// bodies are written into `captures` (default: false).
    #[serde(default = "default_captures_include_body")]
    pub captures_include_body: bool,

    /// Cap on the one body still buffered fully in memory: the WebSocket upgrade
    /// handshake request, which must be replayed upstream as a single buffer
    /// (default: 64 MiB). An over-limit handshake body is rejected with 413 and
    /// marked `request_body_over_limit`, with the body not captured. Since the
    /// streaming pipeline shipped, H1/H2/H3 request/response bodies are *not*
    /// bounded by this — they stream through, and only the captured copy is
    /// bounded, by `captures_max_body_bytes`.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,

    /// Maximum number of body bytes captured into the transaction for rules and
    /// the captures file (default: 1 MiB). Bodies are forwarded in full
    /// regardless; only the captured copy is bounded to this prefix. When a body
    /// exceeds it, `request_body_over_limit` / `response_body_over_limit` mark
    /// the captured body as a truncated prefix (the real size is still recorded
    /// in `body_length`).
    #[serde(default = "default_captures_max_body_bytes")]
    pub captures_max_body_bytes: usize,

    /// Maximum number of simultaneous live TCP connections the proxy will
    /// serve. Further connections wait for a slot rather than being accepted
    /// unboundedly (default: 1024).
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    /// On shutdown (Ctrl-C), how many seconds to wait for in-flight handlers
    /// to drain before exiting anyway (default: 30).
    #[serde(default = "default_shutdown_timeout_seconds")]
    pub shutdown_timeout_seconds: u64,

    /// Extra CA certificate PEM files to trust for origin certificates on
    /// every outbound path (HTTP/1.1, HTTP/2, WebSocket and HTTP/3), in
    /// addition to the platform trust store. For origins behind a private CA.
    /// Empty by default.
    #[serde(default)]
    pub upstream_extra_ca_certs: Vec<String>,

    /// Optional HTTP/3 (QUIC) listen address, e.g. "127.0.0.1:3443".
    /// When set, a QUIC/HTTP3 endpoint is started alongside the TCP listener.
    /// Requires TLS to be enabled.
    #[serde(default)]
    pub h3_listen: Option<String>,

    /// Server name (SNI) for the HTTP/3 TLS certificate, e.g. "proxy.example.com".
    /// Defaults to "localhost" when omitted. Clients must connect using this name.
    #[serde(default)]
    pub h3_server_name: Option<String>,

    /// Enable the HTTP/3 (QUIC) *upstream* leg: when set, requests whose origin
    /// authority is listed in `h3_upstream_authorities` are forwarded to the
    /// origin over HTTP/3 instead of the hyper H1/H2 client (default: false).
    /// Independent of `h3_listen` (that is the client-facing H3 *server*).
    #[serde(default)]
    pub h3_upstream_enabled: bool,

    /// Origin authorities (`host:port`) to always forward over HTTP/3 when
    /// `h3_upstream_enabled` is set. This pre-seeds H3 (the first request to an
    /// origin can't have learned Alt-Svc yet); origins discovered via Alt-Svc
    /// are added on top at runtime.
    #[serde(default)]
    pub h3_upstream_authorities: Vec<String>,

    /// Origin authorities (`host:port`) that must never be forwarded over HTTP/3,
    /// even when Alt-Svc advertises it. Layered on top of the allowlist and
    /// discovery cache. Empty by default.
    #[serde(default)]
    pub h3_upstream_denylist: Vec<String>,

    /// Whether to trust an origin's `Alt-Svc` advertisement to discover an H3
    /// endpoint at runtime. When false, only `h3_upstream_authorities` selects
    /// H3 (Alt-Svc is ignored for routing). Default: true. Note that syntactic
    /// trust is not sufficient — a discovered endpoint is used only once its
    /// certificate validates for the origin authority (RFC 7838 §2.1).
    #[serde(default = "default_h3_upstream_trust_alt_svc")]
    pub h3_upstream_trust_alt_svc: bool,

    /// UDP socket address the HTTP/3 upstream client binds for its QUIC
    /// endpoint. Defaults to the IPv6 wildcard `[::]:0` (ephemeral, dual-stack)
    /// when omitted, falling back to `0.0.0.0:0` on a host without IPv6.
    #[serde(default)]
    pub h3_upstream_bind: Option<String>,

    /// Extra CA certificate PEM files to trust when validating an origin's
    /// HTTP/3 endpoint certificate, in addition to the platform trust store.
    /// For origins fronted by a private CA (and for driving an in-process H3
    /// origin under test). Empty by default.
    #[serde(default)]
    pub h3_upstream_extra_ca_certs: Vec<String>,

    /// How long (ms) to wait for the HTTP/3 upstream QUIC connect + handshake
    /// before treating the attempt as failed and falling back to H1/H2
    /// (default: 5000).
    #[serde(default = "default_h3_upstream_connect_timeout_ms")]
    pub h3_upstream_connect_timeout_ms: u64,

    /// How long (ms) to wait for the HTTP/3 upstream *response head* (first byte
    /// from the origin) once the request has been sent. This is application
    /// think-time, not transport setup, so it is bounded separately from — and
    /// far more generously than — the connect timeout: a slow-but-healthy origin
    /// must not be dropped at the connect budget. An idempotent, bodyless request
    /// that hits this timeout is retried on H1/H2 (RFC 9110 §9.2.2); anything
    /// else surfaces a 502 (default: 30000).
    #[serde(default = "default_h3_upstream_response_timeout_ms")]
    pub h3_upstream_response_timeout_ms: u64,

    /// Base backoff (seconds) for the H3 upstream negative cache: after a
    /// connect/handshake failure an origin authority is not retried over H3
    /// until this window (doubling per consecutive failure) elapses, so a
    /// non-H3 origin isn't probed on every request (default: 30).
    #[serde(default = "default_h3_upstream_negative_ttl_seconds")]
    pub h3_upstream_negative_ttl_seconds: u64,

    /// How long (ms) a pooled H3 upstream connection may sit idle before it is
    /// evicted and a fresh connection is opened on the next request. Kept below
    /// the QUIC idle timeout so the pool reuses only still-live connections
    /// (default: 25000).
    #[serde(default = "default_h3_upstream_pool_idle_ms")]
    pub h3_upstream_pool_idle_ms: u64,

    /// Maximum number of pooled H3 upstream connections (one per origin
    /// authority). When exceeded, the least-recently-used connection is evicted
    /// (default: 256).
    #[serde(default = "default_h3_upstream_pool_max")]
    pub h3_upstream_pool_max: usize,

    /// Whether the live capture stream endpoint (`GET /_lint_http/stream`, an
    /// SSE feed of each transaction as it commits) is served. It exposes every
    /// proxied transaction (and body prefixes when `captures_include_body` is
    /// set) to anyone who can reach the proxy port, so it is opt-in: when
    /// disabled the endpoint returns 404 (default: false).
    #[serde(default = "default_live_stream_enabled")]
    pub live_stream_enabled: bool,
}

fn default_ttl() -> u64 {
    300
}

fn default_max_history() -> usize {
    10
}

fn default_max_protocol_event_history() -> usize {
    200
}

const fn default_captures_include_body() -> bool {
    false
}

const fn default_max_body_bytes() -> usize {
    64 * 1024 * 1024
}

const fn default_captures_max_body_bytes() -> usize {
    1024 * 1024
}

const fn default_max_connections() -> usize {
    1024
}

const fn default_shutdown_timeout_seconds() -> u64 {
    30
}

const fn default_h3_upstream_connect_timeout_ms() -> u64 {
    5000
}

const fn default_h3_upstream_negative_ttl_seconds() -> u64 {
    30
}

const fn default_h3_upstream_response_timeout_ms() -> u64 {
    30_000
}

const fn default_h3_upstream_trust_alt_svc() -> bool {
    true
}

const fn default_h3_upstream_pool_idle_ms() -> u64 {
    25_000
}

const fn default_h3_upstream_pool_max() -> usize {
    256
}

fn default_listen() -> String {
    "127.0.0.1:3000".to_string()
}

fn default_captures() -> String {
    "captures.jsonl".to_string()
}

const fn default_captures_seed() -> bool {
    false
}

const fn default_live_stream_enabled() -> bool {
    false
}

/// TLS for a config that omits `[tls]` entirely.
///
/// On, because the built-in configuration is on and a minimal file should
/// behave like the default rather than silently stop intercepting HTTPS — which
/// is the failure mode where the tool reports a clean nothing. Distinct from
/// `TlsConfig::default()`, which stays off for programmatic construction in
/// tests that want a plaintext proxy.
fn default_tls() -> TlsConfig {
    TlsConfig {
        enabled: true,
        ..TlsConfig::default()
    }
}

fn default_tls_enabled() -> bool {
    true
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            captures: default_captures(),
            ttl_seconds: default_ttl(),
            max_history: default_max_history(),
            max_protocol_event_history: default_max_protocol_event_history(),
            captures_seed: default_captures_seed(),
            captures_include_body: default_captures_include_body(),
            max_body_bytes: default_max_body_bytes(),
            captures_max_body_bytes: default_captures_max_body_bytes(),
            max_connections: default_max_connections(),
            shutdown_timeout_seconds: default_shutdown_timeout_seconds(),
            h3_listen: None,
            h3_server_name: None,
            h3_upstream_enabled: false,
            h3_upstream_authorities: Vec::new(),
            h3_upstream_denylist: Vec::new(),
            h3_upstream_trust_alt_svc: default_h3_upstream_trust_alt_svc(),
            h3_upstream_bind: None,
            h3_upstream_extra_ca_certs: Vec::new(),
            upstream_extra_ca_certs: Vec::new(),
            h3_upstream_connect_timeout_ms: default_h3_upstream_connect_timeout_ms(),
            h3_upstream_response_timeout_ms: default_h3_upstream_response_timeout_ms(),
            h3_upstream_negative_ttl_seconds: default_h3_upstream_negative_ttl_seconds(),
            h3_upstream_pool_idle_ms: default_h3_upstream_pool_idle_ms(),
            h3_upstream_pool_max: default_h3_upstream_pool_max(),
            live_stream_enabled: default_live_stream_enabled(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default = "default_tls_enabled")]
    pub enabled: bool,
    pub ca_cert_path: Option<String>,
    pub ca_key_path: Option<String>,
    #[serde(default)]
    pub passthrough_domains: Vec<String>,
    #[serde(default)]
    pub suppress_headers: Vec<String>,
}

/// The whole configuration.
///
/// `[general]` and `[tls]` are optional sections, not required ones. The
/// documented model is that a named config *replaces* the built-in rather than
/// layering over it — "a file listing three rules enables three rules" — and
/// that was not true while both sections were mandatory: such a file failed to
/// parse with `missing field 'general'`, naming a section the model never
/// mentions. Every field in both has a default, so the sections carry no
/// information a minimal file is obliged to repeat.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,

    #[serde(default = "default_tls")]
    pub tls: TlsConfig,

    #[serde(flatten)]
    pub lint: LintConfig,
}

impl std::ops::Deref for Config {
    type Target = LintConfig;

    fn deref(&self) -> &LintConfig {
        &self.lint
    }
}

impl std::ops::DerefMut for Config {
    fn deref_mut(&mut self) -> &mut LintConfig {
        &mut self.lint
    }
}

/// The configuration every command falls back to when the caller names no file.
///
/// This is `config_example.toml` itself, compiled in — not a second default
/// kept beside it. The two would drift the moment a rule was added, and the
/// drift would be invisible: a rule missing from the built-in default is a rule
/// that silently never runs. One artifact, held current by the generator and
/// the `config_example_matches_generated` gate, and `config export` hands the
/// user the same bytes the binary is running.
///
/// It is a *default*, not a merge base: naming a file replaces this wholesale,
/// so a config listing three rules enables three rules. `is_enabled` answers
/// false for anything a config does not name, and that is unchanged — what
/// changes is only that there is now a config when the user supplied none.
pub const DEFAULT_CONFIG_TOML: &str = include_str!("../config_example.toml");

/// The top-level tables a configuration may hold: the two transport sections
/// this crate reads and the two the rule layer reads.
const SECTIONS: &[&str] = &["general", "tls", "rules", "violations"];

impl Config {
    /// Load configuration from a TOML file.
    ///
    /// This performs only structural parsing and config-level invariants (e.g.
    /// `h3_listen` requires TLS). Per-rule config validation lives in the rule
    /// layer (`rules::validate_rules`) and is invoked by the caller after
    /// load.
    pub async fn load_from_path<P: AsRef<std::path::Path>>(path: P) -> anyhow::Result<Self> {
        // The path goes into every failure: a mistyped `--config` used to say
        // only "No such file or directory (os error 2)", and a parse error
        // named a line in no file. The cause stays in the one message, so a
        // caller reading it whole still reads what went wrong.
        let shown = path.as_ref().display();
        let s = tokio::fs::read_to_string(path.as_ref())
            .await
            .map_err(|e| anyhow::anyhow!("cannot read config file {shown}: {e}"))?;
        Self::from_toml_str(&s).map_err(|e| anyhow::anyhow!("config file {shown}: {e:#}"))
    }

    /// Parse and check a configuration already in hand.
    ///
    /// Split out of [`Self::load_from_path`] so the built-in default goes
    /// through the same invariants a file does, rather than being trusted for
    /// having been compiled in.
    pub fn from_toml_str(s: &str) -> anyhow::Result<Self> {
        // The rule layer is flattened in, so `deny_unknown_fields` cannot sit
        // on this struct, and a misspelled section (`[genral]`) was read as
        // an absent one; the four section names are checked here instead.
        let table: toml::Table = toml::from_str(s)?;
        if let Some(name) = table.keys().find(|k| !SECTIONS.contains(&k.as_str())) {
            anyhow::bail!(
                "Configuration has a section '[{name}]' this program does not read: the sections are [general], [tls], [rules] and [violations]"
            );
        }
        let cfg: Self = toml::from_str(s)?;

        // A passthrough entry is a host name: one written as a URL or a path
        // matches no host, so the traffic it meant to tunnel is intercepted.
        if let Some(entry) = cfg
            .tls
            .passthrough_domains
            .iter()
            .find(|d| d.contains("://") || d.contains('/'))
        {
            anyhow::bail!(
                "[tls] passthrough_domains entry '{entry}' is not a host name: write the host alone, as in \"example.com\""
            );
        }

        // h3_listen requires TLS to be enabled
        if cfg.general.h3_listen.is_some() && !cfg.tls.enabled {
            anyhow::bail!("h3_listen requires [tls] enabled = true");
        }

        Ok(cfg)
    }

    /// [`DEFAULT_CONFIG_TOML`], parsed.
    pub fn load_builtin() -> anyhow::Result<Self> {
        Self::from_toml_str(DEFAULT_CONFIG_TOML)
    }

    /// The file the caller named, or the built-in default when they named none.
    pub async fn load_or_builtin(path: Option<&str>) -> anyhow::Result<Self> {
        match path {
            Some(path) => Self::load_from_path(path).await,
            None => Self::load_builtin(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::fs;

    /// A passthrough entry written as a URL is refused by name.
    #[test]
    fn a_passthrough_entry_written_as_a_url_is_refused() {
        let err =
            Config::from_toml_str("[tls]\npassthrough_domains = [\"https://bank.example/\"]\n")
                .expect_err("a URL is no host")
                .to_string();
        assert!(err.contains("'https://bank.example/'"), "{err}");
        assert!(Config::from_toml_str("[tls]\npassthrough_domains = [\"bank.example\"]\n").is_ok());
    }

    /// A config that cannot be read or parsed is named in the failure.
    #[tokio::test]
    async fn a_config_that_fails_names_its_path() {
        let missing = Config::load_from_path("no/such/lint-http.toml")
            .await
            .expect_err("a missing file");
        assert!(
            missing.to_string().contains("no/such/lint-http.toml"),
            "{missing}"
        );
        let mut temp = crate::temp_files::TempFiles::new();
        let bad = temp.path("lint_bad_config", "toml");
        fs::write(&bad, "not = [toml\n").await.expect("written");
        let parse = Config::load_from_path(&bad).await.expect_err("malformed");
        assert!(
            parse.to_string().contains(&bad.display().to_string()),
            "{parse}"
        );
    }

    /// A key neither transport section defines, and a section the file may
    /// not hold, are refused by name rather than read as absent.
    #[test]
    fn a_misspelled_key_or_section_is_refused() {
        for (toml, named) in [
            (
                "[general]\ncaptures_include_bdy = true\n",
                "captures_include_bdy",
            ),
            ("[tls]\nenabeld = true\n", "enabeld"),
            ("[genral]\ncaptures = \"x\"\n", "[genral]"),
        ] {
            let err = Config::from_toml_str(toml).expect_err(toml).to_string();
            assert!(err.contains(named), "{toml}: {err}");
        }
        assert!(Config::from_toml_str(DEFAULT_CONFIG_TOML).is_ok());
    }

    #[test]
    fn h3_listen_defaults_to_none() {
        let cfg = Config::default();
        assert!(cfg.general.h3_listen.is_none());
    }

    #[test]
    fn max_body_bytes_defaults_to_64_mib() {
        let cfg = Config::default();
        assert_eq!(cfg.general.max_body_bytes, 64 * 1024 * 1024);
    }

    #[tokio::test]
    async fn max_body_bytes_parsed_when_present() -> anyhow::Result<()> {
        let mut temp = crate::temp_files::TempFiles::new();
        let tmp_toml = temp.path("lint-http_cfg_test", "toml");
        let toml = r#"[general]
listen = "127.0.0.1:3000"
captures = "captures.jsonl"
max_body_bytes = 1024

[tls]
enabled = false
"#;
        fs::write(&tmp_toml, toml).await?;
        let cfg = Config::load_from_path(&tmp_toml).await?;
        assert_eq!(cfg.general.max_body_bytes, 1024);
        fs::remove_file(&tmp_toml).await?;
        Ok(())
    }

    #[tokio::test]
    async fn h3_listen_parsed_when_present() -> anyhow::Result<()> {
        let mut temp = crate::temp_files::TempFiles::new();
        let tmp_toml = temp.path("lint-http_cfg_test", "toml");
        let toml = r#"[general]
listen = "127.0.0.1:3000"
captures = "captures.jsonl"
h3_listen = "127.0.0.1:3443"

[tls]
enabled = true
"#;
        fs::write(&tmp_toml, toml).await?;
        let cfg = Config::load_from_path(&tmp_toml).await?;
        assert_eq!(cfg.general.h3_listen, Some("127.0.0.1:3443".to_string()));
        fs::remove_file(&tmp_toml).await?;
        Ok(())
    }

    #[tokio::test]
    async fn h3_listen_without_tls_fails() {
        let mut temp = crate::temp_files::TempFiles::new();
        let tmp_toml = temp.path("lint-http_cfg_test", "toml");
        let toml = r#"[general]
listen = "127.0.0.1:3000"
captures = "captures.jsonl"
h3_listen = "127.0.0.1:3443"

[tls]
enabled = false
"#;
        fs::write(&tmp_toml, toml).await.unwrap();
        let result = Config::load_from_path(&tmp_toml).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("h3_listen requires"),
            "unexpected error: {}",
            err_msg
        );
        let _ = fs::remove_file(&tmp_toml).await;
    }

    #[tokio::test]
    async fn h3_listen_absent_is_none() -> anyhow::Result<()> {
        let mut temp = crate::temp_files::TempFiles::new();
        let tmp_toml = temp.path("lint-http_cfg_test", "toml");
        let toml = r#"[general]
listen = "127.0.0.1:3000"
captures = "captures.jsonl"

[tls]
enabled = false
"#;
        fs::write(&tmp_toml, toml).await?;
        let cfg = Config::load_from_path(&tmp_toml).await?;
        assert!(cfg.general.h3_listen.is_none());
        fs::remove_file(&tmp_toml).await?;
        Ok(())
    }

    /// The whole shipped example must feed both layers through one parse: the
    /// flattened rule table and the transport sections, agreeing with what the
    /// narrowed core config sees on its own.
    #[tokio::test]
    async fn example_config_round_trips_both_layers() -> anyhow::Result<()> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config_example.toml");
        let cfg = Config::load_from_path(&path).await?;
        assert!(!cfg.lint.rules.is_empty());
        assert!(!cfg.general.listen.is_empty());

        let core_only = LintConfig::load_from_path(&path).await?;
        assert_eq!(cfg.lint.rules.len(), core_only.rules.len());
        Ok(())
    }

    /// `Deref`/`DerefMut` expose the lint surface directly on the proxy
    /// config: rule lookups and mutation must behave as if done on the inner
    /// `LintConfig`.
    #[test]
    fn deref_exposes_lint_surface() {
        let mut cfg = Config::default();
        assert!(!cfg.is_enabled("some_rule"));

        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules
            .insert("some_rule".to_string(), toml::Value::Table(table));

        assert!(cfg.is_enabled("some_rule"));
        assert!(cfg.lint.is_enabled("some_rule"));
    }
}
