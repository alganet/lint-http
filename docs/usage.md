<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Usage

`lint-http` is one binary with six commands. Four of them put traffic through
the proxy or replay traffic that already did; two inspect the tool itself.

| Command | What it does |
|---|---|
| `run [OPTIONS] -- <COMMAND>...` | Runs a command with its HTTP traffic proxied and linted. The most common entry point; nothing needs configuring. |
| `use [OPTIONS] <TOOL> [ARGS]...` | Drives a tool lint-http knows how to configure (`curl`, or a Chromium-family browser), reading its own arguments and configuring it the way that tool documents. |
| `proxy-start` | Starts the intercepting proxy and leaves it listening. |
| `lint-captures [CAPTURES]` | Lints a recorded capture file offline and exits non-zero on findings, or on those at `--fail-on` and above. |
| `rules list` | Lists every rule and its metadata. No config or proxy needed. |
| `config export` | Prints the built-in configuration, ready to edit and pass back with `--config`. |

`-h`/`--help` works on the binary and on every command; `-V`/`--version` prints
the version.

## Global options

These mean the same thing wherever they appear and may be given before or after
the command: `lint-http --config c.toml run -- curl` and
`lint-http run --config c.toml -- curl` are the same command line.

| Option | Meaning |
|---|---|
| `--config <PATH>` | Config TOML. Omitted, the built-in configuration is used. See [Configuration](configuration.md). |
| `--format <text\|json>` | Report format. Default `text`. |
| `--min-severity <info\|warn\|error>` | Only report findings at or above this. Default `info`. |
| `--about <client\|server\|any>` | Only report findings the named peer is answerable for. Default `any`. A finding no rule has attributed yet is kept whichever peer is named, and counted on its own line. |
| `--captures <PATH>` | The JSONL capture file this command reads or writes. |
| `-q`, `--quiet` | One line per defect: its catalogue title and how often it happened. |
| `-v`, `--verbose` | Everything a finding knows: the rule, the specification reference in full, the docs page, and how to switch it off. |
| `--group` | One entry per defect, with a count and the targets it happened on, instead of one entry per transaction. A closing report already does this when its findings span more than one origin or a defect recurs on more than one transaction. |
| `--no-group` | Keep one entry per transaction, even in a closing report that would group. |
| `--color <auto\|always\|never>` | Whether to colour the report. Default `auto`. |
| `--width <COLUMNS>` | Wrap the report at this column. |

### How a report is drawn

**A report going to a pipe is one line per finding**, no colour, the citation
spelled out in brackets with its URL. The only reader there is another program,
and nothing below changes that.

A report going to a *terminal* is drawn for a person:

- **Colour.** Severity is the only thing given a hue (`error` bold red, `warn`
  yellow, `info` blue) plus the response status, whose first digit already is
  one. Names are bold, counts and hints are dim, and the message itself is never
  coloured. `--color never`, `NO_COLOR` and `TERM=dumb` each switch it off;
  `--color always` and `CLICOLOR_FORCE` switch it on into a pipe.
- **Wrapping.** The defect takes its own line and the message is indented under
  it. There is no terminal width probe; the column is *stated*: `--width` if
  given, then `COLUMNS` if the shell exported it, then 100.
- **A compact citation.** `RFC 9110 §12.5.3` rather than that plus the URL,
  because under colour the label carries the URL as a terminal hyperlink (OSC 8)
  and is one click from the section. Where there is no hyperlink the URL is
  printed, so a report in a file never loses the address of the sentence it
  enforces. `-v` prints it either way.

Three labels say where the proxy itself stands in a report. **`(this proxy's
own reply)`** marks a transaction lint-http answered itself, such as the `200` to
a `CONNECT`. **`(induced by this proxy)`** marks a finding that exists only
because the traffic went through a proxy, such as a `Proxy-Connection` header a
client sends to proxies alone; it is still a finding about what the client did,
and the label says why a capture taken without a proxy would not show it. A
grouped report prints it on the defect's heading, since every finding of the
entry carries it.
**`(this proxy answered the client 502: …)`** follows an origin's status the
client never got, with the reason the proxy refused to relay it; the findings
below it are about the origin's message.

`--group` collapses findings that read identically into one entry with a count
and the targets it happened on. Nothing is dropped and the total is unchanged;
the key is the rendered identity, so a parameterised message naming two
different values stays two entries. Numbers are the exception: findings whose
messages differ only in their digits (a body's length, a cookie's rolling
`Expires`, an `Age`) are one entry, printed with the first message and a line
counting how many of the rest name other numbers. So are the entity-tags of a
few entries whose quoted value says which resource the finding was met on
rather than what is wrong, such as `conditional_validator_missing`: a package
manager revalidating every package from its own cache is one entry, not one
per package. So is the cookie a cookie finding closes by naming: one
defective `Domain` on every cookie a server sets is one entry. `-v` keys on the whole message, numbers and tags included, and
`--no-group` prints every finding as written.

A closing report (`lint-captures`, and the report a session prints when it
ends) is grouped this way **by default when its findings reached more than one
origin, or when one defect recurs on more than one transaction**: read one
block per transaction, a crawl of thirty sites repeats each defect once per
request, and so does a test suite run against one server. A report where
every transaction reached one origin and no defect repeats keeps capture
order, and `--no-group` keeps it for every report. A session's live lines
stay one per finding either way, since they print before the session knows
what is coming. Inside each transaction's block, findings print worst first:
errors, then warnings, then info. The JSON report keeps the engine's order.

### Diagnostics

Anything that is not the report goes to stderr as a log line, and `RUST_LOG`
selects how much of it you hear (`RUST_LOG=debug` shows HTTP/3 selection,
connection reuse and fallbacks per request, and each client that hung up
before its exchange finished, which the record already marks as an
interrupted body or a request left unanswered). Unset, `run`, `use` and
`lint-captures` print warnings only, so the report is the first thing you read;
`proxy-start` also says where it is listening and where its CA lives.
`rules list` and `config export` print nothing but their output.

### The capture file is one flag

`--captures` is one file under one name across the surface: `run`, `use` and
`proxy-start` **write** it, `lint-captures` **reads** it. What a run keeps is
what a later lint replays:

```bash
lint-http run --captures run.jsonl -- pytest
lint-http lint-captures --captures run.jsonl      # same file, same flag
lint-http lint-captures run.jsonl                 # or as the positional
```

For `run` and `use`, `--captures` is also what makes the capture survive at all:
without it they discard theirs. For `proxy-start` it overrides the
`general.captures` path in the config.

`use` also turns on `general.captures_include_body` when the tool was asked to
send a body (`curl -d`, `-F`, `-T`, `--json`) *and* `--captures` named a file to
keep. That changes what the file records, not what the report says.

## Session options

`run` and `use` both stand a proxy up for a child process, and they take the
same four options for it.

| Option | Meaning |
|---|---|
| `--fail-on <info\|warn\|error>` | Exit non-zero when a finding **in the report** reaches this severity. Findings `--min-severity` filtered out cannot trip it. Without it, the exit code is the child's. |
| `--only-host <HOST>` | Report findings for this host and anything under it. Repeatable. |
| `--all-hosts` | Report every host, including third parties the target pulls in. |
| `--show-child-stderr` | Let the child's stderr through. `run` already does; `use` hides it by default, since a browser writes a great deal of it. When it was hidden, a failed command's last lines are shown. |

Without either scoping flag, the report covers the hosts of whatever the session
was pointed at: every URL the driver could read off the tool's own command line.
`run --` is tool-blind and knows no target, so it reports every origin the child
reached.

`--min-severity` decides what the report contains; `--fail-on` decides what the
exit code means. With `--fail-on`, a clean child that produced findings at or
above that severity exits 1, and a child that failed keeps its own code.

## `run`: wrap a command

```bash
lint-http run -- curl https://example.com
lint-http run --min-severity warn -- npm install
lint-http run --fail-on error --captures run.jsonl -- pytest
lint-http run -- curl -sS https://example.com > body.html 2> report.txt
```

`run` binds a proxy on an ephemeral port, generates a CA into a temporary
directory, puts both into the child's environment, runs it, and reports what
crossed. When it ends the directory and the CA inside it are removed; only
`--captures` leaves anything behind.

- **The report goes to stderr, after the wrapped command's own stderr.**
  Stdout is untouched, since it is the wrapped command's real output, so the
  report separates from it with a plain redirect as in the last example above.
  The command's stderr is let through, so a test runner's progress and errors
  (`npm`, `pytest`) stay where they always are, and the report follows once it
  exits. `--hide-child-stderr` gives the report stderr to itself; when the
  command then fails, the text report ends with how it ended and the last
  lines it wrote to stderr, so a failure is not left without its reason.
- **The report is what the proxy found, not a second pass over the capture.**
  The rules ran on each transaction as it crossed, with its body in hand, and
  the report reads those findings back. A replay through `lint-captures` cannot
  see bodies, so the two reports can differ, and the live one is canonical.
- **`--about` narrows the report to one end of the exchange.** `--about server`
  drops the findings your client is answerable for; `--about client` drops the
  origin's. A finding no rule has attributed yet is kept under either and
  counted on an `unattributed:` line, because hiding it would turn an unread
  rule into a green build.
- **`--print-env`** lists the variables a wrapped command receives, and which
  client reads each one, without running anything.

The variables and the clients that read them are a table in
`lint-http/src/client_env.rs`, where each row quotes the documentation that
defines it. The same module header lists what no variable can reach: Go on macOS
and Windows, Java, any binary with its trust anchors compiled in, and anything
that pins a certificate. A pre-set `NO_PROXY` that already excludes the target
is left alone too, so a broad one set elsewhere in your environment can keep
traffic away from the proxy; `use curl` is the answer to that one.

## `use`: drive a tool it knows

```bash
lint-http use curl https://api.example.com/orders
lint-http use curl -d @order.json -H 'Content-Type: application/json' https://api/orders
lint-http use browser https://example.com
lint-http use --only-host example.com --only-host api.example.com browser https://example.com
lint-http use --all-hosts --format json browser https://example.com > findings.json
```

`run --` hands a command an environment and hopes it reads it. `use` reads the
tool's own arguments and configures it the way that tool's manual says to.
**lint-http's own options go before the tool.** Everything after the tool name
belongs to the tool and is passed through byte-identical, which is what makes an
unrecognized flag safe to type.

A driver answers five things about one tool:

- **Which executable.** A name on `PATH` or a path is taken as given; otherwise
  the driver searches. `use browser` finds whichever Chromium-family browser is
  installed.
- **What the invocation asked for.** A request body makes a kept capture record
  it.
- **Where it is aimed.** Every URL on the command line becomes the default host
  scope, so the report is about the site under test rather than about every
  origin it reached.
- **What would make the report a lie**, said *before* a proxy is stood up. A
  warning lets the session run and says which part of its report will not mean
  what it says; a refusal stops it.
- **How to say it.** `curl --proxy` and `--cacert`; a browser's `--proxy-server`
  and `--ignore-certificate-errors-spki-list`.

Anything without a driver still goes through `run --`, and the error says so.

### curl

| Detected | What it does |
|---|---|
| `-k`, `--insecure` | Warns: verification is off, so nothing the session says about TLS means anything. |
| `-x`, `--proxy` | Refuses: curl would go somewhere else and there would be nothing to report. |
| `--noproxy <list>` | Warns: the hosts it names are reached without a proxy and are not in the report. |
| `--preproxy` | Warns: a SOCKS hop in front of the session; a failure through it looks like a quiet session. |
| `--http3` | Warns: the session binds no QUIC listener, so the transfer falls back and the report is about the version it fell back to. |
| `--http3-only` | Refuses: no fallback, and nothing here to speak it to. |
| `--cacert` | Warns: replaces the session's trust bundle, so HTTPS through the proxy will not verify. |
| a default `~/.curlrc` naming any of the above | Warns, and names the file. |

The session passes `--noproxy ""` unless the invocation named its own list. An
exported `NO_PROXY` otherwise keeps curl away from the proxy, the session
records nothing, and the report says zero findings, indistinguishable from a
clean transfer. curl documents the empty list as the override for exactly that
variable.

It does not neutralize `~/.curlrc`: curl reads that file whatever is on the
command line, and its manual states no precedence between the two, so `use`
looks and says what it found. `curl -q` as the first argument is curl's own way
to ignore the file, and it is passed through where it was written.

### Browsers

`lint-http use browser [URL]`, or `chromium`, `chrome`, `brave`, `edge`, or a
path, launches a browser with a throwaway profile, pointed at an ephemeral
proxy, trusting the session CA by public-key pin.

- **Findings print as they happen**, because a browsing session lasts as long as
  someone keeps it open. `--format json` opts back into one report at the end.
- **Findings are scoped** to the URL's host and anything under it; everything
  else is counted on the last line. With the whole catalogue enabled, an
  unscoped session on a real page buries its own findings under a third-party
  CDN's.
- **Nothing is installed.** The CA is trusted through
  `--ignore-certificate-errors-spki-list`, which pins one public key for one
  launch. Verification stays on, so the session can still judge TLS. Passing
  `--ignore-certificate-errors` yourself is warned about; `--proxy-server` is
  refused.
- **Loopback is not bypassed.** Chromium skips the proxy for `localhost` by
  default, which would make a session on `http://localhost:3000` load perfectly
  and report nothing.
- **Chromium-family only.** Firefox verifies through its own NSS database and
  has no per-launch pin; the header of `lint-http/src/browser.rs` says
  what it would take.

## `proxy-start`: a proxy you point things at

```bash
lint-http proxy-start                          # built-in configuration
lint-http proxy-start --config config.toml     # or your own
```

The built-in configuration listens on `127.0.0.1:3000`, intercepts TLS, and
appends captures to `captures.jsonl` in the working directory. The CA it
generates lands beside it as `ca.crt` and `ca.key` unless the config says
otherwise.

```bash
# plain HTTP
curl -x http://localhost:3000 http://example.com

# HTTPS: trust the CA the proxy generated
curl http://localhost:3000/_lint_http/cert > lint-http-ca.crt
curl -x http://localhost:3000 --cacert lint-http-ca.crt https://example.com

# watch transactions live (needs general.live_stream_enabled = true)
curl -N http://localhost:3000/_lint_http/stream
```

The two `/_lint_http/` paths are answered by the proxy itself, for a request addressed to it; the same paths on any other host, requested through the proxy, are forwarded to that host like any other. Any other request naming the
proxy's own address and port (`http://localhost:3000/`, sent to a proxy on
`127.0.0.1:3000`) is answered `404` and not forwarded, because forwarding it
would reach the proxy again. Without a `Via` (below) a loop through some other
name for this host is not seen. The stream is a
Server-Sent Events feed of each transaction as it commits, in the same JSON
shape as a capture line; it is off by default because it shows every proxied
transaction to anyone who can reach the port.

Findings are written onto each capture record as it is linted. Read them back
with `lint-captures`, or watch them on the stream.

The proxy does not announce itself: it adds no `Via` to what it forwards, though
RFC 9110 §7.6.3 asks a proxy to. A `Via` changes what an origin sends back (a
default nginx stops compressing for it), and the point is to lint the exchange
the client would have had without the proxy. For the same reason it forwards
`Max-Forwards` as received rather than decrementing it (§7.6.2), so a `TRACE`
with `Max-Forwards: 0` reaches the origin instead of being answered here, and
an HTTP/1.0 request goes upstream as HTTP/1.0 rather than in the proxy's own
version (RFC 9112 §2.3), so the origin answers the client it would have had. A
forwarded response keeps the origin's reason phrase and gains no `Date` the
origin did not send; the proxy's own replies (an error, its CA certificate)
carry a `Date` of their own. It does
drop the hop-by-hop fields §7.6.1 names, replaces `Host` with the target's
authority, and joins the `cookie` crumbs an HTTP/2 or HTTP/3 client split into
one field, as RFC 9113 §8.2.3 requires before an HTTP/1.1 connection. Over
HTTP/1.x each field name is forwarded in the case its sender wrote, both
directions; the record still lowercases names, as the capture format says. An origin's interim responses (a `103
Early Hints`, a `100 Continue`) are forwarded to the client as they arrive,
ahead of the final response, as RFC 9110 §15.2 asks of a proxy, whether it
speaks HTTP/1.1, HTTP/2 inside an intercepted tunnel, or HTTP/3. An HTTP/1.0
client is sent none, which §15.2 forbids, and neither is a client speaking
cleartext HTTP/2 (h2c), which is served by a library that exposes no way to
send one. They are passed on from an origin answering over HTTP/1.1, HTTP/2
or HTTP/3 alike. Interim responses are not recorded. The
capture keeps the request as the client sent it. A `CONNECT` tunnel is read
by what its client sends first: TLS is intercepted (or relayed opaque with
`tls.enabled = false`), plaintext HTTP is read and linted as `http` (Node's
`fetch` tunnels even an `http://` request), and anything else is relayed
untouched. Inside an intercepted tunnel,
a request naming another host or port than the `CONNECT` did is answered `421
(Misdirected Request)` rather than forwarded there: the proxy holds a
certificate for the tunnel's host alone, and the client's own connection would
have reached that host. An origin's answer coded beneath `chunked` (`gzip,
chunked`) is relayed with its `Transfer-Encoding` to an HTTP/1.1 client. A
client on HTTP/1.0, HTTP/2 or HTTP/3 cannot be told of the coding, and the
proxy does not decode it, so it gets a `502`. The capture keeps the origin's
message whole.

## `lint-captures`: lint a recording

```bash
lint-http lint-captures captures.jsonl
lint-http lint-captures --config config.toml --min-severity error captures.jsonl
```

Replays a capture file through the rule engine without running a proxy: the CI
story, for HTTP fixtures recorded earlier. Records are replayed in file order,
and each transaction is linted against the history of the ones before it, so
stateful rules work. WebSocket sessions are replayed per message through the
protocol rules. Protocol events are re-linted from the event too, in file
order through one store keyed by connection, which rebuilds the run of frames
each connection had on the wire.

**A replay is not a live pass.** Bodies are written to a capture only when
`general.captures_include_body` is set, and then only their first
`captures_max_body_bytes`; without them the rules that read one cannot fire
here, and with a truncated one they read what was kept. Where the two
disagree, the live pass `run` and `use` report from is canonical.

The exit code is the signal for CI:

- **0**: no findings, or none at or above `--fail-on` when it is given.
- **1**: findings (with `--fail-on`, one at or above it), or an error (a missing file, a file no record could be read
  from, a malformed config), or a rule that panicked. A panicking rule costs
  only its own findings on that record: the other rules' findings are kept and
  the report is written, then each panicked rule is named with its record and
  the run fails, because that report is missing something.

The `--config` file is the same TOML `proxy-start` reads. `lint-captures` uses
the `[rules]` toggles, the `[violations]` overrides, and `general.ttl_seconds`
and `general.max_history` to size the replay's history window; `listen`,
`captures` and `[tls]` are ignored.

### What the report could not read

A capture line that does not parse as a record is skipped, and the report says
how many were, on a line of its own:

```
✔  no findings in 1 transaction
unread: 3 of 4 capture records could not be parsed
```

Read the share rather than the count: one line lost out of nine hundred is a
torn file; one out of one is a report of nothing. Why each line was skipped goes
to stderr, one `WARN` per record with the line number and the reason. The common
reason for a file this tool did not write is a control octet in a field value,
which no field-value grammar admits; such a record is refused whole rather than
read without the field. A UTF-8 byte order mark opening the file, which some
editors and shells write, is read past rather than costing the first record.

A client that does not trust the proxy's CA sends nothing through it: the
`CONNECT` is answered before the TLS handshake begins, the handshake fails, and
the run reports nothing. The refusal is recorded on the tunnel, and the report
says so with the client's own reason, which usually names the certificate it
would not accept:

```
✔  no findings in 1 transaction
tls: 1 intercepted tunnel whose handshake the client refused (received fatal alert: UnknownCA)
```

Give the client the CA (`--cacert`, or the browser's trust store) and run
again. A connection the client closed before the handshake ended, without a
TLS alert, is no refusal and is not counted.

**A file that yielded no records at all is an error**, not a report of nothing:
a capture written by a broken producer, or a path pointing at some other JSONL,
would otherwise pass a CI gate green. A file with no lines at all is still a
capture of nothing, and reported as one.

### JSON output

`--format json` emits one object, and `run` and `use` write the same document
under `--format json`, so one reader serves all three:

```json
{
  "records_read": 2,
  "records_unread": 0,
  "tls_handshakes_refused": 0,
  "hidden": {
    "below_min_severity": 0,
    "other_party": 0,
    "other_hosts": 0
  },
  "unattributed": 0,
  "findings": [
    {
      "kind": "http_transaction",
      "id": "915600b0-d273-4d70-97ab-ae4b40f9d3ec",
      "method": "GET",
      "uri": "https://example.com/",
      "status": 200,
      "violations": [
        {
          "rule": "cache_control_present",
          "violation": "cache_control_missing",
          "severity": "info",
          "message": "Response 200 carries neither Cache-Control nor Expires, so every cache that stores it may assign a heuristic freshness lifetime of its own",
          "cite": {
            "spec": "RFC 9111",
            "section": "4.2.2",
            "url": "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2.2"
          },
          "party": "server"
        }
      ]
    }
  ]
}
```

`records_read` and `records_unread` are there because a reader cannot recover
them from the array: an unreadable line leaves nothing behind to count.
`tls_handshakes_refused` is the text report's `tls:` line as a count. `hidden`
is the same count for the findings a flag kept out of it, one per cause
(`--min-severity`, `--about`, and the host scope `--all-hosts` lifts), and
`unattributed` the findings shown under `--about` because no rule has said whose
they are, which is what the text report's closing lines say. Each
entry in `findings` is tagged by `kind`: an `http_transaction` carries `id`,
the record's own as its capture line has it, then `method`, `uri`, `status`
(`null` when the transaction got no response, as when the client gave up
before the origin answered) and `answered_by_this_proxy` when
it did not reach an origin, or `withheld_from_client` with the reason when the
origin answered and the proxy handed the client a `502` instead. The `id` is what tells apart two records that read
alike on the request line, a URL fetched twice and answered `200` both times,
and it is the id a `websocket_session`'s `transaction_id` names. A
`websocket_session` carries `session_id`, `transaction_id` and `close_code`; a
`protocol_event` carries `connection_id` and `event`, the frame's name. All
three carry `violations`, each with `rule`, `severity`, `message`, and, when
the rule named what it found, `violation` (the id `[violations.<id>]` tunes),
`cite`, `party`, `proxy_induced` and `strength`.

## `rules list` and `config export`

```bash
lint-http rules list                        # id, party, title
lint-http rules list --format json          # description, specifications, examples
lint-http rules list --config c.toml        # each rule annotated enabled/disabled under that config
lint-http config export > lint-http.toml    # the built-in configuration, byte for byte
```

The generated pages under `docs/rules/` and `docs/violations/` are rendered from
the same metadata `rules list --format json` prints.

## Capture file format

A capture is JSON Lines: one record per line, appended as each transaction
commits, each tagged with its `type` and a `schema_version`. Most records are
HTTP transactions; a WebSocket relay also writes a session record. A transaction
with its header lists shortened:

```json
{
  "type": "http_transaction",
  "schema_version": 1,
  "id": "915600b0-d273-4d70-97ab-ae4b40f9d3ec",
  "timestamp": "2026-09-20T23:14:12.057336821Z",
  "session": "309d9873-4b52-4c26-b354-cdf6a4ad44f9",
  "connection_id": "50b0ec3f-cec1-4bd5-8a6b-3ff4a7d78cfa",
  "sequence_number": 1,
  "client": { "ip": "127.0.0.1", "user_agent": "curl/8.5.0" },
  "request": {
    "method": "GET",
    "uri": "https://example.com/",
    "version": "HTTP/2.0",
    "headers": [["user-agent", "curl/8.5.0"], ["accept", "*/*"]],
    "body_length": 0,
    "body_interrupted": false
  },
  "response": {
    "status": 200,
    "version": "HTTP/2.0",
    "headers": [["date", "Sun, 20 Sep 2026 23:14:12 GMT"], ["content-type", "text/html"]],
    "body_length": 559,
    "body_interrupted": false
  },
  "timing": { "duration_ms": 517 },
  "upstream_never_answered": false,
  "request_body_over_limit": false,
  "response_body_over_limit": false,
  "was_upgraded": false,
  "violations": [
    {
      "rule": "accept_encoding_present",
      "violation": "accept_encoding_missing",
      "severity": "info",
      "message": "Request expresses no content-coding preference (no Accept-Encoding header); any coding is acceptable, but most servers will not compress without an explicit signal",
      "cite": {
        "spec": "RFC 9110",
        "section": "12.5.3",
        "url": "https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.3"
      },
      "party": "client"
    }
  ]
}
```

Headers are a list of `[name, value]` pairs in wire order, names lowercased, so
a repeated field keeps every line. Nothing is redacted: `Authorization`,
`Cookie`, `Set-Cookie` and any other credential are written as they were sent,
and so are bodies when they are kept. Treat a capture file, and the live stream,
as holding the secrets of whatever went through the proxy. The fields worth
knowing:

- `upstream_never_answered` is `true` when the proxy wrote the response itself
  (a `502` for an origin it could not reach, a `413`, a `503`): `response` then
  holds the status the client was told and an empty field section, and no rule
  reads it as the origin's.
- `upstream_unparseable` appears beside it when the origin did answer, with a
  message the proxy's parser refused (two differing `Content-Length` lines, an
  unparseable status line): it holds the parser's reason, and
  `response_malformed` reports it against the origin.
- `withheld_from_client` appears when the proxy answered the client `502` in
  place of the origin's response, with the reason (a transfer coding the
  client's connection cannot be told of). `response` is still the origin's,
  and is linted as such; a later exchange reads this one as the `502` the
  client was handed, so a cookie or validator it carried counts as never sent.
- `request.body` and `response.body` appear, base64-encoded, only when
  `general.captures_include_body` is set. `body_length` is the number of octets
  read either way, and `request_body_over_limit` / `response_body_over_limit`
  say when the captured copy is a truncated prefix of them.
- `body_interrupted` says the reading stopped before the body ended -- the peer
  went away, the stream failed, or the exchange failed before the body was read
  at all -- so `body_length` is a lower bound on the body, not the sender's
  framing.
- `was_upgraded` and `upgrade_protocol` mark a transaction that became a
  WebSocket session; `trailers` appears on a message that carried any.
- `violations` is what the rules found at capture time, under the configuration
  the proxy ran with. `lint-captures` re-lints under its own. A finding's
  `violation`, `cite`, `party`, `proxy_induced` and `strength` are written only
  when they carry something.
