# otel.http

OTLP/HTTP exporter (traces, metrics, and logs), W3C `http.ClientHeaders` propagation adapters, and an async-batched
`std.Log` sink (`LogSink`) over `http.Client`. This package never opens sockets directly:
callers provide `http.Client`, `std.sys.Clock`, and (for `with_worker`) `std.tasks.Tasks`.

## Capabilities

`package.blood` declares `caps: [.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio]`.
`otel.http` itself uses `.Clock`, `.Env`, and `.Scheduler` (for `std.tasks.Tasks`); the remaining
capabilities are declared for its `otel`, `http`, `log`, and `schedule` dependencies (`proto`
is a test-only dependency with no capabilities).

## Config and fetch policy

`Config` holds single-signal HTTP transport settings (construct defaults with `Config {}`):
`endpoint: Config.Endpoint` (`.Base(url)` or `.Exact(url)`, default
`.Base("http://127.0.0.1:4318")`), `protocol` (`.Protobuf` or `.Json`), `compression`
(`otel.Compression.Identity` or `.Gzip`), `headers: Vec<otel.Header>` (values wrapped in
`std.Redacted<str>` so `Show` and errors never leak them), `timeout` (default 10 s),
`max_retries` (default 3), `initial_backoff` (default 100 ms), `max_backoff` (default 2 s),
and `max_response_bytes` (default 1 MiB). `Config.url(signal)` (required `Signal`) resolves
`.Base` with `traces_url`, `metrics_url`, or `logs_url` and returns `.Exact` verbatim.

- `Protocol.Json` is traces-only. `Exporter.export_traces`, `Exporter.export_spans`, and
  `LogSink.Config.traces` accept `.Protobuf` and `.Json`; `.Metrics` and `.Logs` support
  `.Protobuf` only and reject `.Json` with `Error.UnsupportedProtocol` in `Config.from_env`,
  `LogSink.Config.validate`, `Exporter.export_metrics`, and `Exporter.export_logs`.
- `Config.from_env(signal = .Traces)` reads `OTEL_EXPORTER_OTLP_TRACES_*` (`.Traces`),
  `OTEL_EXPORTER_OTLP_METRICS_*` (`.Metrics`), or `OTEL_EXPORTER_OTLP_LOGS_*` (`.Logs`), falling
  back to generic `OTEL_EXPORTER_OTLP_*` for `ENDPOINT`, `PROTOCOL`, `COMPRESSION`, `HEADERS`,
  and `TIMEOUT`. It never reads another signal's variables, and skips
  `OTEL_EXPORTER_OTLP_ENDPOINT` when the signal-specific `ENDPOINT`
  is set (`.Exact` for signal overrides, `.Base` with trailing slashes stripped for generic).
  Values are trimmed of ASCII space and tab (OWS) only so CR/LF are caught by `Config.validate`;
  OWS-only values count as unset.
- `LogSink.Config` holds separate `logs: Config` and `traces: Config` fields (both defaulting to
  `Config {}`). `LogSink.Config.from_env` loads `logs` from `LOGS_*` / `OTLP_*` and `traces` from
  `TRACES_*` / `OTLP_*` independently (plus `OTEL_SERVICE_NAME`), so trace-scoped headers and
  settings are never sent to the logs collector and vice versa.
- `Config.validate` rejects non-HTTP(S) schemes, userinfo (including `http://@host`), empty
  hosts, port 0, query strings, fragments, invalid durations (including `timeout <= 0` and
  `max_backoff < initial_backoff`), and invalid request headers via `http.is_valid_request_header`
  (including writer-owned framing headers `Host`, `Content-Length`, and `Transfer-Encoding`, plus
  invalid `Connection` token lists). `from_env` validates eagerly; `Exporter` runs
  `Config.validate` once on the first non-empty export (checking protocol compatibility before
  encoding); `drain_once`, `run_worker`, and `with_worker` run `LogSink.Config.validate` upfront
  (checking `batch_size`, `flush_interval`, `shutdown_timeout`, `logs.protocol`, and both signal
  configs) and fail with `Error` before popping, forking, or running `body`.
- `traces_url`, `metrics_url`, and `logs_url` trim OWS, strip trailing slashes, and append
  `/v1/traces`, `/v1/metrics`, or `/v1/logs` unless already present.
- `Content-Type` and `Content-Encoding` are managed by the transport; caller-supplied headers
  with those names are still syntax-checked by `Config.validate` (rejecting malformed values such
  as CR/LF), then ignored in favor of the transport-managed values (case-insensitively).
  Duplicate custom headers are kept.
- Responses are read in chunks up to `http.CLIENT_READ_CHUNK_BYTES` (16 KiB) and capped at
  `max_response_bytes`. A 2xx response exceeding `max_response_bytes` fails immediately without
  retrying (`"OTLP response too large"`).
- Retries apply to `429`, `502`, `503`, `504` (honoring integer `Retry-After` seconds capped at
  `max_backoff`) and transient transport/DNS/connect/timeout/body-read errors (including a
  transient body-read failure on a 2xx response). Retries are best-effort at-least-once (OTLP does
  not guarantee deduplication by trace or span ID); any completely read 2xx response, including
  `partialSuccess` with rejected items, is terminal and never retried.

`Config.client_fetch_config()` returns an `http.ClientFetchConfig` that enables cleartext HTTP and
private IPs only when `config.endpoint` is cleartext `http://127.0.0.1` (not `https://`, with a valid
non-zero port when given, without userinfo, query, or fragment).
`LogSink.Config.client_fetch_config()` enables them only when **both** `logs.endpoint` and
`traces.endpoint` are `http://127.0.0.1`, failing closed on mixed loopback and remote
destinations. Every other endpoint keeps the fail-closed default policy (including `[::1]`, since
`http`'s live transports currently reject IPv6 addresses). The returned `ClientFetchConfig` widens
`allow_http` and `allow_private_ips` **scope-wide** for that `ClientFetch` layer, not as a
per-host allowlist, so keep it dedicated to OTLP or shadow it with `http.Client.Live` inside
`body` for outbound application calls. For remote HTTPS collectors, use `http.Client.Live` (note
that `pkg/tls` is unaudited).

## Exporter

`Exporter` exports `otel` traces, metrics, and logs with reusable trace-encoding, gzip, DEFLATE
scratch, and batch-drain buffers:

- `Exporter.new(config)`
- `Exporter.export_traces(req)` and `Exporter.export_spans(resource, spans)` (Protobuf or JSON)
- `Exporter.export_metrics(req)` and `Exporter.export_logs(req)` (Protobuf only)
- `Exporter.flush_batch(mut batch)` and `Exporter.flush_all(mut batch)` for `otel.BatchProcessor`
- `Exporter.flush_shared_batch(shared)` and `Exporter.flush_shared_all(shared)` for
  `otel.SharedBatchProcessor` (`flush_shared_all` is capped at `shared.len()` at entry)

## Propagation

- `inject_trace_context(ctx, mut headers)` / `extract_trace_context(headers)`
- `inject_baggage(bag, mut headers)` / `extract_baggage(headers)`

`extract_trace_context` returns `.None` when `traceparent` is missing, duplicated, or malformed,
and merges multiple `tracestate` headers in order. `extract_baggage` merges multiple `baggage`
headers via `otel.Baggage.Parser` under the cumulative raw-byte cap (counting implicit `,`
separators, including after empty headers).

## LogSink, Queue, and with_worker

`Queue.new(capacity)` creates a bounded, linear queue (failing with `Error.InvalidQueueCapacity`
when `capacity == 0`); consume it with `Queue.close`, or call `Queue.shutdown` to close while
keeping `dropped()`, `failed()`, and `last_error()` readable.

`LogSink(queue, min_level)` is a self-wrapping `std.Log` layer that queues log events and
completed spans while forwarding every operation downstream. Spans are encoded with core
`otel`'s Protobuf or JSON trace codec (preserving `parent_is_remote` from `std.Log.span_at`);
log events are encoded with core `otel.encode_export_logs_request` (and responses decoded with
`otel.decode_export_logs_response`). Collector `partial_success`
`error_message` text is discarded so redacted headers cannot be echoed into `Queue.last_error()`.

`drain_once` validates `config` and pops one batch without waiting for new queue items, then runs
the HTTP export and any retry backoff sleeps synchronously (`fails { Error }`). `run_worker`
validates `config` upfront and loops on the queue with `flush_interval` and `shutdown_timeout`
(returning immediately when `owner_tid` matches the current thread while the queue is open,
guarding against inline `fork`; `fails { Error }`). `with_worker` validates `config` upfront,
forks a worker, then shuts down,
joins, and drains remaining items on `defer`. `LogSink` caps each retry backoff sleep at 30 s and
slices it into 50 ms steps to observe shutdown promptly.

An already-in-flight steady-state HTTP request may finish up to `config.logs.timeout` or
`config.traces.timeout` (default 10 s) past `config.shutdown_timeout` (and an active backoff
sleep slice up to 50 ms), while response-body reads and subsequent retries/batches obey the
shared `config.shutdown_timeout` deadline.

Because Blood's `provide` is lexically scoped and topologically sorts distinct-service layers
inside a single `provide { ... }`, always provide `std.Log.Null` and `http.Client` in an
**enclosing outer** `provide` block and `LogSink` in a **nested inner** `provide` block so a
logging `http.Client` cannot wire to `LogSink` and recurse:

```blood
provide { std.sys.Host, std.Log.Null, http.DnsLookup, http.ClientFetch(config.client_fetch_config()), std.tasks.PoolTasks } {
    otel.http.with_worker<u64>(queue, config, { =>
        provide { otel.http.LogSink(queue, config.min_level) } {
            std.Log.info("hello")
            0u64
        }
    })?
}
```

Active spans are tracked per job (`std.tasks.job_id()`, falling back to `std.perf.thread_id()`
only when `job_id()` returns `0`); spans crossing `fork` need an explicit `std.Log.span_at`
parent.
