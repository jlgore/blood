# otel.grpc

OTLP/Protobuf export for traces, metrics and logs over a caller-owned `grpc.Channel`.
The caller opens and closes the channel and chooses the endpoint, connection policy and TLS
configuration. Blood's TLS implementation is unaudited.

## Configuration

`Config {}` defaults to identity compression, no headers and a ten-second timeout. Use
`timeout: .None` to inherit the channel default. `Config.from_env()` reads the generic
`OTEL_EXPORTER_OTLP_*` variables, trimming spaces and tabs and ignoring empty settings:

- `PROTOCOL` must be `grpc` if set. The exporter does not read `ENDPOINT`.
- `COMPRESSION` accepts `none` or `gzip`.
- `HEADERS` uses `otel.parse_headers_env` for comma-separated `key=value` pairs with
  percent-decoded values. `otel.Header` redacts values in `std.Show`.
- `TIMEOUT` uses `otel.parse_timeout_env` for positive decimal milliseconds.

`Config.call_options()` checks both literal and environment settings. It rejects non-positive
explicit durations and ASCII-lowercases each key before calling `grpc.Metadata.append`.
Duplicate keys retain their order. Only text metadata is supported: reserved names, `-bin`
keys and invalid values fail with `otel.Error.InvalidConfig`.

## Exporter

```blood
let exporter = otel.grpc.Exporter.new(otel.grpc.Config.from_env()?)
let traces = exporter.export_spans(mut channel, resource, spans)?
let metrics = exporter.export_metrics(mut channel, metrics_request)?
let logs = exporter.export_logs(mut channel, logs_request)?
```

Use `export_traces(mut channel, request)` for a grouped `otel.ExportTraceRequest`. Both
trace methods return `otel.ExportTraceResponse`. Metrics and logs return
`otel.ExportMetricsResponse` and `otel.ExportLogsResponse`. Inspect `partial_success` on
each response for collector warnings or rejected items.

Calls on one channel are sequential. Empty top-level inputs skip the RPC. Each non-empty
export makes at most one unary call, without retries. Configuration and codec errors are
`otel.Error`; RPC failures propagate the original `grpc.Status`.

## Capabilities

`Config.from_env` needs `std.sys.Env`. Export needs `std.sys.Net`, `std.sys.Poll` and
`std.sys.Clock`. The package declares `Clock`, `Env`, `Fs`, `Net`, `Process`, `Random` and
`Scheduler` for `otel` and `grpc`. Only the loopback tests use `http` directly.
