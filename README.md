# tlsdbg: Local TLS Debug Proxy

`tlsdbg` is a local developer proxy for debugging HTTP/TLS traffic from applications you own or are explicitly authorized to test. It runs as an explicit reverse proxy in front of a local upstream app, captures request/response pairs, redacts common secrets, and exports NDJSON or HAR reports.

This is not a stealth interception tool. It does not install a root certificate automatically, does not bind outside loopback by default, and prints consent/scope warnings when the proxy starts.

## Features

- Local development CA management.
- Local HTTPS reverse proxy for owned apps.
- Request and response capture to NDJSON.
- HAR export for browser/devtools-style inspection.
- Safe default redaction for auth headers, cookies, tokens, passwords and API keys.
- Loopback-only listener by default.
- Sample app demo for reproducible testing.
- No external Go dependencies.

## Quick Start

Run the sample upstream app in terminal 1:

```bash
go run ./cmd/tlsdbg demo --listen 127.0.0.1:8080
```

Run the proxy in terminal 2:

```bash
go run ./cmd/tlsdbg serve \
  --listen 127.0.0.1:8443 \
  --upstream http://127.0.0.1:8080 \
  --capture capture.ndjson \
  --har capture.har
```

Call it from terminal 3:

```bash
curl -k https://127.0.0.1:8443/api/profile
curl -k -X POST https://127.0.0.1:8443/api/login \
  -H "Authorization: Bearer dev-token" \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret"}'
```

The capture file will contain redacted records. On shutdown, `capture.har` is written if `--har` is set.

## CLI

```text
tlsdbg ca init   [--dir .tlsdbg]
tlsdbg ca leaf   [--dir .tlsdbg] [--hosts localhost,127.0.0.1,::1]
tlsdbg ca print  [--dir .tlsdbg]
tlsdbg demo      [--listen 127.0.0.1:8080]
tlsdbg serve     --upstream http://127.0.0.1:8080 [--listen 127.0.0.1:8443] [--tls]
tlsdbg export    --capture capture.ndjson --har capture.har
tlsdbg version
```

## Capture Format

`capture.ndjson` stores one JSON object per request:

```json
{
  "id": "20260626T120000.000000000Z-000001",
  "method": "POST",
  "url": "/api/login",
  "upstream_url": "http://127.0.0.1:8080/api/login",
  "request": {
    "headers": {
      "Authorization": ["[REDACTED]"]
    },
    "body": "{\"password\":\"[REDACTED]\",\"username\":\"alice\"}",
    "bytes": 40
  },
  "response": {
    "body": "{\"access_token\":\"[REDACTED]\",\"ok\":true}",
    "bytes": 49
  },
  "status_code": 200
}
```

## Redaction

The default redactor hides:

- `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`
- JSON keys such as `password`, `token`, `access_token`, `refresh_token`, `secret`, `api_key`
- common bearer/API-key text patterns

Use a custom config:

```bash
go run ./cmd/tlsdbg serve \
  --upstream http://127.0.0.1:8080 \
  --redact examples/redact.json
```

## Local CA

Generate a local development CA:

```bash
go run ./cmd/tlsdbg ca init --dir .tlsdbg
go run ./cmd/tlsdbg ca print --dir .tlsdbg
```

The CA is meant for controlled development environments only. If you decide to trust it in a browser or OS store, trust it only on your own machine and remove it when the lab is over. See [docs/consent-and-ca.md](docs/consent-and-ca.md).

## Architecture

```mermaid
flowchart LR
  A["Client / test app"] --> B["tlsdbg listener"]
  B --> C["Redaction + capture"]
  C --> D["Upstream app"]
  C --> E["NDJSON"]
  E --> F["HAR export"]
```

## Development

```bash
go test ./...
go build -o bin/tlsdbg ./cmd/tlsdbg
go run ./cmd/tlsdbg ca init --dir .tlsdbg
```

## Safety Scope

Use `tlsdbg` only with applications you own or have explicit permission to debug. The tool is designed for local reverse-proxy debugging, not transparent interception of third-party traffic.

## License

MIT

