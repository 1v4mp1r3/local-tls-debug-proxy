# Architecture

`tlsdbg` uses a direct reverse-proxy model:

```mermaid
sequenceDiagram
  participant Client
  participant Proxy as tlsdbg
  participant Store as Capture Store
  participant App as Upstream App

  Client->>Proxy: HTTPS request
  Proxy->>Proxy: redact request copy
  Proxy->>App: HTTP/HTTPS upstream request
  App-->>Proxy: response
  Proxy->>Proxy: redact response copy
  Proxy->>Store: append NDJSON record
  Proxy-->>Client: response
```

## Components

- `internal/certmanager`: local development CA and leaf certificate generation
- `internal/redact`: header, JSON body and pattern redaction
- `internal/capture`: NDJSON records and HAR export
- `internal/proxy`: reverse proxy handler and local listener safety checks
- `internal/demo`: sample upstream application

## Storage

Captures are append-only NDJSON. This keeps the format stream-friendly and easy to process with common tools. HAR export is generated from the NDJSON capture.

