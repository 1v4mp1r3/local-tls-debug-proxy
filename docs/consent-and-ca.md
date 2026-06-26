# Consent and Local CA Notes

`tlsdbg` is built for explicit local debugging. The intended workflow is:

1. Start an upstream app you own, usually on `127.0.0.1`.
2. Start `tlsdbg` on a loopback address.
3. Point your client or test script at `tlsdbg`.
4. Inspect the redacted capture/HAR output.

The proxy refuses non-loopback binds unless `--allow-non-loopback` is set. That flag is for controlled labs where you understand the exposure.

## Local CA

`tlsdbg ca init` creates:

- `.tlsdbg/tlsdbg-ca.pem`
- `.tlsdbg/tlsdbg-ca-key.pem`

The CA key is written with owner-only permissions where the platform supports it. Keep this directory private. The CA is a development artifact, not a production trust anchor.

## Browser Trust

For quick CLI tests, use `curl -k` against the proxy. If you import the CA into a browser or OS trust store:

- import only on your own development machine
- do not reuse the CA for unrelated projects
- remove the CA after the lab
- rotate/delete `.tlsdbg` if the key is exposed

## Out of Scope

`tlsdbg` does not provide transparent interception, packet capture, credential harvesting, persistence, traffic redirection, or bypass functionality.

