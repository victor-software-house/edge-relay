# Design: edge-relay

## Context

`edge` checks CI jobs with short-lived Elliptic Curve Digital Signature Algorithm (ECDSA) P-256 client certs from `POST /ci/certificate` and revokes them at `POST /ci/revoke`.
CI tools like `curl`, `mise`, and `nix` expect plain HTTPS on port 443.

## Goals

1. Send a job's client cert to `edge` without changing CI tools.
2. Keep keys and certs in `0600` files for one job only.
3. Rotate the cert before expiry and revoke it on `stop` even on failure.
4. Isolate OS edits behind a trait so tests stay safe and unprivileged.

## Decisions

### 1. Minimal Rust TLS and HTTP/1.1 stack

`edge-relay` uses `rustls` (`aws-lc-rs`), `tokio`, `tokio-rustls`, `rcgen`, `rustls-pki-types`, and `webpki-roots`.
This avoids `openssl`, `native-tls`, `reqwest`, `hyper`, and duplicate `syn` versions.
A small Distinguished Encoding Rules (DER) parser reads `serialNumber` and `validity.notAfter` from the leaf cert directly.

### 2. Resolve upstream IPs before `/etc/hosts` edits

`start` resolves `--host` names and the `--issuer` host before it edits `/etc/hosts`.
It saves those upstream `SocketAddr` lists in `<state-dir>/state.json` (`0600`).
The proxy, renewal loop, and `stop` dial those saved IPs with server name indication (SNI), so traffic never loops back.

### 3. Lock-free cert rotation via `ResolvesClientCert`

A shared store wraps `Arc<RwLock<Arc<CertifiedKey>>>` and implements `rustls::client::ResolvesClientCert`.
New upstream handshakes read the current key without holding a lock across `.await`.
When renewal gets a new cert (`X-Replace-Serial`, `X-Job-Session`), it swaps the key in memory and writes `state.json`.

### 4. Local TLS 1.3 without HTTP/2 negotiation mismatch

The local listener uses TLS 1.3 with a per-job CA and server cert for all `--host` names.
Neither local nor upstream configs set application-layer protocol negotiation (ALPN), so clients use HTTP/1.1.
A `tokio::sync::Semaphore` caps open streams, and shutdown drains them within a hard timeout.

### 5. Daemon lifecycle and safe shutdown

`start` writes state, trusts the CA, and edits the hosts file (using `DropGuard` to roll back errors), then spawns a detached daemon and waits for readiness.
A `flock` lock (`daemon.lock`), a loopback control socket with a per-job `control_token`, and `--pid-file` drive clean shutdown across Linux, macOS, and Windows without `unsafe` code.

### 6. Cross-platform hosts, trust, and Action

On Windows, `edge-relay` updates `%SystemRoot%\System32\drivers\etc\hosts` (keeping Windows line endings and calling `ipconfig /flushdns`) and adds/deletes the CA via `certutil` using its SHA-1 thumbprint.
Composite actions lack `post:` hooks, so `action.yml` uses `using: node24` with thin `action/main.mjs` and `action/post.mjs` scripts.
`main.mjs` gets or finds `edge-relay` and calls `start`; `post.mjs` calls `stop`.
