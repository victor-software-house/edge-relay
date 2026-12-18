# Proposal: add edge-relay

## Motivation

CI jobs need client certs to reach protected `vsh.dev` hosts on `edge`.
Tools like `curl`, `mise`, and `nix` cannot fetch a GitHub OpenID Connect (OIDC) token, get a cert, or rotate it.
A local proxy lets CI steps talk HTTPS while `edge-relay` handles tokens, mTLS, and cleanup.

## Changes

1. Build the `edge-relay` tool and daemon in Rust with `rustls` (`aws-lc-rs`), `tokio`, and `rcgen`.
2. Add `edge-relay start`:
   - Fetch an `edge` OIDC token from GitHub Actions.
   - Make a P-256 key and certificate signing request (CSR), then post it to `POST <issuer>/ci/certificate`.
   - Look up real upstream IPs before editing `/etc/hosts`.
   - Make a local CA and server cert for `--host` names, trust the CA in the OS store, and add `# edge-relay` lines to `/etc/hosts`.
   - Serve TLS 1.3 on `127.0.0.1:<port>` and `[::1]:<port>`, dialing upstream IPs with server name indication (SNI) and the job cert.
   - Rotate the job cert before it expires with `X-Replace-Serial` and `X-Job-Session`.
3. Add `edge-relay stop` to call `POST <issuer>/ci/revoke`, stop the daemon, restore `/etc/hosts`, drop the local CA, and remove state.
4. Add `action.yml` with Node `main` and `post` scripts, plus `.config/ver.toml` and `.config/packslip.toml` for macOS, Linux, and Windows releases.

## Capabilities

### New Capabilities

- `edge-relay`: Local TLS 1.3 mTLS proxy, cert renewal, revocation, host setup, and GitHub Action hooks.

### Modified Capabilities

None.

## Impact

- New Rust crate and CLI `edge-relay`.
- New GitHub Action `victor-software-house/edge-relay` with a `post` cleanup hook.
- Release builds via `verctl` and `packslip` for macOS and Linux.
