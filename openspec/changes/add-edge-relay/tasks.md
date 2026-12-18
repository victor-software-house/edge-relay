# Tasks

## 1. Core crate and TLS proxy

- [ ] 1.1 Build config, error types, pure `/etc/hosts` editor, and Distinguished Encoding Rules (DER) cert reader.
  Verify: `#[rstest]` unit tests for hosts roundtrip, DER serial and expiry parsing, and errors.
- [ ] 1.2 Build OpenID Connect (OIDC) client, certificate signing request (CSR) builder, `/ci/certificate`, `/ci/revoke`, and local CA builder.
  Verify: integration tests pass against mock OIDC and mock `edge` TLS servers.
- [ ] 1.3 Build TLS 1.3 listener, upstream mTLS dialer, background renewal (`X-Replace-Serial`, `X-Job-Session`), and drain.
  Verify: end-to-end TLS proxy roundtrip and live cert rotation tests pass.

## 2. Daemon, OS adapters, CLI, and Action

- [x] 2.1 Build Linux, macOS, and Windows trust and hosts adapters, `0600` state files, daemon lock and token control listener, and CLI (`start`, `stop`).
  Verify: CLI and lifecycle tests pass with zero OS file changes.
- [ ] 2.2 Add `action.yml`, `action/main.mjs`, `action/post.mjs`, `.config/packslip.toml`, `mise.release.toml`, `.github/workflows/release.yml`, and `.github/workflows/windows.yml`.
  Verify: `lint:workflows`, `lint:workflow-policy`, `deny`, `openspec validate --all --strict`, Windows CI, and `verify / Verify` pass.
- [ ] 2.3 Add `.config/ver.toml` in a follow-up PR once `.github/workflows/release.yml` lands on `main` (so `ver check registry` finds `release.yml`).
  Verify: `verify / Release freeze` passes on the follow-up PR.
