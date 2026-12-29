# Tasks

## 1. Core crate and TLS proxy

- [x] 1.1 Build config, error types, pure `/etc/hosts` editor, and Distinguished Encoding Rules (DER) cert reader.
  Verify: `#[rstest]` unit tests for hosts roundtrip, DER serial and expiry parsing, and errors.
  - 2026-12-18 (UTC): Added [cli.rs], [error.rs], [hosts.rs], and [x509.rs] with [hosts_and_x509.rs] and [http_and_x509_edges.rs].
    [PR 1][pr-1] ([`43afe42`][merge-pr-1]) passed [CI run 50372168003][ci-50372168003].
- [x] 1.2 Build OpenID Connect (OIDC) client, certificate signing request (CSR) builder, `/ci/certificate`, `/ci/revoke`, and local CA builder.
  Verify: integration tests pass against mock OIDC and mock `edge` TLS servers.
  - 2026-12-18 (UTC): Added [oidc.rs], [http_client.rs], and [edge_client.rs] with [common.rs] and [csr.rs].
    [PR 1][pr-1] ([`43afe42`][merge-pr-1]) passed [CI run 50372168003][ci-50372168003].
- [x] 1.3 Build TLS 1.3 listener, upstream mTLS dialer, background renewal (`X-Replace-Serial`, `X-Job-Session`), and drain.
  Verify: end-to-end TLS proxy roundtrip and live cert rotation tests pass.
  - 2026-12-18 (UTC): Added [proxy.rs] and [start.rs] with [daemon_and_proxy.rs] and [relay_e2e.rs].
    [PR 1][pr-1] ([`43afe42`][merge-pr-1]) passed [CI run 50372168003][ci-50372168003].

## 2. Daemon, OS adapters, CLI, and Action

- [x] 2.1 Build Linux, macOS, and Windows trust and hosts adapters, `0600` state files, daemon lock and token control listener, and CLI (`start`, `stop`).
  Verify: CLI and lifecycle tests pass with zero OS file changes.
  - 2026-12-18 (UTC): Added [daemon.rs], [state.rs], [trust.rs], and [cli_and_lifecycle.rs].
    [PR 1][pr-1] ([`43afe42`][merge-pr-1]) passed [CI run 50372168003][ci-50372168003] and [Windows run 50372167252][win-50372167252].
- [x] 2.2 Add `action.yml`, `action/main.mjs`, `action/post.mjs`, `.config/packslip.toml`, `mise.release.toml`, `.github/workflows/release.yml`, and `.github/workflows/windows.yml`.
  Verify: `lint:workflows`, `lint:workflow-policy`, `deny`, `openspec validate --all --strict`, Windows CI, and `verify / Verify` pass.
  - 2026-12-18 (UTC): Added [action.yml], [main.mjs], [post.mjs], [packslip.toml], [mise.release.toml], [release.yml], and [windows.yml] in [PR 1][pr-1] ([`43afe42`][merge-pr-1]).
    [CI run 50372168003][ci-50372168003] and [Windows run 50372167252][win-50372167252] passed.
- [x] 2.3 Add `.config/ver.toml` in a follow-up PR once `.github/workflows/release.yml` lands on `main` (so `ver check registry` finds `release.yml`).
  Verify: `verify / Release freeze` passes on the follow-up PR.
  - 2026-12-29 (UTC): Added [ver.toml] and [initial-release.md] in [PR 5][pr-5] (`356fcb8`), pinned `verctl` `v0.10.0-rc.24`.
    `verify / Release freeze` and `verify / Verify` passed; merged into `main` as `62a0046`.

[action.yml]: ../../../action.yml
[ci-50372168003]: https://github.com/victor-software-house/edge-relay/actions/runs/50372168003
[cli.rs]: ../../../src/cli.rs
[cli_and_lifecycle.rs]: ../../../tests/it/cli_and_lifecycle.rs
[common.rs]: ../../../tests/it/common.rs
[csr.rs]: ../../../tests/it/csr.rs
[daemon.rs]: ../../../src/daemon.rs
[daemon_and_proxy.rs]: ../../../tests/it/daemon_and_proxy.rs
[edge_client.rs]: ../../../src/tls/edge_client.rs
[error.rs]: ../../../src/error.rs
[hosts.rs]: ../../../src/system/hosts.rs
[hosts_and_x509.rs]: ../../../tests/it/hosts_and_x509.rs
[http_and_x509_edges.rs]: ../../../tests/it/http_and_x509_edges.rs
[http_client.rs]: ../../../src/net/http_client.rs
[initial-release.md]: https://github.com/victor-software-house/edge-relay/blob/356fcb890938e94551aa735f16bf40b0346fd1c9/.changeset/initial-release.md
[main.mjs]: ../../../action/main.mjs
[merge-pr-1]: https://github.com/victor-software-house/edge-relay/commit/43afe4293998f391808cf87a9280b21374e2f312
[mise.release.toml]: ../../../mise.release.toml
[oidc.rs]: ../../../src/net/oidc.rs
[packslip.toml]: ../../../.config/packslip.toml
[post.mjs]: ../../../action/post.mjs
[pr-1]: https://github.com/victor-software-house/edge-relay/pull/1
[pr-5]: https://github.com/victor-software-house/edge-relay/pull/5
[proxy.rs]: ../../../src/net/proxy.rs
[relay_e2e.rs]: ../../../tests/it/relay_e2e.rs
[release.yml]: ../../../.github/workflows/release.yml
[start.rs]: ../../../src/daemon/start.rs
[state.rs]: ../../../src/daemon/state.rs
[trust.rs]: ../../../src/system/trust.rs
[ver.toml]: ../../../.config/ver.toml
[win-50372167252]: https://github.com/victor-software-house/edge-relay/actions/runs/50372167252
[windows.yml]: ../../../.github/workflows/windows.yml
[x509.rs]: ../../../src/tls/x509.rs
