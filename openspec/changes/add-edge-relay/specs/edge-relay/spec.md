# Spec Delta

## Purpose

Defines the `edge-relay` local mTLS proxy, cert lifecycle, host setup, and GitHub Action contract.

## ADDED Requirements

### Requirement: start exchanges OIDC token for a client cert

`edge-relay start` SHALL fetch an `edge`-audience OpenID Connect (OIDC) token and make a P-256 certificate signing request (CSR).
It SHALL post the CSR to `POST <issuer>/ci/certificate` and write `0600` state files.

#### Scenario: OIDC exchange returns a signed client cert

- **WHEN** `edge-relay start` runs with valid GitHub OIDC settings
- **THEN** it posts an `application/pkcs10` CSR with `Authorization: Bearer <oidc>` and saves the returned cert

### Requirement: relay terminates TLS 1.3 and forwards mTLS upstream

`edge-relay start` SHALL resolve upstream IPs before editing `/etc/hosts` and trust a per-job local CA.
It SHALL serve TLS 1.3 on `127.0.0.1:<port>` and `[::1]:<port>` and dial upstream IPs with server name indication (SNI) and the job cert.

#### Scenario: Proxy forwards request with job mTLS cert

- **WHEN** a client sends an HTTPS request to a `--host` name
- **THEN** `edge-relay` terminates TLS locally and dials the saved upstream IP with the job client cert

### Requirement: background renewal rotates client certs

`edge-relay` SHALL renew the client cert before expiry via `POST <issuer>/ci/certificate` with `X-Replace-Serial` and `X-Job-Session`.
New upstream handshakes SHALL use the new cert without restarting the listener.

#### Scenario: Cert rotates before expiry

- **WHEN** the active cert enters its renewal window
- **THEN** `edge-relay` fetches a new OIDC token, posts a new CSR with `X-Replace-Serial`, and swaps the active key

### Requirement: stop revokes cert and restores host state

`edge-relay stop` SHALL call `POST <issuer>/ci/revoke` with the current cert, stop the daemon, restore `/etc/hosts`, drop the local CA, and remove state.

#### Scenario: Teardown restores host files and revokes serial

- **WHEN** `edge-relay stop` runs after `start`
- **THEN** `edge` gets `POST /ci/revoke`, `# edge-relay` lines leave `/etc/hosts`, the CA is removed, and the state dir is gone
