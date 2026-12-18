# `edge-relay`

Local mTLS proxy for CI jobs that talk to `edge`.

## Usage

Start the relay before tools call `edge`:

```sh
edge-relay start \
  --issuer https://releases.vsh.dev \
  --host releases.vsh.dev \
  --host nix-cache.vsh.dev
```

Stop the relay and revoke the job cert at job end:

```sh
edge-relay stop
```

## GitHub Action

```yaml
- uses: victor-software-house/edge-relay@main
  with:
    issuer: https://releases.vsh.dev
    hosts: |
      releases.vsh.dev
      nix-cache.vsh.dev
```

The `post` step stops the daemon, revokes the cert, drops the local CA, and restores `/etc/hosts`.
