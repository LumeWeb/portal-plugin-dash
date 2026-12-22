# portal-plugin-dash

Dash Platform identity SSO for Pinner: a handler-only portal plugin registering
the `"dash"` key-identity handler. Users log in by signing one challenge with
their DashPay/Dash C wallet; the signature is verified against the on-chain
platform key via the `dash-state-oracle` service (sidecar deployment).

Verified end-to-end on Dash testnet against a live oracle; mainnet is deferred
pending funding approval.

## How login works

1. Dashboard `POST /api/auth/key/challenge` → handler issues a one-time
   canonical message (`{domain, identity, key id, network, nonce, issued,
   expiration}`) bound to the request domain; account key is the Dash
   identity ID (base58). DPNS names are display-only.
2. The wallet signs `SHA256d(message)` with secp256k1 and returns
   `{message, signature}` to `POST /api/auth/key/verify`.
3. The handler re-checks the nonce (single-use, TTL-bounded), binds every
   message field to the request, recovers the signer pubkey over
   `SHA256d(message)`, fetches the platform key state from the oracle, and
   applies the verification rules: purpose `AUTHENTICATION`, level `HIGH`,
   type `ECDSA_SECP256K1`, not disabled or expired (or expiring within an
   hour), budget positive when a budget is set, and contract bounds matching
   the selected app policy. Any failure refuses the login with a generic
   browser error and logs detail for the operator.

## Configuration

Configuration is framework-managed: the plugin registers its config struct with
portal's config manager through a minimal config service, so values load from
portal's usual sources (env, file, etcd) under the key section
`plugin.dash.service.config.*`. Env vars follow portal's convention
(`PORTAL__` prefix, `__` separator):

| Env | Meaning | Default |
| --- | --- | --- |
| `PORTAL__PLUGIN__DASH__SERVICE__CONFIG__ORACLE_URL` | oracle service base URL (http/https + host); required | — |
| `PORTAL__PLUGIN__DASH__SERVICE__CONFIG__NETWORKS` | network allowlist (`mainnet`,`testnet`) | `testnet` only (fail-safe) |
| `PORTAL__PLUGIN__DASH__SERVICE__CONFIG__CHALLENGE_TTL` | challenge lifetime, bounds 2m–5m | `3m` |
| `PORTAL__PLUGIN__DASH__SERVICE__CONFIG__APP_CONTRACTS` | `app=<contract-id>` pairs binding each login app to its contract for the bounds check. Ids are lowercase hex, matching the oracle's normalized output. | unset (bounds check skipped) |

Invalid configuration fails closed at first use (and at portal's config
validation): a login attempt never proceeds with a broken or missing setting.

## Runbook

1. Deploy the dash-state-oracle service (image published to GHCR; see
   `LumeWeb/dash-identity-verifier` `deploy/docker-compose.example.yaml`).
   Keep it on an internal network with no published ports.
2. Point the portal at it:
   `PORTAL__PLUGIN__DASH__SERVICE__CONFIG__ORACLE_URL=http://dash-oracle:8080`.
   The `dash-connect` flow additionally requires `…CONNECT_APP_ID` and
   `…CONNECT_CONTRACT_ID` (64-char lowercase hex); both are optional at boot
   and the flow fails closed per call when missing.
3. Smoke: `GET /healthz` → 200, then a manual login round-trip, or run the
   gated live tests with `DASH_ORACLE_LIVE=http://host:port` (they self-skip
   otherwise).
4. The oracle has no inbound auth in v1: network isolation is the trust
   boundary. Add a shared secret or mTLS before widening access beyond it.

## Status

- Both sign-in flows are implemented and tested: the challenge pipeline with
  real secp256k1 keypairs (a missing `public_key` from the oracle refuses the
  login), and the login-only App Connect v2 flow with ephemeral keys,
  in-memory decryption, and nothing cached beyond the pending window.
- The oracle contract is frozen against v1; `internal/oracle/dto.go` mirrors
  it, including `public_key` for signer comparison.
- Known gap: a positive connect sign-in needs a wallet-side responder that
  publishes on-chain; read-only tooling cannot stand in for a wallet, so live
  tests cover proved absence and the identity keys listing instead.