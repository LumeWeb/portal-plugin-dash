# portal-plugin-dash

Dash Platform identity SSO for Pinner: a handler-only portal plugin registering
the `"dash"` key-identity handler. Users log in by signing one challenge with
their DashPay/Dash C wallet; the signature is verified against the on-chain
platform key via the `dash-state-oracle` service (sidecar deployment).

Verified end-to-end on Dash **testnet** (throwaway identity + minimal contract
registered, oracle queried live); **mainnet** is deferred pending funding approval.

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
   applies the §7 rules: purpose `AUTHENTICATION`, level `HIGH`, type
   `ECDSA_SECP256K1`, not disabled/expired/expiring-within-1h, budget > 0 when
   budgeted, contract bounds match the selected app policy. Any failure → no
   session, generic browser error, detailed operator log. Fail closed.

## Configuration

Configuration is framework-managed: the plugin registers its config struct with
portal's config manager through a minimal config service, so values load from
portal's usual sources (env, file, etcd) under the key section
`plugin.dash.service.config.*`. Env vars follow portal's convention
(`PORTAL__` prefix, `__` separator):

| Env | Meaning | Default |
| --- | --- | --- |
| `PORTAL__PLUGIN__DASH__SERVICE__CONFIG__ORACLE_URL` | oracle service base URL (http/https + host) — **required** | — |
| `PORTAL__PLUGIN__DASH__SERVICE__CONFIG__NETWORKS` | network allowlist (`mainnet`,`testnet`) | `testnet` only (fail-safe) |
| `PORTAL__PLUGIN__DASH__SERVICE__CONFIG__CHALLENGE_TTL` | challenge lifetime, bounds 2m–5m | `3m` |
| `PORTAL__PLUGIN__DASH__SERVICE__CONFIG__APP_CONTRACTS` | `app=<contract-id>` pairs for §7 rule 9 (forge/dashsite/pinner; siwd has no bounds). Ids must be **lowercase hex** — the oracle emits hex-normalized ids. | unset (rule skipped) |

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
4. Trust boundary (v1) is network isolation — no inbound auth on the oracle;
   add a shared secret or mTLS before v2 if the boundary weakens.

## Status

- Both sign-in flows are implemented and tested: the §7 challenge pipeline
  with real secp256k1 keypairs (a missing `public_key` from the oracle fails
  closed), and the login-only App Connect v2 flow with ephemeral keys,
  in-memory decryption, and nothing cached beyond the pending window.
- The oracle contract is frozen against v1; `internal/oracle/dto.go` mirrors
  it, including `public_key` for signer comparison.
- Known gap: a positive connect sign-in cannot be tested without a wallet-side
  responder that publishes on-chain — read-only tooling cannot stand in for a
  wallet, so live tests cover proved absence and the identity keys listing
  instead.