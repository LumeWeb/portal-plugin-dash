package oracle

import "encoding/json"

// =============================================================================
// DTOs mirror the frozen v1 oracle contract; disabled_at/expires_at are Unix
// milliseconds and the contract_bounds shape is confirmed.
// =============================================================================

// Identity is GET /v1/identities/{id}. Identifier encoding policy (frozen):
// input accepts hex/base58/base64 (hex tried first); responses are lowercase
// hex; the portal normalizes base58 account keys itself.
type Identity struct {
	IdentityID string `json:"identity_id"` // hex-encoded platform identifier
	Revision   uint64 `json:"revision"`
}

// Key is GET /v1/identities/{id}/keys/{keyId}.
type Key struct {
	KeyID          uint32          `json:"key_id"`
	Purpose        string          `json:"purpose"`        // e.g. AUTHENTICATION, MASTER, TRANSFER
	SecurityLevel  string          `json:"security_level"` // e.g. HIGH, CRITICAL
	KeyType        string          `json:"key_type"`       // e.g. ECDSA_SECP256K1
	ReadOnly       bool            `json:"read_only"`
	DisabledAt     *uint64         `json:"disabled_at"` // Unix ms (confirmed); any non-nil value → key disabled
	ExpiresAt      *uint64         `json:"expires_at"`  // Unix ms (confirmed); null on protocol-v0 keys = no expiry
	TotalBudget    *uint64         `json:"total_budget"`
	ContractBounds json.RawMessage `json:"contract_bounds"` // pinned shape: null when unbounded, else {"$type":..., "id":"<hex>"}

	// PublicKey is the frozen-contract addition: hex of
	// the key's data material; for ECDSA_SECP256K1, the 33-byte compressed
	// pubkey used for signer comparison. Empty on drift/older sidecars — the
	// handler fails closed at the comparison step in that case.
	PublicKey string `json:"public_key"`
}

// KeysResult is GET /v1/identities/{id}/keys: every public key of the identity,
// ascending key id, disabled keys included. Complete by construction — Platform
// returns the full key set with the identity state. App Connect flow verification
// uses it to find decrypted slot keys by material (public_key bytes, or their
// hash160 for HASH160-type registrations) instead of guessing key ids, which
// Platform allocates as highest-existing-plus-one.
type KeysResult struct {
	IdentityID string `json:"identity_id"` // lowercase hex
	Keys       []Key  `json:"keys"`
}

// Budget is GET /v1/identities/{id}/keys/{keyId}/budget.
// Frozen rule: Drive cannot distinguish unbudgeted from
// unknown-key, so there is no third state. Budgeted key (total_budget present)
// + null remaining → fail closed; unbudgeted key → §7 rule 8 not applicable.
type Budget struct {
	IdentityID      string  `json:"identity_id"`
	KeyID           uint32  `json:"key_id"`
	RemainingBudget *uint64 `json:"remaining_budget"`
}

// Name is GET /v1/names/{name} (DPNS resolution).
type Name struct {
	Name            string `json:"name"`
	OwnerIdentityID string `json:"owner_identity_id"` // hex
}

// Healthz is GET /healthz.
type Healthz struct {
	Status string `json:"status"`
}

// errorEnvelope is the verifier's error body: {"error":{"code","message"}}.
type errorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}
