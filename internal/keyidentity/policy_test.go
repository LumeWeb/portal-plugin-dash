package keyidentity

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"go.lumeweb.com/portal-plugin-dash/internal/config"
	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
)

func validKey() oracle.Key {
	return oracle.Key{
		KeyID:         5,
		Purpose:       "AUTHENTICATION",
		SecurityLevel: "HIGH",
		KeyType:       "ECDSA_SECP256K1",
	}
}

// TestEvaluateKeyPolicy is the table-driven suite for every §7 rejection
// reason, plus the pass cases that must not be
// rejected.
func TestEvaluateKeyPolicy(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ms := func(tm time.Time) uint64 { return uint64(tm.UnixMilli()) }

	cases := []struct {
		name   string
		key    oracle.Key
		app    string
		budget *uint64
		errIs  error
	}{
		{name: "valid v0 key, no expiry", key: validKey()},
		{name: "valid key with far-future expiry", key: func() oracle.Key {
			k := validKey()
			v := ms(now.Add(24 * time.Hour))
			k.ExpiresAt = &v
			return k
		}()},
		{name: "expired key", key: func() oracle.Key {
			k := validKey()
			v := ms(now.Add(-time.Minute))
			k.ExpiresAt = &v
			return k
		}(), errIs: ErrKeyExpired},
		{name: "expiring within 1h", key: func() oracle.Key {
			k := validKey()
			v := ms(now.Add(30 * time.Minute))
			k.ExpiresAt = &v
			return k
		}(), errIs: ErrKeyExpired},
		{name: "master purpose", key: func() oracle.Key {
			k := validKey()
			k.Purpose = "MASTER"
			return k
		}(), errIs: ErrKeyPurpose},
		{name: "transfer purpose", key: func() oracle.Key {
			k := validKey()
			k.Purpose = "TRANSFER"
			return k
		}(), errIs: ErrKeyPurpose},
		{name: "critical level", key: func() oracle.Key {
			k := validKey()
			k.SecurityLevel = "CRITICAL"
			return k
		}(), errIs: ErrKeySecurityLevel},
		{name: "encryption level", key: func() oracle.Key {
			k := validKey()
			k.SecurityLevel = "ENCRYPTION"
			return k
		}(), errIs: ErrKeySecurityLevel},
		{name: "hash160 type", key: func() oracle.Key {
			k := validKey()
			k.KeyType = "ECDSA_HASH160"
			return k
		}(), errIs: ErrKeyType},
		{name: "disabled key", key: func() oracle.Key {
			k := validKey()
			v := ms(now.Add(-time.Hour))
			k.DisabledAt = &v
			return k
		}(), errIs: ErrKeyDisabled},
		{name: "budget exhausted", key: func() oracle.Key {
			k := validKey()
			total := uint64(100)
			k.TotalBudget = &total
			return k
		}(), budget: ptrU64(0), errIs: ErrBudgetExhausted},
		{name: "budget remaining ok", key: func() oracle.Key {
			k := validKey()
			total := uint64(100)
			k.TotalBudget = &total
			return k
		}(), budget: ptrU64(42)},
		{name: "budget total set, remaining unknown (gap #4)", key: func() oracle.Key {
			k := validKey()
			total := uint64(100)
			k.TotalBudget = &total
			return k
		}(), budget: nil, errIs: ErrBudgetUnknown},
		{name: "no budget at all", key: validKey(), budget: ptrU64(0)}, // remaining ignored when no total
	}

	// Rule 9 is exercised separately; no app contracts configured here.
	var contracts map[string]string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := EvaluateKeyPolicy(KeyFacts{Key: tc.key, RemainingBudget: tc.budget, App: tc.app}, contracts, now)
			if tc.errIs != nil {
				assert.ErrorIs(t, err, tc.errIs)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestEvaluateKeyPolicyContractBounds covers §7 rule 9: configured app
// contracts must appear in the key's bounds; siwd and unset apps skip it.
func TestEvaluateKeyPolicyContractBounds(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	contracts := map[string]string{config.AppPinner: "8tzzcontractid"}

	// Pinned shape (verifier follow-up 2026-12-20): single object, hex ids,
	// always present — null when unbounded.
	singleMatch := json.RawMessage(`{"$type":"singleContract","id":"8tzzcontractid"}`)
	docTypeMatch := json.RawMessage(`{"$type":"documentType","id":"8tzzcontractid","documentTypeName":"foo"}`)
	groupBound := json.RawMessage(`{"$type":"contractGroup","id":"othergroup"}`)
	otherContract := json.RawMessage(`{"$type":"singleContract","id":"otherid"}`)
	unknownType := json.RawMessage(`{"$type":"multiContract","id":"8tzzcontractid"}`)

	cases := []struct {
		name   string
		app    string
		bounds json.RawMessage
		errIs  error
	}{
		{name: "singleContract match", app: config.AppPinner, bounds: singleMatch},
		{name: "documentType match", app: config.AppPinner, bounds: docTypeMatch},
		{name: "wrong contract id", app: config.AppPinner, bounds: otherContract, errIs: ErrContractBoundsMatch},
		{name: "contractGroup does not match single contract id", app: config.AppPinner, bounds: groupBound, errIs: ErrContractBoundsMatch},
		{name: "null bounds (unbounded) fail closed", app: config.AppPinner, bounds: json.RawMessage(`null`), errIs: ErrContractBoundsMatch},
		{name: "absent bounds fail closed", app: config.AppPinner, bounds: nil, errIs: ErrContractBoundsMatch},
		{name: "unknown bound type fails closed", app: config.AppPinner, bounds: unknownType, errIs: ErrContractBoundsMatch},
		{name: "siwd skips bounds rule", app: config.AppSIWD, bounds: nil},
		{name: "no app skips bounds rule", app: "", bounds: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := validKey()
			k.ContractBounds = tc.bounds
			err := EvaluateKeyPolicy(KeyFacts{Key: k, App: tc.app}, contracts, now)
			if tc.errIs != nil {
				assert.ErrorIs(t, err, tc.errIs)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func ptrU64(v uint64) *uint64 { return &v }
