package keyidentity

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
)

// §7 key-state rules (4–9) as pure functions over the oracle Key DTO. Rule 3
// (identity exists on network) is enforced by the oracle fetch itself (404);
// rules 1–2 (challenge, signature) live in VerifyProof; rule 10 (DPNS) is
// optional policy handled by the caller.
//
// Field semantics are confirmed against the frozen oracle v1 contract:
// disabled_at/expires_at are Unix milliseconds and contract_bounds is JSON.

var (
	ErrKeyDisabled         = errors.New("dash: key is disabled")
	ErrKeyPurpose          = errors.New("dash: key purpose must be AUTHENTICATION")
	ErrKeySecurityLevel    = errors.New("dash: key security level must be HIGH")
	ErrKeyType             = errors.New("dash: key type must be ECDSA_SECP256K1")
	ErrKeyExpired          = errors.New("dash: key is expired or expiring within 1 hour")
	ErrBudgetExhausted     = errors.New("dash: key signing budget is exhausted")
	ErrBudgetUnknown       = errors.New("dash: remaining budget unknown (contract gap #4)")
	ErrContractBoundsMatch = errors.New("dash: key contract bounds do not match app policy")
)

// Allowed key attributes per §7 rules 5–6. Anything outside these sets is
// rejected — including MASTER/CRITICAL/TRANSFER/ENCRYPTION/DECRYPTION.
const (
	requiredPurpose       = "AUTHENTICATION"
	requiredSecurityLevel = "HIGH"
	requiredKeyType       = "ECDSA_SECP256K1"

	expirySafetyWindow = 1 * time.Hour
)

// KeyFacts carries everything the policy evaluation needs from one login
// attempt: the fetched key, its remaining budget (nil = not consulted or
// null in the response), and the app policy selected by metadata.
type KeyFacts struct {
	Key             oracle.Key
	RemainingBudget *uint64 // nil means "no information"; see ErrBudgetUnknown
	App             string  // "" or "siwd" → no bounds rule (rule 9)
}

// EvaluateKeyPolicy applies §7 rules 4–9 and returns the first violated rule.
// Pure and deterministic: no network, no clock reads beyond the injected now.
// contracts maps app policy names to expected contract ids (§7 rule 9); an
// absent app skips the bounds rule.
func EvaluateKeyPolicy(f KeyFacts, contracts map[string]string, now time.Time) error {
	// Rule 4: key exists (fetch already proved it), enabled, not disabled.
	// Fail closed on ANY non-nil disabled_at until units are confirmed.
	if f.Key.DisabledAt != nil {
		return fmt.Errorf("%w (disabled_at=%d)", ErrKeyDisabled, *f.Key.DisabledAt)
	}

	// Rule 5: purpose AUTHENTICATION only.
	if f.Key.Purpose != requiredPurpose {
		return fmt.Errorf("%w (got %q)", ErrKeyPurpose, f.Key.Purpose)
	}

	// Rule 5: security level HIGH only (rejects MASTER/CRITICAL/TRANSFER/etc).
	if f.Key.SecurityLevel != requiredSecurityLevel {
		return fmt.Errorf("%w (got %q)", ErrKeySecurityLevel, f.Key.SecurityLevel)
	}

	// Rule 6: secp256k1 ECDSA. ECDSA_HASH160 is not accepted — the frozen
	// oracle v1 contract pins key type ECDSA_SECP256K1.
	if f.Key.KeyType != requiredKeyType {
		return fmt.Errorf("%w (got %q)", ErrKeyType, f.Key.KeyType)
	}

	// Rule 7: not expired and not expiring within the next hour. A nil
	// expires_at means protocol-v0 keys with no expiry — allowed.
	if f.Key.ExpiresAt != nil {
		expires := millisecondsToTime(*f.Key.ExpiresAt) // Unix ms, confirmed by the frozen contract
		if !expires.After(now.Add(expirySafetyWindow)) {
			return fmt.Errorf("%w (expires_at=%d)", ErrKeyExpired, *f.Key.ExpiresAt)
		}
	}

	// Rule 8: if the key has a budget, remaining budget must be > 0.
	if f.Key.TotalBudget != nil {
		if f.RemainingBudget == nil {
			return ErrBudgetUnknown
		}
		if *f.RemainingBudget == 0 {
			return fmt.Errorf("%w (remaining=0, total=%d)", ErrBudgetExhausted, *f.Key.TotalBudget)
		}
	}

	// Rule 9: contract bounds must match the selected app policy. siwd and
	// apps without a configured contract skip this rule.
	if expected := contracts[f.App]; expected != "" {
		if !contractBoundsMatch(f.Key.ContractBounds, expected) {
			return fmt.Errorf("%w (app=%q, expected contract %q)", ErrContractBoundsMatch, f.App, expected)
		}
	}

	return nil
}

// millisecondsToTime converts the confirmed Unix-milliseconds platform
// timestamp to a time.Time.
func millisecondsToTime(ms uint64) time.Time {
	return time.Unix(int64(ms)/1000, int64(ms)%1000*int64(time.Millisecond))
}

// contractBound is the pinned single-object bounds shape. A key carries at
// most ONE bound; $type keeps Platform's serde tag convention.
type contractBound struct {
	Type string `json:"$type"`
	ID   string `json:"id"` // lowercase hex (oracle normalizes from bs58)
}

// contractBoundsMatch implements §7 rule 9 against the pinned shape. Unbounded
// keys (null bounds) fail closed for configured apps: the rule requires an
// explicit bound matching the app's contract. Note a contractGroup bound will
// not match a single contract id — group membership is not resolvable from the
// oracle surface, so such keys are refused until a membership source exists
// (conservative; operators can leave the app-contracts setting unset to skip rule 9).
func contractBoundsMatch(bounds json.RawMessage, expected string) bool {
	trimmed := strings.TrimSpace(string(bounds))
	if trimmed == "" || trimmed == "null" || expected == "" {
		return false
	}
	var b contractBound
	if err := json.Unmarshal(bounds, &b); err != nil {
		return false
	}
	// Unknown bound types fail closed: the frozen contract pins these three.
	switch b.Type {
	case "singleContract", "documentType", "contractGroup":
	default:
		return false
	}
	// Both sides are lowercase hex by contract; EqualFold tolerates operator casing.
	return strings.EqualFold(b.ID, expected)
}
