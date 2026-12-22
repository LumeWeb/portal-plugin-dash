package keyidentity

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
)

// Signature/hash conventions: Dash Platform signs DOUBLE-SHA256 of the message
// ("hashes are DOUBLE", not reversed — dashhive/DashPlatform.js issue #10/#11,
// rust-dashcore signer.rs), and wallet signatures are 65-byte compact form with
// a 27+recid(+4 if compressed) header byte. Hash and encoding choices are
// isolated here so a confirmed format is a one-file change.

var (
	// ErrBadProofPayload is a malformed {message, signature} proof.
	ErrBadProofPayload = errors.New("dash: malformed proof payload")

	// ErrChallengeInvalid covers unknown, replayed, expired, or field-mismatched
	// challenges. Generic for the browser; detail stays in operator logs.
	ErrChallengeInvalid = errors.New("dash: invalid or expired challenge")

	// ErrSignatureRecoveryFailed means no pubkey could be recovered from the
	// submitted signature over the canonical hash.
	ErrSignatureRecoveryFailed = errors.New("dash: signature recovery failed")

	// ErrKeyMismatch means the recovered signer does not match the platform key.
	ErrKeyMismatch = errors.New("dash: recovered signer does not match platform key")

	// ErrPublicKeyUnavailable fires when the oracle response omits public_key
	// (contract drift or an older build). The field is part of the frozen v1
	// contract; fail closed if it is ever missing.
	ErrPublicKeyUnavailable = errors.New("dash: oracle key response has no public_key (contract drift)")
)

// proofPayload mirrors portal-plugin-dashboard's verify route, which marshals
// {"message","signature"} into VerifyProof.
type proofPayload struct {
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

// challengeFields is the parsed canonical message (§6.1 template).
type challengeFields struct {
	Domain     string
	IdentityID string
	KeyID      uint32
	Network    string
	Nonce      string
	IssuedAt   time.Time
	ExpiresAt  time.Time
}

// parseChallengeMessage parses the canonical sign-in message produced by
// IssueChallenge. All fields are required; unknown extra lines are ignored.
func parseChallengeMessage(message string) (challengeFields, error) {
	var f challengeFields
	lines := strings.Split(strings.TrimSpace(message), "\n")
	if len(lines) < 9 {
		return f, fmt.Errorf("%w: message too short", ErrBadProofPayload)
	}
	header := strings.TrimSpace(lines[0])
	if !strings.HasSuffix(header, " wants you to sign in with your Dash identity.") {
		return f, fmt.Errorf("%w: unexpected header line", ErrBadProofPayload)
	}

	seen := map[string]bool{}
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		field, value, ok := strings.Cut(line, ": ")
		if !ok {
			return f, fmt.Errorf("%w: malformed line %q", ErrBadProofPayload, line)
		}
		switch field {
		case "Domain":
			f.Domain = value
			seen["domain"] = true
		case "Identity":
			f.IdentityID = value
			seen["identity"] = true
		case "Key":
			keyID, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return f, fmt.Errorf("%w: invalid Key field %q", ErrBadProofPayload, value)
			}
			f.KeyID = uint32(keyID)
			seen["key"] = true
		case "Network":
			f.Network = value
			seen["network"] = true
		case "Nonce":
			f.Nonce = value
			seen["nonce"] = true
		case "Issued At":
			t, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return f, fmt.Errorf("%w: invalid Issued At %q", ErrBadProofPayload, value)
			}
			f.IssuedAt = t
			seen["issued"] = true
		case "Expiration Time":
			t, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return f, fmt.Errorf("%w: invalid Expiration Time %q", ErrBadProofPayload, value)
			}
			f.ExpiresAt = t
			seen["expires"] = true
		default:
			// Unknown fields are ignored (forward compatibility); known
			// fields must all be present.
		}
	}
	for _, required := range []string{"domain", "identity", "key", "network", "nonce", "issued", "expires"} {
		if !seen[required] {
			return f, fmt.Errorf("%w: missing %s field", ErrBadProofPayload, required)
		}
	}
	return f, nil
}

// dashHash is the Dash Platform signing preimage: SHA256(SHA256(message)).
// Confirmed convention ("hashes are DOUBLE"); flip this one function if the
// forge-notify reference says otherwise.
func dashHash(message []byte) []byte {
	first := sha256.Sum256(message)
	second := sha256.Sum256(first[:])
	return second[:]
}

// decodeSignatureBytes accepts hex (optional 0x prefix) or base64/base64url and
// returns candidate compact signatures. A 65-byte input is used as-is (header
// byte carries the recovery id). A 64-byte R||S input has no recovery id, so
// all four plausible headers are expanded and the comparison step resolves
// which candidate actually signed — ambiguity fails closed there.
func decodeSignatureBytes(sig string) ([][]byte, error) {
	s := strings.TrimSpace(sig)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")

	var raw []byte
	if isHex(s) {
		if b, err := hex.DecodeString(s); err == nil && (len(b) == 64 || len(b) == 65) {
			raw = b
		}
	}
	if raw == nil {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			b, err = base64.RawURLEncoding.DecodeString(s)
			if err != nil {
				return nil, fmt.Errorf("%w: signature is not valid hex or base64", ErrBadProofPayload)
			}
		}
		if len(b) != 64 && len(b) != 65 {
			return nil, fmt.Errorf("%w: signature must be 64 or 65 bytes, got %d", ErrBadProofPayload, len(b))
		}
		raw = b
	}

	switch len(raw) {
	case 65:
		return [][]byte{raw}, nil
	case 64:
		// Expand recovery-id header candidates: 27+recid (uncompressed) and
		// 31+recid (compressed), recid ∈ {0,1}.
		out := make([][]byte, 0, 4)
		for _, header := range []byte{27, 28, 31, 32} {
			candidate := make([]byte, 0, 65)
			candidate = append(candidate, header)
			candidate = append(candidate, raw...)
			out = append(out, candidate)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: signature must be 64 or 65 bytes, got %d", ErrBadProofPayload, len(raw))
	}
}

// isHex reports whether s is non-empty, even-length, and all hex digits.
func isHex(s string) bool {
	if s == "" || len(s)%2 != 0 {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// recoverCandidates recovers every distinct pubkey implied by the candidate
// signatures over hash. Deduplicated by compressed serialization.
func recoverCandidates(candidates [][]byte, hash []byte) ([]*btcec.PublicKey, error) {
	type key struct{ hex string }
	seen := make(map[key]*btcec.PublicKey)
	var out []*btcec.PublicKey
	for _, cand := range candidates {
		pub, _, err := ecdsa.RecoverCompact(cand, hash)
		if err != nil {
			continue // wrong header candidate; keep trying
		}
		k := key{hex.EncodeToString(pub.SerializeCompressed())}
		if _, dup := seen[k]; !dup {
			seen[k] = pub
			out = append(out, pub)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no candidate recovered a valid pubkey", ErrSignatureRecoveryFailed)
	}
	return out, nil
}

// compressedPubKeyHex is the canonical comparison form (lowercase hex of the
// 33-byte compressed point). The oracle must expose public_key in this form
// once contract gap #1 closes.
func compressedPubKeyHex(pub *btcec.PublicKey) string {
	return strings.ToLower(hex.EncodeToString(pub.SerializeCompressed()))
}
