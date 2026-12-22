package keyidentity

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
)

// TestLiveOracleSmoke drives the full plugin flow against a real
// dash-state-oracle instance (set DASH_ORACLE_LIVE=http://host:port to run).
//
// The synthetic identity does not exist on testnet, so the expected outcome is
// a fail-closed refusal with the oracle's not-found class — which still proves
// the whole live path: challenge issue, message parse, SHA256d recovery,
// single-use nonce, real HTTP to the oracle, and its proof-enabled platform
// reads (egress + quorum trust).
//
// TestLivePositiveLogin below closes the positive key-match gap using the
// verifier repo's e2e registrar fixtures (dash-identity-verifier/scripts/
// e2e-testnet.sh -> .e2e/keys.env).
func TestLiveOracleSmoke(t *testing.T) {
	url := os.Getenv("DASH_ORACLE_LIVE")
	if url == "" {
		t.Skip("set DASH_ORACLE_LIVE=http://127.0.0.1:8080 to run the live oracle smoke")
	}

	h := newTestHandler(t, url)

	id := testIdentity(t, 0x51)
	md, err := json.Marshal(dashMetadata{Network: "testnet", KeyID: 1, App: "pinner"})
	require.NoError(t, err)

	challengeResp, err := h.IssueChallenge(nil, id, md)
	require.NoError(t, err, "challenge issuance must succeed against the live oracle config")
	var ch struct {
		Nonce   string `json:"nonce"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(challengeResp, &ch))
	require.NotEmpty(t, ch.Nonce)
	require.NotEmpty(t, ch.Message)

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	sig := ecdsa.SignCompact(priv, dashHash([]byte(ch.Message)), true)
	proof, err := json.Marshal(map[string]string{
		"message":   ch.Message,
		"signature": hex.EncodeToString(sig),
	})
	require.NoError(t, err)

	err = h.VerifyProof(nil, id, md, proof)
	require.Error(t, err, "synthetic identity must not authenticate")
	// defaultLookupKey queries the key endpoint directly, so an absent
	// identity surfaces as ErrKeyNotFound (the endpoint's 404); ErrIdentityNotFound
	// is accepted too if the lookup path ever splits identity/key reads.
	assert.True(t, errors.Is(err, oracle.ErrKeyNotFound) || errors.Is(err, oracle.ErrIdentityNotFound),
		"live oracle must answer a proved not-found for the synthetic identity (fail closed), got: %v", err)

	replayErr := h.VerifyProof(nil, id, md, proof)
	require.Error(t, replayErr, "replayed proof must be refused")
	assert.ErrorIs(t, replayErr, ErrChallengeInvalid,
		"nonce is single-use; replay fails before any network call")
}

// TestLivePositiveLogin runs the full round-trip against a real testnet
// identity registered by the dash-identity-verifier e2e registrar tooling:
// challenge -> sign with the fixture's HIGH/AUTHENTICATION key -> VerifyProof
// must succeed (nil error = login accepted).
//
// Requires DASH_ORACLE_LIVE=http://host:port and DASH_E2E_KEYS=/path/to/keys.env
// (produced by dash-identity-verifier/scripts/e2e-testnet.sh after the faucet
// step; the identity must be registered on testnet first).
func TestLivePositiveLogin(t *testing.T) {
	url := os.Getenv("DASH_ORACLE_LIVE")
	if url == "" {
		t.Skip("set DASH_ORACLE_LIVE to run the live oracle smoke")
	}
	keysPath := os.Getenv("DASH_E2E_KEYS")
	if keysPath == "" {
		t.Skip("set DASH_E2E_KEYS=/path/to/keys.env (e2e-testnet.sh fixture) to run the positive login smoke")
	}

	env := parseEnvFile(t, keysPath)
	identity := env["IDENTITY_ID_BASE58"]
	require.NotEmpty(t, identity, "%s must contain a registered IDENTITY_ID_BASE58 (run register-identity first)", keysPath)

	keyID, privHex := findHighAuthKey(t, env)
	privBytes, err := hex.DecodeString(privHex)
	require.NoError(t, err)
	require.Len(t, privBytes, 32)
	priv, pub := btcec.PrivKeyFromBytes(privBytes)

	h := newTestHandler(t, url)

	md, err := json.Marshal(dashMetadata{Network: "testnet", KeyID: keyID, App: "pinner"})
	require.NoError(t, err)

	challengeResp, err := h.IssueChallenge(nil, identity, md)
	require.NoError(t, err, "challenge issuance against the live fixture identity")
	var ch struct {
		Nonce   string `json:"nonce"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(challengeResp, &ch))
	require.NotEmpty(t, ch.Message)

	sig := ecdsa.SignCompact(priv, dashHash([]byte(ch.Message)), true)
	proof, err := json.Marshal(map[string]string{
		"message":   ch.Message,
		"signature": hex.EncodeToString(sig),
	})
	require.NoError(t, err)

	err = h.VerifyProof(nil, identity, md, proof)
	require.NoError(t, err,
		"full login round-trip must succeed against a real testnet fixture identity (key %d, pub %x)",
		keyID, pub.SerializeCompressed())
}

// parseEnvFile reads simple KEY=VALUE lines from a fixture env file.
func parseEnvFile(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err, "read fixture keys file")
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "=") {
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

// findHighAuthKey returns the id and private key hex of the first fixture key
// with purpose AUTHENTICATION and security level HIGH — the only shape the §7
// policy accepts (rule 5 rejects MASTER/CRITICAL).
func findHighAuthKey(t *testing.T, env map[string]string) (uint32, string) {
	t.Helper()
	for id := uint32(0); id < 16; id++ {
		pfx := fmt.Sprintf("IDENTITY_KEY_%d_", id)
		if env[pfx+"PURPOSE"] == requiredPurpose && env[pfx+"SECURITY_LEVEL"] == requiredSecurityLevel {
			priv := env[pfx+"PRIVATE_KEY_HEX"]
			require.NotEmpty(t, priv, "%s has a HIGH/AUTHENTICATION key but no private key hex", "fixture")
			return id, priv
		}
	}
	t.Fatal("fixture keys.env has no AUTHENTICATION+HIGH key (needed by §7 rule 5)")
	return 0, ""
}
