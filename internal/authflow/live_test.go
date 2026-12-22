package authflow

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	base58 "github.com/mr-tron/base58"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lumeweb.com/portal/core"

	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
)

// Live end-to-end tests against a real dash-state-oracle backed by a live
// Platform node. They self-skip without DASH_ORACLE_LIVE, so CI (which has no
// outbound node access) stays green:
//
//	DASH_ORACLE_LIVE=http://127.0.0.1:18099 go test ./internal/authflow -run TestLive -v
//
// Optional: DASH_E2E_IDENTITY (base58 identity id) and DASH_E2E_KEYS (path to
// the fixture keys.env) extend the keys-listing test with cross-checks.
//
// Scope note: a positive connect sign-in cannot run live without a wallet-side
// responder that publishes loginKeyResponse on-chain — the plugin side never
// publishes, and no read-only tooling can stand in for a wallet. What runs
// live is therefore: wire-level request generation, proved absence against a
// populated App Connect contract index, cleanup, and the identity keys listing
// against real chain state.

func liveOracle(t *testing.T) *oracle.Client {
	t.Helper()
	base := os.Getenv("DASH_ORACLE_LIVE")
	if base == "" {
		t.Skip("set DASH_ORACLE_LIVE to run the live connect-flow e2e")
	}
	client, err := oracle.New(base, oracle.WithRetries(0))
	require.NoError(t, err)
	return client
}

// TestLiveConnectAbsence runs a real sign-in request against the live oracle:
// the flow creates an ephemeral keypair (apps publish nothing) and polls for a
// loginKeyResponse filtered by the ephemeral hash. Against a populated App
// Connect contract this proves absence — the request must stay pending — and
// cleanup must retire the state. Absence is the only honest outcome without a
// responder, so that is what this test asserts.
func TestLiveConnectAbsence(t *testing.T) {
	client := liveOracle(t)
	f, err := NewConnectFlow(testConfig(), client)
	require.NoError(t, err)

	id := fmt.Sprintf("live-absence-%d", time.Now().UnixNano())
	pres, _, err := f.Create(testContext{}, map[string]any{core.AuthOptRequestID: id})
	require.NoError(t, err)

	// The carrier must decode the way an app decodes it.
	var p presentation
	require.NoError(t, json.Unmarshal(pres, &p))
	u, err := url.Parse(p.URI)
	require.NoError(t, err)
	body, err := base64.RawURLEncoding.DecodeString(u.Query().Get("r"))
	require.NoError(t, err)
	assert.Equal(t, byte(0x02), body[0])

	outcome, err := f.Poll(testContext{}, id)
	require.NoError(t, err)
	assert.Empty(t, outcome, "proved absence against the live index must keep the request pending")

	require.NoError(t, f.CleanupRequest(testContext{}, id))
	_, err = f.Poll(testContext{}, id)
	assert.ErrorIs(t, err, ErrStateGone)
}

// TestLiveFixtureKeys lists a funded fixture identity's keys from the live
// oracle and checks the frozen listing contract: complete, ascending key ids,
// every key carrying purpose/type/public key. With DASH_E2E_KEYS it also
// cross-checks that the fixture's registered public keys appear verbatim.
func TestLiveFixtureKeys(t *testing.T) {
	client := liveOracle(t)
	identity := os.Getenv("DASH_E2E_IDENTITY")
	if identity == "" {
		t.Skip("set DASH_E2E_IDENTITY to a funded testnet identity (base58)")
	}

	res, err := client.ListKeys(context.Background(), "testnet", identity)
	require.NoError(t, err)

	// base58 → hex must round-trip to the oracle's identity id.
	rawID, err := base58.Decode(identity)
	require.NoError(t, err)
	assert.Equal(t, strings.ToLower(hex.EncodeToString(rawID)), res.IdentityID)

	require.NotEmpty(t, res.Keys, "a funded fixture must expose its keys")
	for i := 1; i < len(res.Keys); i++ {
		assert.Greater(t, res.Keys[i].KeyID, res.Keys[i-1].KeyID, "listing is ascending by key id")
	}
	for _, k := range res.Keys {
		assert.NotEmpty(t, k.Purpose)
		assert.NotEmpty(t, k.KeyType)
		pub, err := hex.DecodeString(k.PublicKey)
		require.NoError(t, err, "public_key must be lowercase hex")
		if k.KeyType == "ECDSA_SECP256K1" {
			assert.Len(t, pub, 33, "compressed secp256k1 points are 33 bytes")
		}
	}

	keysPath := os.Getenv("DASH_E2E_KEYS")
	if keysPath == "" {
		return
	}
	env := parseKeysEnv(t, keysPath)
	listed := make([]string, 0, len(res.Keys))
	for _, k := range res.Keys {
		listed = append(listed, strings.ToLower(k.PublicKey))
	}
	for i := 0; ; i++ {
		pub, ok := env[fmt.Sprintf("IDENTITY_KEY_%d_PUBLIC_KEY_HEX", i)]
		if !ok {
			break
		}
		assert.Contains(t, listed, strings.ToLower(pub), "fixture key %d must appear in the listing", i)
	}
}

// parseKeysEnv reads KEY=VALUE lines from the fixture env file.
func parseKeysEnv(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}
