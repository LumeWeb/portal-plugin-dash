package keyidentity

import (
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
	"go.lumeweb.com/portal/core"
)

// dashTestIdentity builds the asserted identity options Create expects: a
// testnet key on identity id with metadata pinning network and key_id.
func dashTestIdentity(t *testing.T, seed byte) (string, json.RawMessage, map[string]any) {
	t.Helper()
	id := testIdentity(t, seed)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)
	opts := map[string]any{
		core.AuthOptAssertedIdentity: map[string]any{
			"type":     KeyType,
			"key":      id,
			"metadata": md,
		},
		// Portal core injects the request id at create time; the flow binds the
		// asserted key to it so submitted proofs are checked against the request.
		core.AuthOptRequestID: "req-1",
	}
	return id, md, opts
}

func TestDashFlowTypeAndTerminalOutcomes(t *testing.T) {
	flow := NewDashFlow(testHandler(t))

	assert.Equal(t, KeyType, flow.Type())
	assert.Equal(t, []string{DashOutcomeVerified}, flow.TerminalOutcomes())
}

func TestDashFlowCreateIssuesChallenge(t *testing.T) {
	h := testHandler(t)
	flow := NewDashFlow(h)
	id, _, opts := dashTestIdentity(t, 0x11)

	presentation, expiresAt, err := flow.Create(nil, opts)
	require.NoError(t, err, "valid asserted identity must issue a challenge")
	require.NotZero(t, expiresAt)

	var resp struct {
		Nonce   string `json:"nonce"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(presentation, &resp))
	assert.NotEmpty(t, resp.Nonce)
	assert.Contains(t, resp.Message, id, "challenge message must bind the identity")

	// The request lifetime tracks the configured challenge TTL (3m default in
	// tests) so a proof can never outlive its challenge.
	assert.WithinDuration(t, time.Now().Add(3*time.Minute), expiresAt, 5*time.Second)
}

func TestDashFlowCreateRejectsInvalidAssertedIdentity(t *testing.T) {
	tests := []struct {
		name string
		opts map[string]any
	}{
		{"missing asserted identity", map[string]any{}},
		{
			"wrong identity type",
			map[string]any{core.AuthOptAssertedIdentity: map[string]any{
				"type": "ethereum", "key": "abc", "metadata": json.RawMessage(`{"network":"testnet","key_id":5}`),
			}},
		},
		{
			"missing key",
			map[string]any{core.AuthOptAssertedIdentity: map[string]any{
				"type": KeyType, "key": "  ", "metadata": json.RawMessage(`{"network":"testnet","key_id":5}`),
			}},
		},
		{
			"malformed asserted identity",
			map[string]any{core.AuthOptAssertedIdentity: "not-an-object"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flow := NewDashFlow(testHandler(t))
			presentation, expiresAt, err := flow.Create(nil, tt.opts)
			require.Error(t, err, "invalid asserted identity must fail closed")
			assert.Nil(t, presentation)
			assert.True(t, expiresAt.IsZero())
		})
	}
}

// signChallengeProof produces the wallet signature payload for a challenge
// message using the standard compact encoding over the dash preimage.
func signChallengeProof(t *testing.T, priv *btcec.PrivateKey, message string) []byte {
	t.Helper()
	payload := proofPayload{Message: message, Signature: hex.EncodeToString(signCompact(t, priv, message))}
	proof, err := json.Marshal(payload)
	require.NoError(t, err)
	return proof
}

func TestDashFlowIngestVerifiedCompletesOnce(t *testing.T) {
	h := testHandler(t)
	flow := NewDashFlow(h)
	id, md, opts := dashTestIdentity(t, 0x22)

	presentation, _, err := flow.Create(nil, opts)
	require.NoError(t, err)

	var resp struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(presentation, &resp))

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	facts := validKeyFacts()
	facts.PubKeyHex = compressedPubKeyHex(priv.PubKey())
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return facts, nil
	}

	require.NoError(t, flow.IngestProof(nil, "req-1", id, md, signChallengeProof(t, priv, resp.Message)))

	outcome, err := flow.Poll(nil, "req-1")
	require.NoError(t, err)
	assert.Equal(t, DashOutcomeVerified, outcome, "verified proof must complete the request exactly once")

	again, err := flow.Poll(nil, "req-1")
	require.NoError(t, err)
	assert.Empty(t, again, "completion must be consumed: no second completion")
}

func TestDashFlowOracleUnreachableNeverCompletes(t *testing.T) {
	h := testHandler(t)
	flow := NewDashFlow(h)
	id, md, opts := dashTestIdentity(t, 0x33)

	presentation, _, err := flow.Create(nil, opts)
	require.NoError(t, err)

	var resp struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(presentation, &resp))

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return keyFacts{}, oracle.ErrOracleUnreachable
	}

	err = flow.IngestProof(nil, "req-1", id, md, signChallengeProof(t, priv, resp.Message))
	require.ErrorIs(t, err, oracle.ErrOracleUnreachable, "unreachable oracle must fail closed")

	outcome, err := flow.Poll(nil, "req-1")
	require.NoError(t, err)
	assert.Empty(t, outcome, "an unverified request must never complete")
}

func TestDashFlowBadSignatureNeverCompletes(t *testing.T) {
	h := testHandler(t)
	flow := NewDashFlow(h)
	id, md, opts := dashTestIdentity(t, 0x44)

	presentation, _, err := flow.Create(nil, opts)
	require.NoError(t, err)

	var resp struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(presentation, &resp))

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	wrongPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	// The on-chain key is priv; the proof is signed by a different key, so the
	// recovered signer cannot match the oracle facts.
	facts := validKeyFacts()
	facts.PubKeyHex = compressedPubKeyHex(priv.PubKey())
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return facts, nil
	}

	err = flow.IngestProof(nil, "req-1", id, md, signChallengeProof(t, wrongPriv, resp.Message))
	require.Error(t, err, "a signature from the wrong key must be rejected")

	outcome, pollErr := flow.Poll(nil, "req-1")
	require.NoError(t, pollErr)
	assert.Empty(t, outcome, "a failed verification must never complete a request")
}

func TestDashFlowPolicyRejectionNeverCompletes(t *testing.T) {
	h := testHandler(t)
	flow := NewDashFlow(h)
	id, md, opts := dashTestIdentity(t, 0x55)

	presentation, _, err := flow.Create(nil, opts)
	require.NoError(t, err)

	var resp struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(presentation, &resp))

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	facts := validKeyFacts()
	facts.PubKeyHex = compressedPubKeyHex(priv.PubKey())
	facts.Key.SecurityLevel = "MASTER" // §7 rule 5: HIGH only
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return facts, nil
	}

	err = flow.IngestProof(nil, "req-1", id, md, signChallengeProof(t, priv, resp.Message))
	require.ErrorIs(t, err, ErrKeySecurityLevel, "policy-violating keys must be rejected")

	outcome, pollErr := flow.Poll(nil, "req-1")
	require.NoError(t, pollErr)
	assert.Empty(t, outcome, "a policy rejection must never complete a request")
}

func TestDashFlowIngestProofRequiresRequestID(t *testing.T) {
	h := testHandler(t)
	flow := NewDashFlow(h)

	err := flow.IngestProof(nil, "  ", "id", json.RawMessage(`{}`), []byte(`{}`))
	require.Error(t, err, "missing request id must fail closed")
}

// TestDashFlowProofMustMatchAssertedIdentity is the account-takeover
// regression: a proof that verifies perfectly for its own key must never
// complete a request asserting a different identity. Without the binding, any
// verified proof was recorded against any request id and core dispatched the
// request's asserted identity — handing a session for the victim to the
// attacker.
func TestDashFlowProofMustMatchAssertedIdentity(t *testing.T) {
	h := testHandler(t)
	flow := NewDashFlow(h)

	victimID, victimMD, victimOpts := dashTestIdentity(t, 0xA1)
	attackerID := testIdentity(t, 0xB2)
	attackerMD := json.RawMessage(`{"network":"testnet","key_id":5}`)

	presentation, _, err := flow.Create(nil, victimOpts)
	require.NoError(t, err)
	var victimChallenge struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(presentation, &victimChallenge))

	victimPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	attackerPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	// Both identities look like valid HIGH AUTH keys on-chain; the attacker
	// holds a real keypair and a challenge of their own.
	factsFor := func(pub *btcec.PublicKey) keyFacts {
		f := validKeyFacts()
		f.PubKeyHex = compressedPubKeyHex(pub)
		return f
	}
	h.lookupKey = func(_ core.Context, _, id string, _ uint32) (keyFacts, error) {
		switch id {
		case victimID:
			return factsFor(victimPriv.PubKey()), nil
		case attackerID:
			return factsFor(attackerPriv.PubKey()), nil
		}
		return keyFacts{}, oracle.ErrIdentityNotFound
	}

	attackerPres, err := h.IssueChallenge(nil, attackerID, attackerMD)
	require.NoError(t, err)
	var attackerChallenge struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(attackerPres, &attackerChallenge))

	attackerProof := signChallengeProof(t, attackerPriv, attackerChallenge.Message)
	err = flow.IngestProof(nil, "req-1", attackerID, attackerMD, attackerProof)
	require.ErrorIs(t, err, ErrProofKeyMismatch, "a proof of an unrelated key must never bind to this request")

	outcome, pollErr := flow.Poll(nil, "req-1")
	require.NoError(t, pollErr)
	assert.Empty(t, outcome, "the mismatched request must stay pending")

	// The rejected proof was otherwise valid: verifying the attacker's own
	// identity passes end to end. This proves the binding — not an incidental
	// check — is what rejected it.
	require.NoError(t, h.VerifyProof(nil, attackerID, attackerMD, attackerProof),
		"sanity: the attacker proof must be valid for its own identity")

	// Positive control: the asserted identity's own proof completes normally.
	err = flow.IngestProof(nil, "req-1", victimID, victimMD, signChallengeProof(t, victimPriv, victimChallenge.Message))
	require.NoError(t, err)
	outcome, err = flow.Poll(nil, "req-1")
	require.NoError(t, err)
	assert.Equal(t, DashOutcomeVerified, outcome, "the asserted identity's own proof must complete the request")

	// The binding is consumed on completion: the request id cannot be reused.
	err = flow.IngestProof(nil, "req-1", victimID, victimMD, signChallengeProof(t, victimPriv, victimChallenge.Message))
	require.ErrorIs(t, err, ErrRequestNotPending, "a completed request must not accept further proofs")
}

func TestDashFlowCreateRequiresRequestID(t *testing.T) {
	flow := NewDashFlow(testHandler(t))
	_, _, opts := dashTestIdentity(t, 0x77)
	delete(opts, core.AuthOptRequestID)

	presentation, expiresAt, err := flow.Create(nil, opts)
	require.Error(t, err, "a create without the framework-injected request id must fail closed")
	assert.Nil(t, presentation)
	assert.True(t, expiresAt.IsZero())
}

func TestDashFlowCleanupDropsBinding(t *testing.T) {
	h := testHandler(t)
	flow := NewDashFlow(h)
	id, md, opts := dashTestIdentity(t, 0x66)

	presentation, _, err := flow.Create(nil, opts)
	require.NoError(t, err)
	var resp struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(presentation, &resp))

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	facts := validKeyFacts()
	facts.PubKeyHex = compressedPubKeyHex(priv.PubKey())
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return facts, nil
	}

	require.NoError(t, flow.CleanupRequest(nil, "req-1"))

	err = flow.IngestProof(nil, "req-1", id, md, signChallengeProof(t, priv, resp.Message))
	require.ErrorIs(t, err, ErrRequestNotPending, "a cleaned-up request must not accept proofs")
	outcome, pollErr := flow.Poll(nil, "req-1")
	require.NoError(t, pollErr)
	assert.Empty(t, outcome, "a cleaned-up request must never complete")
}

func TestVerifiedProofStoreSemantics(t *testing.T) {
	store := newVerifiedProofStore(50*time.Millisecond, 2)

	assert.True(t, store.record("a"))
	assert.True(t, store.record("b"))
	assert.True(t, store.take("a"), "live entry must be consumable")
	assert.False(t, store.take("a"), "consumption is one-shot")
	assert.False(t, store.take("missing"), "unknown ids report absent")

	// Cap: "a" was consumed, so {b} + one more fills the store; the next
	// record fails closed instead of growing it.
	require.True(t, store.record("c"))
	assert.False(t, store.record("d"), "full store must reject rather than grow")

	// Expiry: an idle proof cannot complete late.
	expiring := newVerifiedProofStore(20*time.Millisecond, 4)
	require.True(t, expiring.record("x"))
	time.Sleep(30 * time.Millisecond)
	assert.False(t, expiring.take("x"), "expired proofs must not complete requests")
}

func TestRequestBindingStoreSemantics(t *testing.T) {
	store := newRequestBindings(2)

	assert.True(t, store.set("a", "keyA", 50*time.Millisecond))
	assert.True(t, store.set("b", "keyB", 50*time.Millisecond))

	key, ok := store.peek("a")
	assert.True(t, ok)
	assert.Equal(t, "keyA", key)

	assert.True(t, store.take("a"), "live binding must be consumable")
	assert.False(t, store.take("a"), "consumption is one-shot")
	_, ok = store.peek("missing")
	assert.False(t, ok, "unknown ids report absent")

	// Cap: "a" was consumed, so {b} + one more fills the store; the next set
	// fails closed instead of growing it.
	require.True(t, store.set("c", "keyC", 50*time.Millisecond))
	assert.False(t, store.set("d", "keyD", 50*time.Millisecond), "full store must reject rather than grow")

	// Expiry: a binding cannot outlive its request window.
	expiring := newRequestBindings(4)
	require.True(t, expiring.set("x", "kx", 20*time.Millisecond))
	time.Sleep(30 * time.Millisecond)
	_, ok = expiring.peek("x")
	assert.False(t, ok, "expired bindings must not bind proofs")
	assert.False(t, expiring.take("x"))
}
