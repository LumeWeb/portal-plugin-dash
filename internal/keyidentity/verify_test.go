package keyidentity

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lumeweb.com/portal-plugin-dash/internal/config"
	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
	"go.lumeweb.com/portal/core"
	corekeyidentity "go.lumeweb.com/portal/core/keyidentity"
)

// validKeyFacts is a oracle Key that passes every §7 policy rule.
func validKeyFacts() keyFacts {
	return keyFacts{
		Key: oracle.Key{
			KeyID:         5,
			Purpose:       "AUTHENTICATION",
			SecurityLevel: "HIGH",
			KeyType:       "ECDSA_SECP256K1",
		},
	}
}

// signCompact produces the wallet-style 65-byte compact signature over the
// Dash signing preimage (SHA256d of the message).
func signCompact(t *testing.T, priv *btcec.PrivateKey, message string) []byte {
	t.Helper()
	sig := ecdsa.SignCompact(priv, dashHash([]byte(message)), true)
	require.Len(t, sig, 65)
	return sig
}

// issueAndSign runs IssueChallenge and returns the signed proof payload plus
// the parsed response.
func issueAndSign(t *testing.T, h *Handler, id string, md json.RawMessage, priv *btcec.PrivateKey) (proofPayload, string) {
	t.Helper()
	raw, err := h.IssueChallenge(nil, id, md)
	require.NoError(t, err)

	var resp struct {
		Nonce   string `json:"nonce"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(raw, &resp))
	require.NotEmpty(t, resp.Nonce)

	sig := signCompact(t, priv, resp.Message)
	return proofPayload{Message: resp.Message, Signature: hex.EncodeToString(sig)}, resp.Message
}

// TestVerifyProofEndToEnd proves the full pipeline with a real secp256k1
// keypair: issue → sign → verify. The on-chain comparison uses an injected
// lookup (contract gap #1 keeps production fail-closed until public_key lands).
func TestVerifyProofEndToEnd(t *testing.T) {
	h := testHandler(t)
	id := testIdentity(t, 0x44)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubHex := compressedPubKeyHex(priv.PubKey())

	payload, _ := issueAndSign(t, h, id, md, priv)
	facts := validKeyFacts()
	facts.PubKeyHex = pubHex
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return facts, nil
	}

	proof, err := json.Marshal(payload)
	require.NoError(t, err)
	require.NoError(t, h.VerifyProof(nil, id, md, proof), "valid wallet signature must verify")
}

func TestVerifyProofReplayRejected(t *testing.T) {
	h := testHandler(t)
	id := testIdentity(t, 0x55)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	facts := validKeyFacts()
	facts.PubKeyHex = compressedPubKeyHex(priv.PubKey())
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return facts, nil
	}

	payload, _ := issueAndSign(t, h, id, md, priv)
	proof, err := json.Marshal(payload)
	require.NoError(t, err)

	require.NoError(t, h.VerifyProof(nil, id, md, proof))
	err = h.VerifyProof(nil, id, md, proof)
	assert.ErrorIs(t, err, ErrChallengeInvalid, "nonce is single-use")
}

func TestVerifyProofWrongSignerRejected(t *testing.T) {
	h := testHandler(t)
	id := testIdentity(t, 0x66)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)

	signer, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	impostor, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	facts := validKeyFacts()
	facts.PubKeyHex = compressedPubKeyHex(signer.PubKey()) // expected: the real key
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return facts, nil
	}

	payload, _ := issueAndSign(t, h, id, md, impostor) // signed by someone else
	proof, err := json.Marshal(payload)
	require.NoError(t, err)

	assert.ErrorIs(t, h.VerifyProof(nil, id, md, proof), ErrKeyMismatch)
}

func TestVerifyProofTamperedMessageRejected(t *testing.T) {
	h := testHandler(t)
	id := testIdentity(t, 0x77)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	facts := validKeyFacts()
	facts.PubKeyHex = compressedPubKeyHex(priv.PubKey())
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return facts, nil
	}

	payload, message := issueAndSign(t, h, id, md, priv)
	tampered := strings.Replace(message, "Identity: "+id, "Identity: "+testIdentity(t, 0x88), 1)
	proof, err := json.Marshal(proofPayload{Message: tampered, Signature: payload.Signature})
	require.NoError(t, err)

	assert.ErrorIs(t, h.VerifyProof(nil, id, md, proof), ErrChallengeInvalid)
}

func TestVerifyProofSignatureEncodings(t *testing.T) {
	h := testHandler(t)
	id := testIdentity(t, 0x99)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	facts := validKeyFacts()
	facts.PubKeyHex = compressedPubKeyHex(priv.PubKey())
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return facts, nil
	}

	cases := map[string]func([]byte) string{
		"hex-65":        func(b []byte) string { return hex.EncodeToString(b) },
		"hex-65-0x":     func(b []byte) string { return "0x" + hex.EncodeToString(b) },
		"base64":        func(b []byte) string { return base64.StdEncoding.EncodeToString(b) },
		"raw-64-expand": func(b []byte) string { return hex.EncodeToString(b[1:]) }, // drop recid header
	}
	for name, encode := range cases {
		t.Run(name, func(t *testing.T) {
			hh := testHandler(t)
			hh.lookupKey = h.lookupKey
			payload, message := issueAndSign(t, hh, id, md, priv)
			sig := encode(signCompact(t, priv, message))
			payload.Signature = sig
			proof, err := json.Marshal(payload)
			require.NoError(t, err)
			assert.NoError(t, hh.VerifyProof(nil, id, md, proof), "%s encoding must verify", name)
		})
	}
}

func TestVerifyProofBadSignatureRejected(t *testing.T) {
	h := testHandler(t)
	id := testIdentity(t, 0xaa)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	facts := validKeyFacts()
	facts.PubKeyHex = compressedPubKeyHex(priv.PubKey())
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
		return facts, nil
	}

	// Each case gets a fresh challenge: the nonce is consumed before signature
	// decoding (fail-fast replay protection), so a failed verify cannot reuse it.
	for name, badSig := range map[string]string{
		"undecodable":  "not-a-signature!!",
		"wrong length": hex.EncodeToString(make([]byte, 30)),
		"empty":        "",
	} {
		t.Run(name, func(t *testing.T) {
			payload, _ := issueAndSign(t, h, id, md, priv)
			payload.Signature = badSig
			proof, err := json.Marshal(payload)
			require.NoError(t, err)
			assert.ErrorIs(t, h.VerifyProof(nil, id, md, proof), ErrBadProofPayload)
		})
	}
}

func TestVerifyProofKeyPolicyRejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*oracle.Key)
		app    string
		errIs  error
	}{
		{"master purpose", func(k *oracle.Key) { k.Purpose = "MASTER" }, "", ErrKeyPurpose},
		{"critical level", func(k *oracle.Key) { k.SecurityLevel = "CRITICAL" }, "", ErrKeySecurityLevel},
		{"transfer level", func(k *oracle.Key) { k.SecurityLevel = "TRANSFER" }, "", ErrKeySecurityLevel},
		{"hash160 type", func(k *oracle.Key) { k.KeyType = "ECDSA_HASH160" }, "", ErrKeyType},
		{"disabled key", func(k *oracle.Key) { v := uint64(1); k.DisabledAt = &v }, "", ErrKeyDisabled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := testHandler(t)
			id := testIdentity(t, 0xbb)
			md := json.RawMessage(`{"network":"testnet","key_id":5}`)

			priv, err := btcec.NewPrivateKey()
			require.NoError(t, err)
			payload, _ := issueAndSign(t, h, id, md, priv)
			proof, err := json.Marshal(payload)
			require.NoError(t, err)

			facts := validKeyFacts()
			facts.PubKeyHex = compressedPubKeyHex(priv.PubKey())
			tc.mutate(&facts.Key)
			h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) {
				return facts, nil
			}
			assert.ErrorIs(t, h.VerifyProof(nil, id, md, proof), tc.errIs)
		})
	}
}

// TestVerifyProofEndToEndDefaultLookup exercises the production path: real
// oracle client + default lookup + recovery + comparison, against a fake
// verifier that returns the frozen-contract KeyDto including public_key.
func TestVerifyProofEndToEndDefaultLookup(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubHex := compressedPubKeyHex(priv.PubKey())

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/keys/") && !strings.Contains(r.URL.Path, "/budget") {
			_, _ = w.Write([]byte(`{"key_id":5,"purpose":"AUTHENTICATION","security_level":"HIGH","key_type":"ECDSA_SECP256K1","read_only":false,"disabled_at":null,"expires_at":null,"total_budget":null,"contract_bounds":null,"public_key":"` + pubHex + `"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	t.Cleanup(srv.Close)
	srvURL = srv.URL

	h := newTestHandler(t, srvURL)

	id := testIdentity(t, 0xef)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)
	payload, _ := issueAndSign(t, h, id, md, priv)
	proof, err := json.Marshal(payload)
	require.NoError(t, err)

	require.NoError(t, h.VerifyProof(nil, id, md, proof), "frozen-contract oracle + valid signature must verify")
}

// TestVerifyProofPublicKeyGapFailClosed uses the default lookup against a fake
// oracle that returns a policy-valid key WITHOUT public_key (drift defense):
// verification must fail closed, not pass.
func TestVerifyProofPublicKeyGapFailClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"key_id":5,"purpose":"AUTHENTICATION","security_level":"HIGH","key_type":"ECDSA_SECP256K1","disabled_at":null,"expires_at":null,"total_budget":null,"contract_bounds":null}`))
	}))
	t.Cleanup(srv.Close)

	h := newTestHandler(t, srv.URL)

	id := testIdentity(t, 0xcc)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)
	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	payload, _ := issueAndSign(t, h, id, md, priv)
	proof, err := json.Marshal(payload)
	require.NoError(t, err)

	assert.ErrorIs(t, h.VerifyProof(nil, id, md, proof), ErrPublicKeyUnavailable)
}

// TestVerifyProofOracleUnreachableFailsClosed: verifier down during verify →
// no session, unreachable-class error.
func TestVerifyProofOracleUnreachableFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	h := newTestHandler(t, srv.URL)

	id := testIdentity(t, 0xdd)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)
	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	payload, _ := issueAndSign(t, h, id, md, priv)
	proof, err := json.Marshal(payload)
	require.NoError(t, err)

	assert.ErrorIs(t, h.VerifyProof(nil, id, md, proof), oracle.ErrOracleUnreachable)
}

// TestParseChallengeMessageRoundTrip guards the parser against drift from the
// issuer template.
func TestParseChallengeMessageRoundTrip(t *testing.T) {
	h := testHandler(t)
	id := testIdentity(t, 0xee)
	raw, err := h.IssueChallenge(nil, id, json.RawMessage(`{"network":"testnet","key_id":7,"app":"pinner"}`))
	require.NoError(t, err)
	var resp struct{ Message string }
	require.NoError(t, json.Unmarshal(raw, &resp))

	fields, err := parseChallengeMessage(resp.Message)
	require.NoError(t, err)
	assert.Equal(t, "pinner.xyz", fields.Domain)
	assert.Equal(t, id, fields.IdentityID)
	assert.EqualValues(t, 7, fields.KeyID)
	assert.Equal(t, "testnet", fields.Network)
	assert.NotEmpty(t, fields.Nonce)
	assert.False(t, fields.ExpiresAt.IsZero())

	_, err = parseChallengeMessage("random text without fields")
	assert.ErrorIs(t, err, ErrBadProofPayload)
}

// TestVerifyProofBoundsCannotBeOptedOut proves §7 rule 9 is server-side: when
// app_contracts configures pinner, every challenge-flow login is checked
// against it — a metadata that omits the app or claims siwd cannot skip it.
func TestVerifyProofBoundsCannotBeOptedOut(t *testing.T) {
	contractHex := strings.Repeat("ab", 32)
	cfg := &config.Config{OracleURL: "http://dash-oracle.internal:8080", Networks: "testnet", AppContracts: "pinner=" + contractHex}
	resolved, err := cfg.Resolve()
	require.NoError(t, err)
	client, err := oracle.New(cfg.OracleURL)
	require.NoError(t, err)
	rt := &runtime{resolved: resolved, client: client}

	h := New(corekeyidentity.DomainResolverFunc(func(_ core.Context) string { return "pinner.xyz" }))
	h.resolveFunc = func(_ core.Context) (*runtime, error) { return rt, nil }
	t.Cleanup(func() { _ = h.Close() })

	id := testIdentity(t, 0x88)
	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	mdNoApp := json.RawMessage(`{"network":"testnet","key_id":5}`)
	mdSiwd := json.RawMessage(`{"network":"testnet","key_id":5,"app":"siwd"}`)

	unbounded := validKeyFacts()
	unbounded.PubKeyHex = compressedPubKeyHex(priv.PubKey())
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) { return unbounded, nil }

	// Omitting the app cannot opt out of the operator's bounds.
	payload, _ := issueAndSign(t, h, id, mdNoApp, priv)
	proof, err := json.Marshal(payload)
	require.NoError(t, err)
	assert.ErrorIs(t, h.VerifyProof(nil, id, mdNoApp, proof), ErrContractBoundsMatch)

	// Claiming siwd does not opt out either.
	payload2, _ := issueAndSign(t, h, id, mdSiwd, priv)
	proof2, err := json.Marshal(payload2)
	require.NoError(t, err)
	assert.ErrorIs(t, h.VerifyProof(nil, id, mdSiwd, proof2), ErrContractBoundsMatch)

	// Sanity: a key bounded to the configured contract passes the same path.
	bounded := validKeyFacts()
	bounded.PubKeyHex = unbounded.PubKeyHex
	bounded.Key.ContractBounds = json.RawMessage(`{"$type":"singleContract","id":"` + contractHex + `"}`)
	h.lookupKey = func(core.Context, string, string, uint32) (keyFacts, error) { return bounded, nil }

	payload3, _ := issueAndSign(t, h, id, mdNoApp, priv)
	proof3, err := json.Marshal(payload3)
	require.NoError(t, err)
	require.NoError(t, h.VerifyProof(nil, id, mdNoApp, proof3))
}
