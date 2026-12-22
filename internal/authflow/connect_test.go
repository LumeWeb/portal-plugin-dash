package authflow

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	base58 "github.com/mr-tron/base58"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lumeweb.com/portal/core"

	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
)

// ---- test context ---------------------------------------------------------
//
// testContext satisfies core.Context with depth-0 overrides for the surfaces
// the flow and oracle client actually touch (context plumbing, nil logger —
// flow logging is nil-safe). Everything else is promoted from a nil embedded
// interface and panics when called: a trip through Config(), Service(), or
// DB() would mean the flow wandered outside its contract.
type testContext struct {
	core.Context
}

func (testContext) Done() <-chan struct{}       { return nil }
func (testContext) Err() error                  { return nil }
func (testContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (testContext) Value(any) any               { return nil }
func (testContext) Logger() *core.Logger        { return nil }

var _ core.Context = testContext{}

// ---- fixtures -------------------------------------------------------------

var (
	testAppIDHex      = strings.Repeat("a", 64)
	testContractIDHex = strings.Repeat("b", 64)
	testBudget        = uint64(50_000_000_000)
)

func testConfig() Config {
	return Config{
		Network:   "testnet",
		AppLabel:  "Test App",
		AppIDHex:  testAppIDHex,
		AppPolicy: "pinner",
		Binding: BindingConfig{
			Kind:          "singleContract",
			ContractIDHex: testContractIDHex,
			Level:         "HIGH",
			TotalBudget:   testBudget,
		},
	}
}

// oracleState is the fake sidecar's answer sheet.
type oracleState struct {
	documents    []oracle.Document
	docStatus    int // 0 = 200; otherwise serve this status with an error body
	keys         map[string]oracle.KeysResult
	keyStatus    int
	budgets      map[uint32]oracle.Budget
	budgetStatus int
	// lastFilter records the filter query of the most recent documents call.
	lastFilter string
}

func newFakeOracle(t *testing.T, state *oracleState) *oracle.Client {
	t.Helper()
	srv := httptest.NewServer(routeOracle(state))
	t.Cleanup(srv.Close)
	client, err := oracle.New(srv.URL, oracle.WithRetries(0))
	require.NoError(t, err)
	return client
}

func routeOracle(state *oracleState) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case strings.HasPrefix(path, "/v1/contracts/") && strings.HasSuffix(path, "/documents"):
			state.lastFilter = r.URL.Query().Get("filter")
			if state.docStatus != 0 {
				writeErr(w, state.docStatus, "unavailable")
				return
			}
			writeJSON(w, http.StatusOK, oracle.DocumentsResult{
				ContractID:   strings.TrimPrefix(strings.TrimSuffix(path, "/documents"), "/v1/contracts/"),
				DocumentType: r.URL.Query().Get("document_type"),
				Documents:    state.documents,
				Truncated:    false,
			})
		case strings.Contains(path, "/v1/identities/") && strings.HasSuffix(path, "/keys"):
			if state.keyStatus != 0 {
				writeErr(w, state.keyStatus, "not_found")
				return
			}
			id := strings.Trim(strings.TrimPrefix(path, "/v1/identities/"), "/")
			id = strings.TrimSuffix(id, "/keys")
			kr, ok := state.keys[id]
			if !ok {
				writeErr(w, http.StatusNotFound, "not_found")
				return
			}
			writeJSON(w, http.StatusOK, kr)
		case strings.Contains(path, "/v1/identities/") && strings.HasSuffix(path, "/budget"):
			if state.budgetStatus != 0 {
				writeErr(w, state.budgetStatus, "not_found")
				return
			}
			rest := strings.TrimPrefix(path, "/v1/identities/")
			idPart, keyPart, ok := strings.Cut(rest, "/keys/")
			if !ok {
				writeErr(w, http.StatusNotFound, "not_found")
				return
			}
			keyPart = strings.TrimSuffix(keyPart, "/budget")
			keyID := uint32(0)
			for _, c := range keyPart {
				keyID = keyID*10 + uint32(c-'0')
			}
			b, ok := state.budgets[keyID]
			if !ok {
				writeErr(w, http.StatusNotFound, "not_found")
				return
			}
			_ = idPart
			writeJSON(w, http.StatusOK, b)
		default:
			writeErr(w, http.StatusNotFound, "not_found")
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": code}})
}

// buildApproval constructs a valid loginKeyResponse document: the test plays
// the wallet side (ephemeral keypair, slot key, envelope encryption).
func buildApproval(t *testing.T, entry *pendingEntry, walletPriv *btcec.PrivateKey, slotPriv *btcec.PrivateKey, ownerID [32]byte) oracle.Document {
	t.Helper()
	appPub, err := btcec.ParsePubKey(entry.appEphPub)
	require.NoError(t, err)
	shared, err := ECDHShared(walletPriv, appPub)
	require.NoError(t, err)
	sessionKey, err := SessionKey(shared)
	require.NoError(t, err)
	aad := EnvelopeAAD(entry.appEphHash, ownerID)

	block, err := aes.NewCipher(sessionKey)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonce := bytes.Repeat([]byte{0x07}, 12) // deterministic test nonce
	var slot [slotLen]byte
	copy(slot[:], slotPriv.Serialize())
	sealed := gcm.Seal(nil, nonce, slot[:], aad)
	encrypted := make([]byte, 0, len(nonce)+len(sealed))
	encrypted = append(encrypted, nonce...)
	encrypted = append(encrypted, sealed...)

	return oracle.Document{
		ID:      "doc1",
		OwnerID: hex.EncodeToString(ownerID[:]),
		Data: map[string]any{
			"appEphemeralPubKeyHash": base64.StdEncoding.EncodeToString(entry.appEphHash[:]),
			"walletEphemeralPubKey":  base64.StdEncoding.EncodeToString(walletPriv.PubKey().SerializeCompressed()),
			"encryptedPayload":       base64.StdEncoding.EncodeToString(encrypted),
		},
	}
}

// grantedKey builds a registered session key whose public material matches the
// slot private key: point form for ECDSA_SECP256K1, hash160 for ECDSA_HASH160.
func grantedKey(slotPriv *btcec.PrivateKey, keyType string) oracle.Key {
	compressed := slotPriv.PubKey().SerializeCompressed()
	public := compressed
	if keyType == "ECDSA_HASH160" {
		digest := Hash160(compressed)
		public = digest[:]
	}
	expires := uint64(time.Now().Add(30 * 24 * time.Hour).UnixMilli())
	bounds := json.RawMessage(`{"$type":"singleContract","id":"` + testContractIDHex + `"}`)
	return oracle.Key{
		KeyID:          7,
		Purpose:        "AUTHENTICATION",
		SecurityLevel:  "HIGH",
		KeyType:        keyType,
		DisabledAt:     nil,
		ExpiresAt:      &expires,
		TotalBudget:    &testBudget,
		ContractBounds: bounds,
		PublicKey:      hex.EncodeToString(public),
	}
}

func ownerFixture() [32]byte {
	var o [32]byte
	copy(o[:], bytes.Repeat([]byte{0x42}, 32))
	return o
}

// createRequest runs Create against the flow and returns the request id + store entry.
func createRequest(t *testing.T, f *ConnectFlow) (string, *pendingEntry) {
	t.Helper()
	id := "req-" + t.Name()
	pres, expiresAt, err := f.Create(testContext{}, map[string]any{core.AuthOptRequestID: id})
	require.NoError(t, err)
	assert.NotEmpty(t, pres)
	assert.WithinDuration(t, time.Now().Add(f.cfg.RequestTTL), expiresAt, time.Minute)
	entry := f.store.get(id)
	require.NotNil(t, entry, "Create must store pending state keyed by the injected request id")
	return id, entry
}

// ---- config validation ----------------------------------------------------

func TestConnectConfigValidation(t *testing.T) {
	client := newFakeOracle(t, &oracleState{})
	valid := testConfig()
	_, err := NewConnectFlow(valid, client)
	require.NoError(t, err)

	cases := map[string]func(*Config){
		"bad network":        func(c *Config) { c.Network = "devnetz" },
		"uppercase app id":   func(c *Config) { c.AppIDHex = strings.ToUpper(testAppIDHex) },
		"short app id":       func(c *Config) { c.AppIDHex = strings.Repeat("a", 63) },
		"bad binding kind":   func(c *Config) { c.Binding.Kind = "multiContract" },
		"bad level":          func(c *Config) { c.Binding.Level = "MEDIUM" },
		"group no budget":    func(c *Config) { c.Binding.Kind = "contractGroup"; c.Binding.TotalBudget = 0 },
		"document no name":   func(c *Config) { c.Binding.Kind = "documentType" },
		"http callback":      func(c *Config) { c.CallbackURL = "http://pinner.example/done" },
		"ttl over freshness": func(c *Config) { c.RequestTTL = 11 * time.Minute },
		"unknown app policy": func(c *Config) { c.AppPolicy = "nope" },
	}
	for name, patch := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			patch(&cfg)
			_, err := NewConnectFlow(cfg, client)
			assert.Error(t, err)
		})
	}
}

func TestConnectRequiresClient(t *testing.T) {
	_, err := NewConnectFlow(testConfig(), nil)
	assert.ErrorIs(t, err, ErrInvalidConfig)
}

// ---- Create ---------------------------------------------------------------

func TestConnectCreateRequiresRequestID(t *testing.T) {
	f, _ := newTestFlow(t, &oracleState{})
	_, _, err := f.Create(testContext{}, map[string]any{})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), core.AuthOptRequestID)
}

func TestConnectCreateRejectsBadAssertedIdentity(t *testing.T) {
	f, _ := newTestFlow(t, &oracleState{})
	_, _, err := f.Create(testContext{}, map[string]any{
		core.AuthOptRequestID:        "r1",
		core.AuthOptAssertedIdentity: map[string]any{"type": "ethereum", "key": "0xabc"},
	})
	assert.Error(t, err)

	_, _, err = f.Create(testContext{}, map[string]any{
		core.AuthOptRequestID:        "r2",
		core.AuthOptAssertedIdentity: map[string]any{"type": "dash", "key": "not-base58!!"},
	})
	assert.Error(t, err)
}

func TestConnectCreateCarriesIdentityHint(t *testing.T) {
	f, _ := newTestFlow(t, &oracleState{})
	hint := ownerFixture()
	hintKey := base58.Encode(hint[:])
	id := "r-hint"
	pres, _, err := f.Create(testContext{}, map[string]any{
		core.AuthOptRequestID:        id,
		core.AuthOptAssertedIdentity: map[string]any{"type": "dash", "key": hintKey},
	})
	require.NoError(t, err)

	// Decode the carrier's r parameter and confirm the hint reached the wire.
	var got presentation
	require.NoError(t, json.Unmarshal(pres, &got))
	u, err := url.Parse(got.URI)
	require.NoError(t, err)
	body, err := base64.RawURLEncoding.DecodeString(u.Query().Get("r"))
	require.NoError(t, err)
	assert.True(t, bytes.Contains(body, hint[:]), "encoded request must carry the identity hint")
}

func TestConnectCreatePresentationShape(t *testing.T) {
	f, _ := newTestFlow(t, &oracleState{})
	id := "r-pres"
	pres, expiresAt, err := f.Create(testContext{}, map[string]any{core.AuthOptRequestID: id})
	require.NoError(t, err)

	var got presentation
	require.NoError(t, json.Unmarshal(pres, &got))
	assert.True(t, strings.HasPrefix(got.URI, "dashpay://connect?v=2&n=t&r="), "carrier must be the v2 connect URI: %s", got.URI)
	assert.Equal(t, "testnet", got.Network)
	assert.LessOrEqual(t, len(got.URI), 4096)
	assert.WithinDuration(t, time.Now().Add(10*time.Minute), expiresAt, time.Minute)
}

// ---- Poll: happy path -----------------------------------------------------

func newTestFlow(t *testing.T, state *oracleState) (*ConnectFlow, *oracle.Client) {
	t.Helper()
	client := newFakeOracle(t, state)
	f, err := NewConnectFlow(testConfig(), client)
	require.NoError(t, err)
	return f, client
}

func TestConnectPollApproved(t *testing.T) {
	owner := ownerFixture()
	state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
	f, _ := newTestFlow(t, state)
	id, entry := createRequest(t, f)

	slotPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	walletPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	doc := buildApproval(t, entry, walletPriv, slotPriv, owner)
	state.documents = []oracle.Document{doc}
	ownerHex := hex.EncodeToString(owner[:])
	state.keys[ownerHex] = oracle.KeysResult{IdentityID: ownerHex, Keys: []oracle.Key{grantedKey(slotPriv, "ECDSA_SECP256K1")}}
	state.budgets[7] = oracle.Budget{IdentityID: ownerHex, KeyID: 7, RemainingBudget: func() *uint64 { v := uint64(100); return &v }()}

	outcome, err := f.Poll(testContext{}, id)
	require.NoError(t, err)
	assert.Equal(t, OutcomeApproved, outcome)

	// The documents query must filter on the ephemeral key hash.
	expectedHash := base64.StdEncoding.EncodeToString(entry.appEphHash[:])
	assert.Contains(t, state.lastFilter, expectedHash, "query must filter by appEphemeralPubKeyHash")
	assert.Contains(t, state.lastFilter, "$base64")

	payload, err := f.CompletionPayload(testContext{}, id)
	require.NoError(t, err)
	var got connectPayload
	require.NoError(t, json.Unmarshal(payload, &got))
	assert.Equal(t, "dash", got.Type, "payload type is the account-key namespace")
	assert.Equal(t, base58.Encode(owner[:]), got.Key)
	assert.Equal(t, keyMetadata{Network: "testnet", KeyID: 7, App: "pinner"}, got.Metadata)

	// Completion consumes the flow's state.
	assert.Nil(t, f.store.get(id), "completion must discard pending state")
}

func TestConnectPollHash160SlotClassifiedOnChain(t *testing.T) {
	owner := ownerFixture()
	state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
	f, _ := newTestFlow(t, state)
	id, entry := createRequest(t, f)

	slotPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	walletPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	state.documents = []oracle.Document{buildApproval(t, entry, walletPriv, slotPriv, owner)}
	ownerHex := hex.EncodeToString(owner[:])
	state.keys[ownerHex] = oracle.KeysResult{IdentityID: ownerHex, Keys: []oracle.Key{grantedKey(slotPriv, "ECDSA_HASH160")}}
	state.budgets[7] = oracle.Budget{IdentityID: ownerHex, KeyID: 7, RemainingBudget: func() *uint64 { v := uint64(100); return &v }()}

	outcome, err := f.Poll(testContext{}, id)
	require.NoError(t, err)
	assert.Equal(t, OutcomeApproved, outcome, "ECDSA_HASH160 registration must match by hash160 of the point")
}

// ---- Poll: pending and failure paths --------------------------------------

func TestConnectPollUnknownRequest(t *testing.T) {
	f, _ := newTestFlow(t, &oracleState{})
	_, err := f.Poll(testContext{}, "no-such-request")
	assert.ErrorIs(t, err, ErrStateGone)
}

func TestConnectPollProvedAbsenceStaysPending(t *testing.T) {
	f, _ := newTestFlow(t, &oracleState{}) // empty documents
	id, _ := createRequest(t, f)
	outcome, err := f.Poll(testContext{}, id)
	assert.NoError(t, err)
	assert.Empty(t, outcome, "empty result is proved absence: keep polling")
}

func TestConnectPollAmbiguousCandidates(t *testing.T) {
	owner := ownerFixture()
	state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
	f, _ := newTestFlow(t, state)
	id, entry := createRequest(t, f)

	slotPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	walletPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	doc := buildApproval(t, entry, walletPriv, slotPriv, owner)
	state.documents = []oracle.Document{doc, doc}

	_, err = f.Poll(testContext{}, id)
	assert.ErrorIs(t, err, ErrAmbiguousCandidates, "the flow must refuse to choose among respondents")
}

func TestConnectPollRejectedCandidates(t *testing.T) {
	owner := ownerFixture()
	ownerHex := hex.EncodeToString(owner[:])

	cases := map[string]struct {
		mutate func(*oracleState, *pendingEntry, *btcec.PrivateKey)
		want   string
	}{
		"bad owner id": {
			mutate: func(s *oracleState, e *pendingEntry, p *btcec.PrivateKey) {
				s.documents = []oracle.Document{{ID: "d", OwnerID: "zz", Data: map[string]any{}}}
			},
			want: "owner_id",
		},
		"hash mismatch": {
			mutate: func(s *oracleState, e *pendingEntry, p *btcec.PrivateKey) {
				s.documents = []oracle.Document{{ID: "d", OwnerID: ownerHex, Data: map[string]any{
					"appEphemeralPubKeyHash": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 20)),
					"walletEphemeralPubKey":  "", "encryptedPayload": "",
				}}}
			},
			want: "does not match",
		},
		"bad wallet pub": {
			mutate: func(s *oracleState, e *pendingEntry, p *btcec.PrivateKey) {
				s.documents = []oracle.Document{{ID: "d", OwnerID: ownerHex, Data: map[string]any{
					"appEphemeralPubKeyHash": base64.StdEncoding.EncodeToString(e.appEphHash[:]),
					"walletEphemeralPubKey":  base64.StdEncoding.EncodeToString([]byte("short")),
					"encryptedPayload":       "",
				}}}
			},
			want: "walletEphemeralPubKey",
		},
		"missing encrypted payload": {
			mutate: func(s *oracleState, e *pendingEntry, p *btcec.PrivateKey) {
				wp, err := btcec.NewPrivateKey()
				require.NoError(t, err)
				s.documents = []oracle.Document{{ID: "d", OwnerID: ownerHex, Data: map[string]any{
					"appEphemeralPubKeyHash": base64.StdEncoding.EncodeToString(e.appEphHash[:]),
					"walletEphemeralPubKey":  base64.StdEncoding.EncodeToString(wp.PubKey().SerializeCompressed()),
				}}}
			},
			want: "encryptedPayload",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
			f, _ := newTestFlow(t, state)
			id, entry := createRequest(t, f)
			slotPriv, err := btcec.NewPrivateKey()
			require.NoError(t, err)
			walletPriv, err := btcec.NewPrivateKey()
			require.NoError(t, err)
			tc.mutate(state, entry, slotPriv)
			_ = walletPriv
			_, err = f.Poll(testContext{}, id)
			assert.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestConnectPollCorruptedEnvelopeRejected(t *testing.T) {
	owner := ownerFixture()
	state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
	f, _ := newTestFlow(t, state)
	id, entry := createRequest(t, f)

	slotPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	walletPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	doc := buildApproval(t, entry, walletPriv, slotPriv, owner)

	// Flip a ciphertext byte: GCM auth must fail.
	enc, err := base64.StdEncoding.DecodeString(doc.Data["encryptedPayload"].(string))
	require.NoError(t, err)
	enc[len(enc)-1] ^= 0x01
	doc.Data["encryptedPayload"] = base64.StdEncoding.EncodeToString(enc)
	state.documents = []oracle.Document{doc}

	_, err = f.Poll(testContext{}, id)
	assert.ErrorIs(t, err, ErrDecryptFailed)
}

func TestConnectPollWrongResponderRejected(t *testing.T) {
	// A different wallet ephemeral key must not open the envelope: ECDH yields a
	// different shared secret and GCM authentication fails.
	owner := ownerFixture()
	state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
	f, _ := newTestFlow(t, state)
	id, entry := createRequest(t, f)

	slotPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	rightWallet, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	doc := buildApproval(t, entry, rightWallet, slotPriv, owner)

	wrongWallet, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	doc.Data["walletEphemeralPubKey"] = base64.StdEncoding.EncodeToString(wrongWallet.PubKey().SerializeCompressed())
	state.documents = []oracle.Document{doc}

	_, err = f.Poll(testContext{}, id)
	assert.ErrorIs(t, err, ErrDecryptFailed)
}

func TestConnectPollGrantedKeyNotVisibleStaysPending(t *testing.T) {
	owner := ownerFixture()
	state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
	f, _ := newTestFlow(t, state)
	id, entry := createRequest(t, f)

	slotPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	walletPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	state.documents = []oracle.Document{buildApproval(t, entry, walletPriv, slotPriv, owner)}
	ownerHex := hex.EncodeToString(owner[:])

	// Node lag: the responder exists but the granted key is not visible yet.
	state.keys[ownerHex] = oracle.KeysResult{IdentityID: ownerHex, Keys: []oracle.Key{}}

	// No keys registered yet (node lag): the flow must retry, not error.
	outcome, err := f.Poll(testContext{}, id)
	assert.NoError(t, err)
	assert.Empty(t, outcome)

	// Now register the key and budget: approval completes.
	state.keys[ownerHex] = oracle.KeysResult{IdentityID: ownerHex, Keys: []oracle.Key{grantedKey(slotPriv, "ECDSA_SECP256K1")}}
	state.budgets[7] = oracle.Budget{IdentityID: ownerHex, KeyID: 7, RemainingBudget: &budgetVal100}
	outcome, err = f.Poll(testContext{}, id)
	require.NoError(t, err)
	assert.Equal(t, OutcomeApproved, outcome)
}

var budgetVal100 = uint64(100)

func TestConnectPollPolicyViolations(t *testing.T) {
	owner := ownerFixture()
	ownerHex := hex.EncodeToString(owner[:])

	newReady := func(t *testing.T, mutate func(*oracle.Key)) (*ConnectFlow, string, *pendingEntry, *oracleState) {
		state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
		f, _ := newTestFlow(t, state)
		id, entry := createRequest(t, f)
		slotPriv, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		walletPriv, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		state.documents = []oracle.Document{buildApproval(t, entry, walletPriv, slotPriv, owner)}
		key := grantedKey(slotPriv, "ECDSA_SECP256K1")
		mutate(&key)
		state.keys[ownerHex] = oracle.KeysResult{IdentityID: ownerHex, Keys: []oracle.Key{key}}
		state.budgets[key.KeyID] = oracle.Budget{IdentityID: ownerHex, KeyID: key.KeyID, RemainingBudget: &budgetVal100}
		return f, id, entry, state
	}

	cases := map[string]struct {
		mutate func(*oracle.Key)
		want   string
	}{
		"disabled":  {func(k *oracle.Key) { now := uint64(time.Now().UnixMilli()); k.DisabledAt = &now }, "disabled"},
		"no expiry": {func(k *oracle.Key) { k.ExpiresAt = nil }, "no expiry"},
		"expiring soon": {func(k *oracle.Key) {
			soon := uint64(time.Now().Add(30 * time.Minute).UnixMilli())
			k.ExpiresAt = &soon
		}, "guard window"},
		"wrong purpose":  {func(k *oracle.Key) { k.Purpose = "MASTER" }, "purpose"},
		"wrong level":    {func(k *oracle.Key) { k.SecurityLevel = "CRITICAL" }, "level"},
		"no budget prop": {func(k *oracle.Key) { k.TotalBudget = nil }, "no budget"},
		"unbound":        {func(k *oracle.Key) { k.ContractBounds = json.RawMessage("null") }, "unbound"},
		"wrong bounds kind": {func(k *oracle.Key) {
			k.ContractBounds = json.RawMessage(`{"$type":"documentType","id":"` + testContractIDHex + `"}`)
		}, "bound to"},
		"wrong bounds contract": {func(k *oracle.Key) {
			k.ContractBounds = json.RawMessage(`{"$type":"singleContract","id":"` + strings.Repeat("c", 64) + `"}`)
		}, "different contract"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, id, _, _ := newReady(t, tc.mutate)
			_, err := f.Poll(testContext{}, id)
			assert.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestConnectPollBudgetProblems(t *testing.T) {
	owner := ownerFixture()
	ownerHex := hex.EncodeToString(owner[:])

	setup := func(t *testing.T, remaining *uint64, budgetStatus int) (*ConnectFlow, string) {
		state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}, budgetStatus: budgetStatus}
		f, _ := newTestFlow(t, state)
		id, entry := createRequest(t, f)
		slotPriv, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		walletPriv, err := btcec.NewPrivateKey()
		require.NoError(t, err)
		state.documents = []oracle.Document{buildApproval(t, entry, walletPriv, slotPriv, owner)}
		state.keys[ownerHex] = oracle.KeysResult{IdentityID: ownerHex, Keys: []oracle.Key{grantedKey(slotPriv, "ECDSA_SECP256K1")}}
		state.budgets[7] = oracle.Budget{IdentityID: ownerHex, KeyID: 7, RemainingBudget: remaining}
		return f, id
	}

	t.Run("unknown budget", func(t *testing.T) {
		f, id := setup(t, nil, 0)
		_, err := f.Poll(testContext{}, id)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "unknown")
	})
	t.Run("exhausted budget", func(t *testing.T) {
		zero := uint64(0)
		f, id := setup(t, &zero, 0)
		_, err := f.Poll(testContext{}, id)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "exhausted")
	})
	t.Run("budget unreachable", func(t *testing.T) {
		f, id := setup(t, &budgetVal100, http.StatusServiceUnavailable)
		_, err := f.Poll(testContext{}, id)
		assert.ErrorIs(t, err, oracle.ErrOracleUnreachable)
	})
}

func TestConnectPollDocumentsUnreachable(t *testing.T) {
	state := &oracleState{docStatus: http.StatusServiceUnavailable}
	f, _ := newTestFlow(t, state)
	id, _ := createRequest(t, f)
	_, err := f.Poll(testContext{}, id)
	assert.ErrorIs(t, err, oracle.ErrOracleUnreachable, "unreachable source must surface as an error, never completion")
}

// ---- completion and cleanup -----------------------------------------------

func TestConnectCompletionRequiresVerifiedState(t *testing.T) {
	f, _ := newTestFlow(t, &oracleState{})
	_, err := f.CompletionPayload(testContext{}, "unknown")
	assert.ErrorIs(t, err, ErrStateGone)
}

func TestConnectCleanupDiscardsState(t *testing.T) {
	f, _ := newTestFlow(t, &oracleState{})
	id, entry := createRequest(t, f)
	require.NotNil(t, entry)

	require.NoError(t, f.CleanupRequest(testContext{}, id))
	assert.Nil(t, f.store.get(id))
	_, err := f.Poll(testContext{}, id)
	assert.ErrorIs(t, err, ErrStateGone)
	_, err = f.CompletionPayload(testContext{}, id)
	assert.ErrorIs(t, err, ErrStateGone)
}

func TestConnectStoreBoundsAndSweep(t *testing.T) {
	s := newPendingStore()
	now := time.Now()

	// Expired entries past the grace are swept on the next access. Write them
	// directly: set() enforces the bound, which this case is not about.
	s.mu.Lock()
	for i := 0; i < maxPendingEntries+10; i++ {
		s.entries[string(rune(i))] = &pendingEntry{expiresAt: now.Add(-2 * time.Minute)}
	}
	s.mu.Unlock()
	assert.Nil(t, s.get("0"), "expired entries past the grace must be swept")

	// A live entry survives the sweep.
	require.NoError(t, s.set("live", &pendingEntry{expiresAt: now.Add(5 * time.Minute)}))
	assert.NotNil(t, s.get("live"))

	// Fill with live entries up to the bound; the next set fails closed.
	for i := 0; i < maxPendingEntries-1; i++ {
		require.NoError(t, s.set(string(rune(i)), &pendingEntry{expiresAt: now.Add(5 * time.Minute)}))
	}
	err := s.set("overflow", &pendingEntry{expiresAt: now.Add(5 * time.Minute)})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "full")
}

// ---- flow identity ---------------------------------------------------------

func TestConnectFlowIdentity(t *testing.T) {
	f, _ := newTestFlow(t, &oracleState{})
	assert.Equal(t, FlowTypeConnect, f.Type())
	assert.Equal(t, []string{OutcomeApproved}, f.TerminalOutcomes())
}

// ---- resolver mode (production wiring) ------------------------------------

type fakeResolver struct {
	cfg    Config
	client *oracle.Client
	err    error
	calls  int
}

func (r *fakeResolver) Resolve(core.Context) (Config, *oracle.Client, error) {
	r.calls++
	if r.err != nil {
		return Config{}, nil, r.err
	}
	return r.cfg, r.client, nil
}

func TestConnectRequiresResolver(t *testing.T) {
	assert.Panics(t, func() { NewConnectFlowWithResolver(nil) }, "a nil resolver must fail at construction")
}

func TestConnectRuntimeResolvesPerCall(t *testing.T) {
	owner := ownerFixture()
	state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
	client := newFakeOracle(t, state)
	res := &fakeResolver{cfg: testConfig(), client: client}
	f := NewConnectFlowWithResolver(res)

	id := "r-resolved"
	pres, _, err := f.Create(testContext{}, map[string]any{core.AuthOptRequestID: id})
	require.NoError(t, err)
	assert.NotEmpty(t, pres)
	assert.Greater(t, res.calls, 0, "resolver must supply configuration at call time")

	entry := f.store.get(id)
	require.NotNil(t, entry)

	slotPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	walletPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	ownerHex := hex.EncodeToString(owner[:])
	state.documents = []oracle.Document{buildApproval(t, entry, walletPriv, slotPriv, owner)}
	state.keys[ownerHex] = oracle.KeysResult{IdentityID: ownerHex, Keys: []oracle.Key{grantedKey(slotPriv, "ECDSA_SECP256K1")}}
	state.budgets[7] = oracle.Budget{IdentityID: ownerHex, KeyID: 7, RemainingBudget: &budgetVal100}

	outcome, err := f.Poll(testContext{}, id)
	require.NoError(t, err)
	assert.Equal(t, OutcomeApproved, outcome)
}

func TestConnectResolverFailureFailsClosed(t *testing.T) {
	state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
	client := newFakeOracle(t, state)
	res := &fakeResolver{cfg: testConfig(), client: client}
	f := NewConnectFlowWithResolver(res)

	id := "r-flaky"
	_, _, err := f.Create(testContext{}, map[string]any{core.AuthOptRequestID: id})
	require.NoError(t, err)

	// A config change during the poll window that breaks the flow fails closed.
	res.err = ErrInvalidConfig
	_, err = f.Poll(testContext{}, id)
	assert.ErrorIs(t, err, ErrInvalidConfig)

	// Unknown requests are refused before configuration even matters.
	_, err = f.Poll(testContext{}, "no-such-request")
	assert.ErrorIs(t, err, ErrStateGone)
}

// TestConnectFlowEndToEnd drives the flow from the wire outward: it parses the
// carrier URI Create produces exactly the way an app would, then plays the
// wallet side using only what the wire bytes disclose. This proves the request
// encoding is self-describing and that the full response path — query, ECDH,
// GCM decryption, on-chain key classification, policy — completes against it.
func TestConnectFlowEndToEnd(t *testing.T) {
	owner := ownerFixture()
	state := &oracleState{keys: map[string]oracle.KeysResult{}, budgets: map[uint32]oracle.Budget{}}
	f, _ := newTestFlow(t, state)

	id := "e2e-" + t.Name()
	pres, expiresAt, err := f.Create(testContext{}, map[string]any{core.AuthOptRequestID: id})
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now().Add(f.cfg.RequestTTL), expiresAt, time.Minute)

	// Parse the carrier the way an app parses it.
	var p presentation
	require.NoError(t, json.Unmarshal(pres, &p))
	u, err := url.Parse(p.URI)
	require.NoError(t, err)
	assert.Equal(t, "dashpay", u.Scheme)
	assert.Equal(t, "connect", u.Host)
	assert.Equal(t, "2", u.Query().Get("v"))
	assert.Equal(t, "t", u.Query().Get("n"), "testnet network code")
	body, err := base64.RawURLEncoding.DecodeString(u.Query().Get("r"))
	require.NoError(t, err)

	// Fixed layout: 0x02 ‖ appEphPub(33) ‖ appId(32) ‖ labelLen(1) ‖ label ‖ TLV*
	assert.Equal(t, byte(0x02), body[0])
	var appEphPub [33]byte
	copy(appEphPub[:], body[1:34])
	wireAppID := body[34:66]
	labelLen := int(body[66])
	label := string(body[67 : 67+labelLen])

	appID, err := hex.DecodeString(testAppIDHex)
	require.NoError(t, err)
	assert.Equal(t, appID, wireAppID, "wire appId must match the configured app id")
	assert.Equal(t, f.cfg.AppLabel, label)

	// The ephemeral key hash derived from the wire must equal what the flow
	// stored — the polling index is wire-consistent.
	appEphHash := Hash160(appEphPub[:])
	entry := f.store.get(id)
	require.NotNil(t, entry)
	assert.Equal(t, appEphHash, entry.appEphHash)

	// TLV walk: the auth binding must carry the configured contract, and the
	// wire must carry a deterministic CONNECTION_ID (anti-accumulation).
	var binding, connID []byte
	for i := 67 + labelLen; i < len(body); {
		require.Less(t, i+1, len(body), "truncated TLV header")
		tlvType, l := body[i], int(body[i+1])
		require.LessOrEqual(t, i+2+l, len(body), "truncated TLV value")
		switch tlvType {
		case 0x02: // AUTH_BINDING
			binding = body[i+2 : i+2+l]
		case 0x03: // CONNECTION_ID
			connID = body[i+2 : i+2+l]
		}
		i += 2 + l
	}
	require.NotNil(t, binding, "wire must carry an AUTH_BINDING TLV")
	contract, err := hex.DecodeString(testContractIDHex)
	require.NoError(t, err)
	assert.True(t, bytes.Contains(binding, contract), "auth binding must name the configured contract")
	require.Len(t, connID, 16, "wire must carry a 16-byte CONNECTION_ID")
	assert.Equal(t, connectionID(f.cfg.AppIDHex, f.cfg.Network), connID)

	// Play the wallet side from wire-derived material only.
	slotPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	walletPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	doc := buildApproval(t, &pendingEntry{appEphPub: appEphPub[:], appEphHash: appEphHash}, walletPriv, slotPriv, owner)
	state.documents = []oracle.Document{doc}
	ownerHex := hex.EncodeToString(owner[:])
	state.keys[ownerHex] = oracle.KeysResult{IdentityID: ownerHex, Keys: []oracle.Key{grantedKey(slotPriv, "ECDSA_SECP256K1")}}
	state.budgets[7] = oracle.Budget{IdentityID: ownerHex, KeyID: 7, RemainingBudget: func() *uint64 { v := uint64(100); return &v }()}

	outcome, err := f.Poll(testContext{}, id)
	require.NoError(t, err)
	assert.Equal(t, OutcomeApproved, outcome)

	payload, err := f.CompletionPayload(testContext{}, id)
	require.NoError(t, err)
	var got connectPayload
	require.NoError(t, json.Unmarshal(payload, &got))
	assert.Equal(t, "dash", got.Type)
	assert.Equal(t, base58.Encode(owner[:]), got.Key)
	assert.Equal(t, keyMetadata{Network: "testnet", KeyID: 7, App: "pinner"}, got.Metadata)
}

// TestConnectConnectionIDDeterministic pins the anti-accumulation behavior:
// every request for one app+network carries the same CONNECTION_ID so wallets
// may supersede a user's previous grant instead of piling up session keys on
// every sign-in (DIP: without a CONNECTION_ID a wallet SHOULD NOT disable).
func TestConnectConnectionIDDeterministic(t *testing.T) {
	a := connectionID(testAppIDHex, "testnet")
	b := connectionID(testAppIDHex, "testnet")
	assert.Equal(t, a, b, "derivation must be stable across instances and restarts")

	c := connectionID(testAppIDHex, "mainnet")
	assert.NotEqual(t, a, c, "networks must not share a connection id")

	d := connectionID(strings.Repeat("c", 64), "testnet")
	assert.NotEqual(t, a, d, "apps must not share a connection id")
}
