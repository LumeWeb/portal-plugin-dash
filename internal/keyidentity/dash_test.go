package keyidentity

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcutil/base58"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lumeweb.com/portal-plugin-dash/internal/config"
	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
	"go.lumeweb.com/portal/core"
	corekeyidentity "go.lumeweb.com/portal/core/keyidentity"
)

// testIdentity builds a valid base58 32-byte identity id from a pattern.
func testIdentity(t *testing.T, seed byte) string {
	t.Helper()
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base58.Encode(b)
}

// newTestHandler builds a handler wired to a fake runtime so unit tests
// exercise the full pipeline without portal's config manager or a live oracle.
func newTestHandler(t *testing.T, oracleURL string) *Handler {
	t.Helper()
	cfg := &config.Config{OracleURL: oracleURL, Networks: "testnet"}
	resolved, err := cfg.Resolve()
	require.NoError(t, err)
	client, err := oracle.New(oracleURL)
	require.NoError(t, err)
	rt := &runtime{resolved: resolved, client: client}

	h := New(corekeyidentity.DomainResolverFunc(func(_ core.Context) string { return "pinner.xyz" }))
	h.resolveFunc = func(_ core.Context) (*runtime, error) { return rt, nil }
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func testHandler(t *testing.T) *Handler {
	t.Helper()
	return newTestHandler(t, "http://dash-oracle.internal:8080")
}

func TestNormalizeKey(t *testing.T) {
	h := testHandler(t)

	valid := testIdentity(t, 0x2a)
	got, err := h.NormalizeKey(valid)
	require.NoError(t, err)
	assert.Equal(t, valid, got)

	// Whitespace is trimmed, not rejected.
	got, err = h.NormalizeKey("  " + valid + " ")
	require.NoError(t, err)
	assert.Equal(t, valid, got)

	for _, bad := range []string{
		"",
		"   ",
		"0xdeadbeef",                   // hex-style keys are not Dash identities
		"0OIl",                         // characters outside the base58 alphabet
		base58.Encode([]byte{1, 2, 3}), // 3 bytes, not 32
		strings.Repeat("1", 44),        // wrong length
	} {
		_, err := h.NormalizeKey(bad)
		assert.Error(t, err, "must reject %q", bad)
	}
}

func TestBase58RoundTrip(t *testing.T) {
	id := testIdentity(t, 0x11)
	decoded := base58.Decode(id)
	require.Len(t, decoded, 32)
	assert.Equal(t, id, base58.Encode(decoded))
}

// TestAnonEmailComposition documents how the dash key composes with the
// dashboard's anon provisioning: AnonEmail(normalizedKey) must be
// deterministic so concurrent/retried verifies derive the same email and the
// race-recovery path (ErrKeyEmailAlreadyExists → KeyIdentityExists → fallback
// login) works. NOTE: core.AnonEmail lowercases the key — harmless for hex
// (ETH) but base58 is case-sensitive; a case-collision between two distinct
// dash identities fails closed (the loser gets a clean error, never a link to
// the wrong account) because NormalizeKey preserves case. Upstream fix would
// be core-side (preserve case or hash), not plugin-side.
func TestAnonEmailComposition(t *testing.T) {
	h := testHandler(t)
	id := testIdentity(t, 0x21)

	first, err := h.NormalizeKey(id)
	require.NoError(t, err)
	second, err := h.NormalizeKey(" " + id + " ")
	require.NoError(t, err)
	assert.Equal(t, first, second, "normalized key must be deterministic")

	email1 := core.AnonEmail(first)
	email2 := core.AnonEmail(second)
	assert.Equal(t, email1, email2, "anon email derivation must be stable across retries")
	assert.True(t, core.IsAnonEmail(email1), "derived email must match the reserved anon format")
}

func TestValidateMetadata(t *testing.T) {
	h := testHandler(t)

	valid := json.RawMessage(`{"network":"testnet","key_id":5,"app":"pinner"}`)
	out, err := h.ValidateMetadata(valid)
	require.NoError(t, err)
	assert.JSONEq(t, `{"network":"testnet","key_id":5,"app":"pinner"}`, string(out))

	// siwd app (no bounds) is known.
	out, err = h.ValidateMetadata(json.RawMessage(`{"network":"testnet","key_id":1,"app":"siwd"}`))
	require.NoError(t, err)
	assert.Contains(t, string(out), `"siwd"`)

	for name, md := range map[string]json.RawMessage{
		"empty":           nil,
		"missing network": json.RawMessage(`{"key_id":5}`),
		"blank network":   json.RawMessage(`{"network":"  ","key_id":5}`),
		"missing key_id":  json.RawMessage(`{"network":"testnet"}`),
		"zero key_id":     json.RawMessage(`{"network":"testnet","key_id":0}`),
		"unknown app":     json.RawMessage(`{"network":"testnet","key_id":5,"app":"bogus"}`),
		"malformed json":  json.RawMessage(`{`),
	} {
		_, err := h.ValidateMetadata(md)
		assert.Error(t, err, "must reject %s", name)
	}
}

func TestIssueChallenge(t *testing.T) {
	h := testHandler(t)
	id := testIdentity(t, 0x33)
	md := json.RawMessage(`{"network":"testnet","key_id":5,"app":"pinner"}`)

	raw, err := h.IssueChallenge(nil, id, md)
	require.NoError(t, err)

	var resp struct {
		Nonce   string `json:"nonce"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(raw, &resp))
	assert.Len(t, resp.Nonce, 32, "nonce is 16 bytes hex")

	// §6.1 canonical message: domain-bound, identity/key/network/nonce/expiry.
	assert.True(t, strings.HasPrefix(resp.Message, "pinner.xyz wants you to sign in with your Dash identity."), resp.Message)
	for _, field := range []string{
		"Domain: pinner.xyz",
		"Identity: " + id,
		"Key: 5",
		"Network: testnet",
		"Nonce: " + resp.Nonce,
		"Issued At:",
		"Expiration Time:",
	} {
		assert.Contains(t, resp.Message, field)
	}

	// The challenge is stored once and is single-use.
	entry, found, err := h.store.Take(context.Background(), resp.Nonce)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "pinner.xyz", entry.Domain)
	assert.Equal(t, id, entry.IdentityID)
	assert.EqualValues(t, 5, entry.KeyID)
	assert.Equal(t, "testnet", entry.Network)

	// Replay: Take again finds nothing.
	_, found, err = h.store.Take(context.Background(), resp.Nonce)
	require.NoError(t, err)
	assert.False(t, found, "challenge must be single-use")
}

func TestIssueChallengeRejectsBadInput(t *testing.T) {
	h := testHandler(t)
	md := json.RawMessage(`{"network":"testnet","key_id":5}`)

	_, err := h.IssueChallenge(nil, "not-a-valid-id", md)
	assert.Error(t, err)

	_, err = h.IssueChallenge(nil, testIdentity(t, 1), json.RawMessage(`{"network":"mainnet","key_id":5}`))
	assert.Error(t, err, "off-allowlist network must fail closed")
}

func TestClosedHandlerRefuses(t *testing.T) {
	h := testHandler(t)
	require.NoError(t, h.Close())

	_, err := h.IssueChallenge(nil, testIdentity(t, 1), json.RawMessage(`{"network":"testnet","key_id":5}`))
	assert.Error(t, err)
	assert.Error(t, h.VerifyProof(nil, "", nil, nil), "VerifyProof fails closed after Close")
}

func TestStoreSingleUseAndExpiry(t *testing.T) {
	store := NewMemoryDashChallengeStore()
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()

	live := ChallengeEntry{Domain: "pinner.xyz", IdentityID: "id1", KeyID: 1, Network: "testnet",
		IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	require.NoError(t, store.Set(ctx, "nonce-a", live, time.Hour))

	got, found, err := store.Take(ctx, "nonce-a")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "id1", got.IdentityID)

	_, found, err = store.Take(ctx, "nonce-a")
	require.NoError(t, err)
	assert.False(t, found)

	expired := ChallengeEntry{Domain: "pinner.xyz", IdentityID: "id2", KeyID: 2, Network: "testnet",
		IssuedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(-time.Minute)}
	require.NoError(t, store.Set(ctx, "nonce-b", expired, time.Hour))
	_, found, err = store.Take(ctx, "nonce-b")
	require.NoError(t, err)
	assert.False(t, found, "expired challenges must not verify")
}

// TestStoreEvictsOldestAtCapacity proves a flood of issuances degrades
// in-flight logins instead of denying every login: at capacity the oldest
// live entry is evicted to make room, and Take still only returns present,
// unexpired nonces.
func TestStoreEvictsOldestAtCapacity(t *testing.T) {
	store := NewMemoryDashChallengeStore()
	store.maxEntries = 3 // test-only override; production uses defaultMaxChallengeEntries
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()

	base := time.Now()
	future := base.Add(time.Hour)
	for i := 0; i < 3; i++ {
		require.NoError(t, store.Set(ctx, string(rune('a'+i)), ChallengeEntry{
			IdentityID: string(rune('a' + i)),
			IssuedAt:   base.Add(time.Duration(i) * time.Second),
			ExpiresAt:  future,
		}, time.Hour))
	}

	require.NoError(t, store.Set(ctx, "d", ChallengeEntry{
		IdentityID: "d", IssuedAt: base.Add(3 * time.Second), ExpiresAt: future,
	}, time.Hour), "capacity must evict the oldest entry, not refuse the write")

	_, found, err := store.Take(ctx, "a")
	require.NoError(t, err)
	assert.False(t, found, "oldest entry must be evicted at capacity")
	for _, nonce := range []string{"b", "c", "d"} {
		_, found, err = store.Take(ctx, nonce)
		require.NoError(t, err)
		assert.True(t, found, "newer entries survive eviction (%q)", nonce)
	}
}
