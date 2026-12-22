package oracle

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSidecar builds a test server recording request counts per path.
func fakeSidecar(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func TestNewRejectsInvalidBaseURL(t *testing.T) {
	_, err := New("")
	require.Error(t, err)
	_, err = New("not-a-url")
	require.Error(t, err)
	_, err = New("ftp://host")
	require.Error(t, err)
}

func TestNewTrimsTrailingSlashFromBaseURL(t *testing.T) {
	// A bare trailing slash is legal in config; concatenation must not yield
	// "//v1/...".
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/identities/x", r.URL.Path)
		writeJSON(w, 200, Identity{IdentityID: "x", Revision: 1})
	})

	c, err := New(srv.URL + "/")
	require.NoError(t, err)

	_, err = c.GetIdentity(context.Background(), "testnet", "x")
	require.NoError(t, err)
}

func TestGetIdentityHappyPath(t *testing.T) {
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/identities/abc123", r.URL.Path)
		assert.Equal(t, "testnet", r.URL.Query().Get("network"))
		writeJSON(w, 200, Identity{IdentityID: "abc123", Revision: 7})
	})

	c, err := New(srv.URL)
	require.NoError(t, err)

	id, err := c.GetIdentity(context.Background(), "testnet", "abc123")
	require.NoError(t, err)
	assert.Equal(t, uint64(7), id.Revision)
}

func TestNoCachingEveryCallHitsTheSidecar(t *testing.T) {
	// Plugin-side rule: never cache identity/key state. Two calls must mean
	// two HTTP requests.
	srv, hits := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, Identity{IdentityID: "abc", Revision: 1})
	})

	c, err := New(srv.URL)
	require.NoError(t, err)

	for i := 0; i < 3; i++ {
		_, err := c.GetIdentity(context.Background(), "testnet", "abc")
		require.NoError(t, err)
	}
	assert.EqualValues(t, 3, hits.Load(), "each call must perform a fresh request (no caching)")
}

func TestKeyAndBudgetAndNamePaths(t *testing.T) {
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/identities/id1/keys/5":
			writeJSON(w, 200, Key{KeyID: 5, Purpose: "AUTHENTICATION", SecurityLevel: "HIGH", KeyType: "ECDSA_SECP256K1"})
		case r.URL.Path == "/v1/identities/id1/keys/5/budget":
			writeJSON(w, 200, Budget{IdentityID: "id1", KeyID: 5})
		case r.URL.Path == "/v1/names/alice.dash":
			writeJSON(w, 200, Name{Name: "alice.dash", OwnerIdentityID: "id1"})
		default:
			writeJSON(w, 404, map[string]any{"error": map[string]string{"code": CodeNotFound}})
		}
	})

	c, err := New(srv.URL)
	require.NoError(t, err)
	ctx := context.Background()

	key, err := c.GetKey(ctx, "testnet", "id1", 5)
	require.NoError(t, err)
	assert.Equal(t, "AUTHENTICATION", key.Purpose)

	budget, err := c.GetBudget(ctx, "testnet", "id1", 5)
	require.NoError(t, err)
	assert.Nil(t, budget.RemainingBudget, "null remaining_budget decodes to nil pointer")

	name, err := c.GetName(ctx, "testnet", "alice.dash")
	require.NoError(t, err)
	assert.Equal(t, "id1", name.OwnerIdentityID)
}

func TestNotFoundMapsToDomainErrors(t *testing.T) {
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 404, map[string]any{"error": map[string]string{"code": CodeNotFound, "message": "identity"}})
	})
	c, err := New(srv.URL)
	require.NoError(t, err)

	_, err = c.GetIdentity(context.Background(), "", "missing")
	assert.ErrorIs(t, err, ErrIdentityNotFound)

	_, err = c.GetKey(context.Background(), "", "missing", 1)
	assert.ErrorIs(t, err, ErrKeyNotFound)

	_, err = c.GetName(context.Background(), "", "missing.dash")
	assert.ErrorIs(t, err, ErrNameNotFound)
}

func TestProofFailedMaps422(t *testing.T) {
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 422, map[string]any{"error": map[string]string{"code": CodeProofFailed}})
	})
	c, err := New(srv.URL)
	require.NoError(t, err)

	_, err = c.GetIdentity(context.Background(), "", "x")
	assert.ErrorIs(t, err, ErrProofFailed)
}

// TestMalformed422MapsToBadResponse keeps malformed error envelopes out of the
// proof-verdict class: an empty or unknown code is a bad response, not a verdict.
func TestMalformed422MapsToBadResponse(t *testing.T) {
	for name, body := range map[string]map[string]any{
		"empty code":   {"error": map[string]string{"code": ""}},
		"unknown code": {"error": map[string]string{"code": "something_else"}},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, 422, body)
			})
			c, err := New(srv.URL)
			require.NoError(t, err)

			_, err = c.GetIdentity(context.Background(), "", "x")
			assert.ErrorIs(t, err, ErrBadResponse)
			assert.NotErrorIs(t, err, ErrProofFailed)
		})
	}
}

func TestInvalidRequestMaps400(t *testing.T) {
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 400, map[string]any{"error": map[string]string{"code": CodeInvalidNetwork}})
	})
	c, err := New(srv.URL)
	require.NoError(t, err)

	_, err = c.GetIdentity(context.Background(), "dogecoin", "x")
	assert.ErrorIs(t, err, ErrInvalidRequest)
}

func TestRetryExhaustionThenUnreachable(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeJSON(w, 503, map[string]any{"error": map[string]string{"code": CodeUnreachable}})
	}))
	t.Cleanup(srv.Close)

	c, err := New(srv.URL, WithRetries(2), WithRetryDelay(time.Millisecond), WithBreaker(100, time.Minute))
	require.NoError(t, err)

	_, err = c.GetIdentity(context.Background(), "", "x")
	assert.ErrorIs(t, err, ErrOracleUnreachable)
	assert.EqualValues(t, 3, hits.Load(), "initial attempt + 2 bounded retries")
}

func TestTimeoutMapsToUnreachable(t *testing.T) {
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(200 * time.Millisecond)
		writeJSON(w, 200, Identity{})
	})
	c, err := New(srv.URL,
		WithHTTPClient(&http.Client{Timeout: 50 * time.Millisecond}),
		WithRetries(0),
		WithBreaker(100, time.Minute))
	require.NoError(t, err)

	_, err = c.GetIdentity(context.Background(), "", "x")
	assert.ErrorIs(t, err, ErrOracleUnreachable)
}

func TestCircuitOpensAfterTripsAndFailsFast(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeJSON(w, 503, map[string]any{"error": map[string]string{"code": CodeUnreachable}})
	}))
	t.Cleanup(srv.Close)

	// threshold=2 with 1 retry: one logical call produces exactly 2 failures → trips.
	c, err := New(srv.URL, WithRetries(1), WithRetryDelay(time.Millisecond), WithBreaker(2, time.Hour))
	require.NoError(t, err)

	_, err = c.GetIdentity(context.Background(), "", "x")
	assert.ErrorIs(t, err, ErrOracleUnreachable)
	require.True(t, c.BreakerOpen())
	hitsAfterFirst := hits.Load()

	// Breaker open: immediate refusal without touching the fake.
	start := time.Now()
	_, err = c.GetIdentity(context.Background(), "", "x")
	assert.ErrorIs(t, err, ErrOracleUnreachable)
	assert.ErrorIs(t, err, ErrCircuitOpen)
	assert.Less(t, time.Since(start), 100*time.Millisecond, "open breaker must fail fast")
	assert.EqualValues(t, hitsAfterFirst, hits.Load(), "no HTTP requests while breaker is open")
}

func TestBadResponseOnGarbage200(t *testing.T) {
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("not json"))
	})
	c, err := New(srv.URL)
	require.NoError(t, err)

	_, err = c.GetIdentity(context.Background(), "", "x")
	assert.ErrorIs(t, err, ErrBadResponse)
}

func TestVerdictFailuresDoNotTripBreaker(t *testing.T) {
	// A 422 is a verdict, not an outage: the breaker must stay closed.
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 422, map[string]any{"error": map[string]string{"code": CodeProofFailed}})
	})
	c, err := New(srv.URL, WithBreaker(1, time.Hour)) // trips on the first unreachable failure
	require.NoError(t, err)

	_, err = c.GetIdentity(context.Background(), "", "x")
	assert.ErrorIs(t, err, ErrProofFailed)
	assert.False(t, c.BreakerOpen())
}
