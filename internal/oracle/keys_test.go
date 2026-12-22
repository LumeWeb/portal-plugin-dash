package oracle

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestListKeysHappyPath(t *testing.T) {
	var gotPath, gotQuery string
	srv, calls := fakeSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		writeJSON(w, 200, KeysResult{
			IdentityID: "0000009b8efaa669e4ba16dee312999adc0485c6778b36a3100969882a5311e2",
			Keys: []Key{
				{KeyID: 0, Purpose: "MASTER", SecurityLevel: "MASTER", KeyType: "ECDSA_SECP256K1", PublicKey: "aa"},
				{KeyID: 1, Purpose: "AUTHENTICATION", SecurityLevel: "HIGH", KeyType: "ECDSA_HASH160", DisabledAt: ptrU64(1700000000000), PublicKey: "bbccdd"},
			},
		})
	})
	defer srv.Close()

	client, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := client.ListKeys(context.Background(), "testnet", "0000009b8efaa669e4ba16dee312999adc0485c6778b36a3100969882a5311e2")
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 upstream call, got %d", calls.Load())
	}
	if gotPath != "/v1/identities/0000009b8efaa669e4ba16dee312999adc0485c6778b36a3100969882a5311e2/keys" {
		t.Errorf("path: %q", gotPath)
	}
	if gotQuery != "network=testnet" {
		t.Errorf("query: %q", gotQuery)
	}
	if len(res.Keys) != 2 {
		t.Fatalf("want 2 keys, got %d", len(res.Keys))
	}
	if res.Keys[0].KeyID != 0 || res.Keys[1].KeyID != 1 {
		t.Errorf("order not preserved: %+v", res.Keys)
	}
	if res.Keys[1].DisabledAt == nil || *res.Keys[1].DisabledAt != 1700000000000 {
		t.Errorf("disabled flag lost: %+v", res.Keys[1])
	}
}

func TestListKeysMissingIdentity(t *testing.T) {
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 404, map[string]any{
			"error": map[string]any{"code": "not_found", "message": "identity"},
		})
	})
	defer srv.Close()

	client, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := client.ListKeys(context.Background(), "testnet", "abc"); !errors.Is(err, ErrIdentityNotFound) {
		t.Fatalf("want ErrIdentityNotFound, got %v", err)
	}
}

func ptrU64(v uint64) *uint64 { return &v }
