package oracle

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestQueryDocumentsHappyPath(t *testing.T) {
	var gotQuery url.Values
	srv, calls := fakeSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query()
		writeJSON(w, 200, DocumentsResult{
			ContractID:   "f6acbdb7ac9026b3fa87a931e5eb143910516342f36a32107a5f34b678c57dcd",
			DocumentType: "loginKeyResponse",
			Documents: []Document{
				{
					ID:      "doc-1",
					OwnerID: "0000009b8efaa669e4ba16dee312999adc0485c6778b36a3100969882a5311e2",
					Data: map[string]any{
						"appEphemeralPubKeyHash": base64.StdEncoding.EncodeToString([]byte("hash160!")),
						"walletEphemeralPubKey":  base64.StdEncoding.EncodeToString([]byte("walletepheeeeemphemeralpubkey333333333333")),
						"encryptedPayload":       base64.StdEncoding.EncodeToString([]byte("envelope-bytes")),
					},
				},
			},
			Truncated: false,
		})
	})
	defer srv.Close()

	client, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := client.QueryDocuments(context.Background(), DocumentsQuery{
		ContractID:   "f6acbdb7ac9026b3fa87a931e5eb143910516342f36a32107a5f34b678c57dcd",
		DocumentType: "loginKeyResponse",
		Filter: map[string]any{
			"appEphemeralPubKeyHash": ByteArrayFilter(base64.StdEncoding.EncodeToString([]byte("hash160!"))),
		},
		Limit:   5,
		Network: "testnet",
	})
	if err != nil {
		t.Fatalf("QueryDocuments: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 upstream call, got %d", calls.Load())
	}
	if len(res.Documents) != 1 {
		t.Fatalf("want 1 document, got %d", len(res.Documents))
	}
	doc := res.Documents[0]
	if doc.OwnerID != "0000009b8efaa669e4ba16dee312999adc0485c6778b36a3100969882a5311e2" {
		t.Errorf("owner id: %q", doc.OwnerID)
	}
	if _, ok := doc.Data["encryptedPayload"].(string); !ok {
		t.Errorf("encryptedPayload not a string: %T", doc.Data["encryptedPayload"])
	}

	// Query wiring: document_type, limit, filter (with $base64 wrapper), network.
	if gotQuery.Get("document_type") != "loginKeyResponse" {
		t.Errorf("document_type: %q", gotQuery.Get("document_type"))
	}
	if gotQuery.Get("limit") != "5" {
		t.Errorf("limit: %q", gotQuery.Get("limit"))
	}
	filter := gotQuery.Get("filter")
	if !strings.Contains(filter, "$base64") || !strings.Contains(filter, "appEphemeralPubKeyHash") {
		t.Errorf("filter: %q", filter)
	}
	if gotQuery.Get("network") != "testnet" {
		t.Errorf("network: %q", gotQuery.Get("network"))
	}
	// network must be appended after the path's own query string with &,
	// not clobber it; exactly four params expected.
	if len(gotQuery) != 4 {
		t.Errorf("query params: %v", gotQuery)
	}
}

func TestQueryDocumentsDefaultLimit(t *testing.T) {
	var limitParam string
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		limitParam = r.URL.Query().Get("limit")
		writeJSON(w, 200, DocumentsResult{DocumentType: "loginKeyResponse"})
	})
	defer srv.Close()

	client, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := client.QueryDocuments(context.Background(), DocumentsQuery{
		ContractID:   "abc",
		DocumentType: "loginKeyResponse",
	}); err != nil {
		t.Fatalf("QueryDocuments: %v", err)
	}
	if limitParam != "20" {
		t.Errorf("default limit: %q", limitParam)
	}
}

func TestQueryDocumentsProvedAbsence(t *testing.T) {
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, DocumentsResult{
			ContractID:   "abc",
			DocumentType: "loginKeyResponse",
			Documents:    []Document{},
			Truncated:    false,
		})
	})
	defer srv.Close()

	client, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := client.QueryDocuments(context.Background(), DocumentsQuery{
		ContractID:   "abc",
		DocumentType: "loginKeyResponse",
	})
	if err != nil {
		t.Fatalf("proved absence must succeed: %v", err)
	}
	if len(res.Documents) != 0 {
		t.Errorf("want empty, got %d", len(res.Documents))
	}
}

func TestQueryDocumentsRejectsBadInputLocally(t *testing.T) {
	srv, calls := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, DocumentsResult{})
	})
	defer srv.Close()

	client, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	cases := []struct {
		name string
		q    DocumentsQuery
	}{
		{"no contract id", DocumentsQuery{DocumentType: "loginKeyResponse"}},
		{"no document type", DocumentsQuery{ContractID: "abc"}},
		{"limit too high", DocumentsQuery{ContractID: "abc", DocumentType: "t", Limit: 101}},
		{"negative limit", DocumentsQuery{ContractID: "abc", DocumentType: "t", Limit: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := client.QueryDocuments(context.Background(), tc.q); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("want ErrInvalidRequest, got %v", err)
			}
		})
	}
	if calls.Load() != 0 {
		t.Errorf("invalid input must not reach upstream, got %d calls", calls.Load())
	}
}

func TestQueryDocumentsInvalidFilterMaps400(t *testing.T) {
	srv, _ := fakeSidecar(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 400, map[string]any{
			"error": map[string]any{"code": "invalid_request", "message": "bad filter"},
		})
	})
	defer srv.Close()

	client, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := client.QueryDocuments(context.Background(), DocumentsQuery{
		ContractID:   "abc",
		DocumentType: "loginKeyResponse",
		Filter:       map[string]any{"x": "y"},
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("want ErrInvalidRequest, got %v", err)
	}
}
