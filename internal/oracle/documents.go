package oracle

// documents.go adds the contract-documents read surface: GET
// /v1/contracts/{contract_id}/documents with equality filters. It is the
// discovery mechanism for App Connect loginKeyResponse documents (the app
// polls by hash160 of its ephemeral public key), but it is generic — any
// deployed contract and document type can be queried.
//
// Contract semantics (frozen on the verifier side):
//   - Empty result is a 200 with an empty documents array: proved absence,
//     never a 404.
//   - byteArray properties serialize as base64 strings inside `data`;
//     equality filters on them must use the {"$base64": "..."} wrapper.
//   - Malformed filters / out-of-range limit are rejected upstream with
//     invalid_request (400), which maps to ErrInvalidRequest here.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
)

const (
	defaultDocumentsLimit = 20
	maxDocumentsLimit     = 100
)

// DocumentsResult is one QueryDocuments response.
type DocumentsResult struct {
	ContractID   string     `json:"contract_id"`
	DocumentType string     `json:"document_type"`
	Documents    []Document `json:"documents"`
	// Truncated reports that the limit cut the result set; callers that need
	// completeness must page or raise the limit (max 100).
	Truncated bool `json:"truncated"`
}

// Document is one matched document. Data holds the document's properties as
// the oracle serializes them: text fields arrive as strings, byteArray fields
// as base64 strings. Callers decode per the document schema they requested.
type Document struct {
	ID      string         `json:"id"`
	OwnerID string         `json:"owner_id"` // lowercase hex identity id
	Data    map[string]any `json:"data"`
}

// DocumentsQuery parameters for QueryDocuments.
//
// Filter is an equality-match map over the document's properties; values are
// JSON scalars, and byteArray values must be wrapped with ByteArrayFilter.
// Limit defaults to 20 when zero and must otherwise be 1..=100.
type DocumentsQuery struct {
	ContractID   string
	DocumentType string
	Filter       map[string]any
	Limit        int
	Network      string
}

// ByteArrayFilter wraps a standard-base64 value for equality matching on
// byteArray document properties.
func ByteArrayFilter(b64 string) map[string]any {
	return map[string]any{"$base64": b64}
}

// QueryDocuments fetches documents of one type from one contract, newest by
// deterministic owner-id ordering (the oracle's stable order). An empty
// result is a successful proved absence, not an error.
func (c *Client) QueryDocuments(ctx context.Context, q DocumentsQuery) (DocumentsResult, error) {
	var out DocumentsResult
	if q.ContractID == "" || q.DocumentType == "" {
		return out, fmt.Errorf("%w: contract id and document type are required", ErrInvalidRequest)
	}
	limit := q.Limit
	if limit == 0 {
		limit = defaultDocumentsLimit
	}
	if limit < 1 || limit > maxDocumentsLimit {
		return out, fmt.Errorf("%w: limit must be 1..=%d", ErrInvalidRequest, maxDocumentsLimit)
	}

	params := url.Values{}
	params.Set("document_type", q.DocumentType)
	params.Set("limit", strconv.Itoa(limit))
	if len(q.Filter) > 0 {
		fb, err := json.Marshal(q.Filter)
		if err != nil {
			return out, fmt.Errorf("%w: encoding filter: %v", ErrInvalidRequest, err)
		}
		params.Set("filter", string(fb))
	}

	path := "/v1/contracts/" + url.PathEscape(q.ContractID) + "/documents?" + params.Encode()
	err := c.doGET(ctx, "documents", path, q.Network, ErrBadResponse, &out)
	return out, err
}
