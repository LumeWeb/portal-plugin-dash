package authflow

import (
	"bytes"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

// TestEncodeRequestMatchesVector pins the codec byte-for-byte against the DIP
// request vector: two AUTH_BINDINGs (contractGroup CRITICAL + documentType
// profile HIGH), a CONNECTION_ID, an ENC_BINDING, CREATED_AT, label "Yappr".
func TestEncodeRequestMatchesVector(t *testing.T) {
	v := loadVectors(t)

	_, appPub := btcec.PrivKeyFromBytes(mustHex(t, v.Inputs.AppEphemeralPrivateKey))
	if got := appPub.SerializeCompressed(); !bytes.Equal(got, mustHex(t, v.Request.AppEphemeralPubKey)) {
		t.Fatalf("derived app ephemeral pub %x != vector %s", got, v.Request.AppEphemeralPubKey)
	}

	params := RequestParams{
		AppEphPub:    appPub.SerializeCompressed(),
		AppID:        mustBase58(t, v.Inputs.AppID),
		Label:        "Yappr",
		ConnectionID: mustHex(t, v.Inputs.ConnectionID),
		EncBindings: []EncBinding{{
			ContractID: mustBase58(t, v.Inputs.AppID),
			Purpose:    PurposeEncryption,
		}},
		CreatedAtMs: uint64(v.Inputs.CreatedAt),
		Bindings: []AuthBinding{
			{
				Kind:          KindContractGroup,
				SecurityLevel: LevelCritical,
				ContractID:    mustBase58(t, v.Inputs.GroupID),
				TotalBudget:   50_000_000_000,
				ExpiresAt:     uint64(v.Inputs.ExpiresAt),
			},
			{
				Kind:          KindDocumentType,
				SecurityLevel: LevelHigh,
				ContractID:    mustBase58(t, v.Inputs.DashpayContractID),
				TotalBudget:   1_000_000_000,
				ExpiresAt:     uint64(v.Inputs.ExpiresAt),
				Name:          "profile",
			},
		},
	}

	body, err := EncodeRequest(params)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	want := mustHex(t, v.Request.Bytes)
	if !bytes.Equal(body, want) {
		t.Fatalf("body mismatch\n got: %x\nwant: %x", body, want)
	}

	h := Hash160(appPub.SerializeCompressed())
	if !bytes.Equal(h[:], mustHex(t, v.Request.AppEphemeralPubKeyHash)) {
		t.Fatalf("hash160 mismatch: %x vs %s", h[:], v.Request.AppEphemeralPubKeyHash)
	}
}

// TestConnectURIMatchesVector pins the carrier rendering (devnet, return link).
func TestConnectURIMatchesVector(t *testing.T) {
	v := loadVectors(t)
	body := mustHex(t, v.Request.Bytes)
	callback := "https://yap.pr/connect?r=" + v.Request.AppEphemeralPubKeyHash

	uri, err := ConnectURI(NetworkDevnet, body, callback)
	if err != nil {
		t.Fatalf("ConnectURI: %v", err)
	}
	if uri != v.Request.URI {
		t.Fatalf("uri mismatch\n got: %s\nwant: %s", uri, v.Request.URI)
	}
}

// TestEncodeRenewRequestMatchesVector pins MODE=1 + IDENTITY_HINT rendering.
// The vector's renew request carries only the primary contractGroup binding —
// no documentType binding, no ENC_BINDING. The DIP explicitly leaves MODE
// semantics undefined ("A wallet MAY process a renew request as a login"), so
// this vector illustrates hint+mode encoding, not a required renewal shape.
// Our login-only flow never sends MODE at all.
func TestEncodeRenewRequestMatchesVector(t *testing.T) {
	v := loadVectors(t)

	_, appPub := btcec.PrivKeyFromBytes(mustHex(t, v.Inputs.AppEphemeralPrivateKey))
	params := RequestParams{
		AppEphPub:    appPub.SerializeCompressed(),
		AppID:        mustBase58(t, v.Inputs.AppID),
		Label:        "Yappr",
		IdentityHint: mustBase58(t, v.Inputs.OwnerID),
		ConnectionID: mustHex(t, v.Inputs.ConnectionID),
		CreatedAtMs:  uint64(v.Inputs.CreatedAt),
		Mode:         1,
		Bindings: []AuthBinding{
			{
				Kind:          KindContractGroup,
				SecurityLevel: LevelCritical,
				ContractID:    mustBase58(t, v.Inputs.GroupID),
				TotalBudget:   50_000_000_000,
				ExpiresAt:     uint64(v.Inputs.ExpiresAt),
			},
		},
	}

	body, err := EncodeRequest(params)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	want := mustHex(t, v.RenewRequest.Bytes)
	if !bytes.Equal(body, want) {
		t.Fatalf("renew body mismatch\n got: %x\nwant: %x", body, want)
	}

	uri, err := ConnectURI(NetworkTestnet, body, "")
	if err != nil {
		t.Fatalf("ConnectURI: %v", err)
	}
	if uri != v.RenewRequest.URI {
		t.Fatalf("renew uri mismatch\n got: %s\nwant: %s", uri, v.RenewRequest.URI)
	}
}

// TestEncodeRequestValidation covers fail-closed rejection of malformed params.
func TestEncodeRequestValidation(t *testing.T) {
	v := loadVectors(t)
	_, appPub := btcec.PrivKeyFromBytes(mustHex(t, v.Inputs.AppEphemeralPrivateKey))
	base := RequestParams{
		AppEphPub:    appPub.SerializeCompressed(),
		AppID:        mustBase58(t, v.Inputs.AppID),
		Label:        "Pinner",
		ConnectionID: mustHex(t, v.Inputs.ConnectionID),
		CreatedAtMs:  uint64(v.Inputs.CreatedAt),
		Bindings: []AuthBinding{{
			Kind:          KindSingleContract,
			SecurityLevel: LevelHigh,
			ContractID:    mustBase58(t, v.Inputs.DashpayContractID),
			TotalBudget:   0,
			ExpiresAt:     uint64(v.Inputs.ExpiresAt),
		}},
	}

	cases := []struct {
		name  string
		munge func(p *RequestParams)
	}{
		{"no bindings", func(p *RequestParams) { p.Bindings = nil }},
		{"bad key length", func(p *RequestParams) { p.AppEphPub = p.AppEphPub[:32] }},
		{"label too long", func(p *RequestParams) { p.Label = strings.Repeat("x", 65) }},
		{"bad hint length", func(p *RequestParams) { p.IdentityHint = make([]byte, 16) }},
		{"bad conn id length", func(p *RequestParams) { p.ConnectionID = make([]byte, 15) }},
		{"bad mode", func(p *RequestParams) { p.Mode = 2 }},
		{"unknown binding kind", func(p *RequestParams) { p.Bindings[0].Kind = 9 }},
		{"invalid level", func(p *RequestParams) { p.Bindings[0].SecurityLevel = 3 }},
		{"short contract id", func(p *RequestParams) { p.Bindings[0].ContractID = p.Bindings[0].ContractID[:31] }},
		{"documentType without name", func(p *RequestParams) {
			p.Bindings[0].Kind = KindDocumentType
		}},
		{"documentType name too long", func(p *RequestParams) {
			p.Bindings[0].Kind = KindDocumentType
			p.Bindings[0].Name = strings.Repeat("n", 205)
		}},
		{"group without budget", func(p *RequestParams) {
			p.Bindings[0].Kind = KindContractGroup
			p.Bindings[0].TotalBudget = 0
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			tc.munge(&p)
			if _, err := EncodeRequest(p); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

// TestConnectURILimits covers carrier size and callback rules.
func TestConnectURILimits(t *testing.T) {
	big := make([]byte, 1025) // over the 1024-byte r decode ceiling
	if _, err := ConnectURI(NetworkMainnet, big, ""); err == nil {
		t.Fatal("expected size error")
	}
	body := []byte{2}
	if _, err := ConnectURI(NetworkMainnet, body, "http://evil.example/x"); err == nil {
		t.Fatal("expected callback scheme error")
	}
	if _, err := ConnectURI("bitcoin", body, ""); err == nil {
		t.Fatal("expected unknown network error")
	}
}

// TestEncodeRequestBindingNameBound checks the boundary: a documentType name
// of exactly maxAuthBindingNameLen bytes encodes; one byte more is refused.
func TestEncodeRequestBindingNameBound(t *testing.T) {
	v := loadVectors(t)
	_, appPub := btcec.PrivKeyFromBytes(mustHex(t, v.Inputs.AppEphemeralPrivateKey))
	params := RequestParams{
		AppEphPub:   appPub.SerializeCompressed(),
		AppID:       mustBase58(t, v.Inputs.AppID),
		Label:       "Pinner",
		CreatedAtMs: uint64(v.Inputs.CreatedAt),
		Bindings: []AuthBinding{{
			Kind:          KindDocumentType,
			SecurityLevel: LevelHigh,
			ContractID:    mustBase58(t, v.Inputs.DashpayContractID),
			Name:          strings.Repeat("n", 204),
		}},
	}
	if _, err := EncodeRequest(params); err != nil {
		t.Fatalf("204-byte name must encode: %v", err)
	}
	params.Bindings[0].Name = strings.Repeat("n", 205)
	if _, err := EncodeRequest(params); err == nil {
		t.Fatal("205-byte name must be refused")
	}
}

// TestWriteTLVLengthGuard proves the encoder refuses values that would wrap
// the one-byte length field instead of truncating silently.
func TestWriteTLVLengthGuard(t *testing.T) {
	var sb strings.Builder
	if err := writeTLV(&sb, tlvIdentityHint, make([]byte, 255)); err != nil {
		t.Fatalf("255-byte value must encode: %v", err)
	}
	if err := writeTLV(&sb, tlvIdentityHint, make([]byte, 256)); err == nil {
		t.Fatal("256-byte value must be refused")
	}
}
