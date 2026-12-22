// Package authflow implements Dash App Connect v2 as a portal core.AuthFlow.
//
// The wire formats in this package are normative per the pasta-app-connect DIP
// (dashpay/dips#181): request body layout, TLV encoding, the connect carrier
// URI, and the response encryption envelope. All integers are big-endian; all
// binary values use canonical base64url (no padding) where the spec requires it.
package authflow

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
)

// Request body version byte. v1 and the dash-st carrier are obsolete.
const requestVersion = 0x02

// TLV type tags (type byte, length byte, value). Even types are mandatory to
// understand; wallets refuse unknown even types with `unsupported`.
const (
	tlvIdentityHint = 0x01 // 0-1: expected responder identity id (32 bytes)
	tlvAuthBinding  = 0x02 // 1-4: requested authentication grants
	tlvConnectionID = 0x03 // 0-1: stable per app install + network (16 bytes)
	tlvEncBinding   = 0x04 // 0-8: encryption grants (not used by login-only SSO)
	tlvMode         = 0x05 // 0-1: 1 = renew; absent = login
	tlvCreatedAt    = 0x06 // exactly 1: u64 milliseconds since Unix epoch
)

// ContractBounds kinds (Platform bincode tags).
const (
	KindSingleContract uint8 = 0
	KindDocumentType   uint8 = 1
	KindContractGroup  uint8 = 2
)

// Security levels. Wallets grant HIGH on singleContract/documentType and
// CRITICAL only on contractGroup.
const (
	LevelCritical uint8 = 1
	LevelHigh     uint8 = 2
)

// Encryption binding purposes (ENC_BINDING value tail byte).
const (
	PurposeEncryption = 0x01
	PurposeDecryption = 0x02
)

// Carrier network codes for the connect URI `n` parameter.
const (
	NetworkMainnet = "mainnet"
	NetworkTestnet = "testnet"
	NetworkDevnet  = "devnet"
)

var (
	ErrInvalidRequest = errors.New("invalid app connect request")
	ErrBodyTooLarge   = errors.New("app connect request body too large")
	ErrURITooLarge    = errors.New("app connect carrier URI too large")
)

// Limits from the DIP carrier section: whole URI ≤ 4096 bytes, `r` ≤ 1366
// chars decoding to ≤ 1024 bytes.
const (
	maxURILen      = 4096
	maxRBodyLen    = 1024
	maxRStringLen  = 1366
	maxLabelLen    = 64
	maxAuthBinding = 4
	// maxAuthBindingNameLen keeps a documentType binding's encoded value
	// (51 bytes of envelope + name) inside the one-byte TLV length field.
	maxAuthBindingNameLen = 204
)

// AuthBinding is one requested AUTH_BINDING grant.
type AuthBinding struct {
	// Kind is KindSingleContract, KindDocumentType, or KindContractGroup.
	Kind uint8
	// SecurityLevel is LevelCritical or LevelHigh.
	SecurityLevel uint8
	// ContractID is the raw 32-byte contract (or group) id.
	ContractID []byte
	// TotalBudget is the proposed lifetime budget in credits; 0 means no
	// proposal. A contractGroup binding MUST carry a non-zero budget.
	TotalBudget uint64
	// ExpiresAt is the proposed expiry as Platform block time in milliseconds
	// since the Unix epoch; 0 means no proposal.
	ExpiresAt uint64
	// Name is required only for KindDocumentType bindings.
	Name string
}

// EncBinding is one requested ENC_BINDING grant (contractId ‖ purpose). Login-only
// SSO requests none; the field exists so the codec reproduces the spec fully.
type EncBinding struct {
	// ContractID is the raw 32-byte contract the encryption key is bound to.
	ContractID []byte
	// Purpose is PurposeEncryption or PurposeDecryption.
	Purpose uint8
}

// RequestParams describes a connect request to encode.
type RequestParams struct {
	// AppEphPub is the app's fresh 33-byte compressed secp256k1 key.
	AppEphPub []byte
	// AppID is the raw 32-byte app contract id (the app's identity is the
	// contract id alone; there is no manifest).
	AppID []byte
	// Label is the unverified app name shown to the wallet (≤ 64 bytes).
	Label string
	// IdentityHint, when non-nil, is the raw 32-byte identity id the app
	// expects to answer. Omit for first-time flows without a trusted source.
	IdentityHint []byte
	// Bindings has 1-4 AUTH_BINDING entries in grant order; the first is
	// primary (declining it declines the whole request).
	Bindings []AuthBinding
	// ConnectionID, when non-nil, is 16 random bytes kept across sign-outs
	// for this app installation and network.
	ConnectionID []byte
	// EncBindings has 0-8 encryption grants; omitted entirely by login-only flows.
	EncBindings []EncBinding
	// Mode is 0 (login, TLV omitted) or 1 (renew). Any other value is invalid.
	Mode uint8
	// CreatedAtMs is u64 milliseconds since the Unix epoch; required and must
	// be within the wallet's freshness window (~10 min behind, ~2 min ahead).
	CreatedAtMs uint64
}

// EncodeRequest renders the normative v2 request body:
//
//	body = 0x02 ‖ appEphPub(33) ‖ appId(32) ‖ labelLen(1) ‖ label(≤64) ‖ TLV*
//
// TLVs appear in ascending type order. It returns ErrInvalidRequest for any
// spec violation so a malformed request is never presented to a wallet.
func EncodeRequest(p RequestParams) ([]byte, error) {
	if len(p.AppEphPub) != 33 {
		return nil, fmt.Errorf("%w: app ephemeral public key must be 33 bytes", ErrInvalidRequest)
	}
	if _, err := btcec.ParsePubKey(p.AppEphPub); err != nil {
		return nil, fmt.Errorf("%w: app ephemeral public key invalid: %v", ErrInvalidRequest, err)
	}
	if len(p.AppID) != 32 {
		return nil, fmt.Errorf("%w: app id must be 32 bytes", ErrInvalidRequest)
	}
	if len(p.Label) > maxLabelLen {
		return nil, fmt.Errorf("%w: label exceeds %d bytes", ErrInvalidRequest, maxLabelLen)
	}
	if len(p.IdentityHint) != 0 && len(p.IdentityHint) != 32 {
		return nil, fmt.Errorf("%w: identity hint must be 32 bytes", ErrInvalidRequest)
	}
	if len(p.ConnectionID) != 0 && len(p.ConnectionID) != 16 {
		return nil, fmt.Errorf("%w: connection id must be 16 bytes", ErrInvalidRequest)
	}
	if len(p.Bindings) == 0 || len(p.Bindings) > maxAuthBinding {
		return nil, fmt.Errorf("%w: need 1-%d auth bindings", ErrInvalidRequest, maxAuthBinding)
	}
	if p.Mode != 0 && p.Mode != 1 {
		return nil, fmt.Errorf("%w: mode must be 0 or 1", ErrInvalidRequest)
	}
	if len(p.EncBindings) > 8 {
		return nil, fmt.Errorf("%w: at most 8 encryption bindings", ErrInvalidRequest)
	}
	for i, e := range p.EncBindings {
		if len(e.ContractID) != 32 {
			return nil, fmt.Errorf("%w: enc binding %d contract id must be 32 bytes", ErrInvalidRequest, i)
		}
		if e.Purpose != PurposeEncryption && e.Purpose != PurposeDecryption {
			return nil, fmt.Errorf("%w: enc binding %d has invalid purpose %d", ErrInvalidRequest, i, e.Purpose)
		}
	}
	for i, b := range p.Bindings {
		switch b.Kind {
		case KindSingleContract, KindDocumentType, KindContractGroup:
		default:
			return nil, fmt.Errorf("%w: binding %d has unknown kind %d", ErrInvalidRequest, i, b.Kind)
		}
		if b.SecurityLevel != LevelCritical && b.SecurityLevel != LevelHigh {
			return nil, fmt.Errorf("%w: binding %d has invalid security level %d", ErrInvalidRequest, i, b.SecurityLevel)
		}
		if len(b.ContractID) != 32 {
			return nil, fmt.Errorf("%w: binding %d contract id must be 32 bytes", ErrInvalidRequest, i)
		}
		if b.Kind == KindDocumentType && b.Name == "" {
			return nil, fmt.Errorf("%w: documentType binding %d requires a name", ErrInvalidRequest, i)
		}
		if len(b.Name) > maxAuthBindingNameLen {
			return nil, fmt.Errorf("%w: binding %d name exceeds %d bytes", ErrInvalidRequest, i, maxAuthBindingNameLen)
		}
		if b.Kind != KindDocumentType && b.Name != "" {
			return nil, fmt.Errorf("%w: binding %d of kind %d must not carry a name", ErrInvalidRequest, i, b.Kind)
		}
		if b.Kind == KindContractGroup && b.TotalBudget == 0 {
			return nil, fmt.Errorf("%w: contractGroup binding %d requires a non-zero budget", ErrInvalidRequest, i)
		}
	}

	var sb strings.Builder
	sb.Grow(256)
	sb.WriteByte(requestVersion)
	sb.Write(p.AppEphPub)
	sb.Write(p.AppID)
	sb.WriteByte(byte(len(p.Label)))
	sb.WriteString(p.Label)

	// TLVs in ascending type order.
	if len(p.IdentityHint) == 32 {
		if err := writeTLV(&sb, tlvIdentityHint, p.IdentityHint); err != nil {
			return nil, err
		}
	}
	for _, b := range p.Bindings {
		if err := writeTLV(&sb, tlvAuthBinding, encodeAuthBinding(b)); err != nil {
			return nil, err
		}
	}
	if len(p.ConnectionID) == 16 {
		if err := writeTLV(&sb, tlvConnectionID, p.ConnectionID); err != nil {
			return nil, err
		}
	}
	for _, e := range p.EncBindings {
		val := make([]byte, 0, 33)
		val = append(val, e.ContractID...)
		val = append(val, e.Purpose)
		if err := writeTLV(&sb, tlvEncBinding, val); err != nil {
			return nil, err
		}
	}
	if p.Mode == 1 {
		if err := writeTLV(&sb, tlvMode, []byte{1}); err != nil {
			return nil, err
		}
	}
	if err := writeTLV(&sb, tlvCreatedAt, putU64BE(p.CreatedAtMs)); err != nil {
		return nil, err
	}

	body := []byte(sb.String())
	if len(body) > maxRBodyLen {
		return nil, fmt.Errorf("%w: body is %d bytes", ErrBodyTooLarge, len(body))
	}
	return body, nil
}

// encodeAuthBinding renders kind ‖ securityLevel ‖ id(32) ‖ totalBudget(u64) ‖
// expiresAt(u64) [‖ nameLen(1) ‖ name]. All integers big-endian.
func encodeAuthBinding(b AuthBinding) []byte {
	out := make([]byte, 0, 50+len(b.Name))
	out = append(out, b.Kind, b.SecurityLevel)
	out = append(out, b.ContractID...)
	out = append(out, putU64BE(b.TotalBudget)...)
	out = append(out, putU64BE(b.ExpiresAt)...)
	if b.Kind == KindDocumentType {
		out = append(out, byte(len(b.Name)))
		out = append(out, b.Name...)
	}
	return out
}

// writeTLV appends type ‖ len(value) ‖ value. The length field is a single
// byte in the DIP framing, so values over 255 bytes are refused rather than
// silently wrapped.
func writeTLV(sb *strings.Builder, tlvType byte, value []byte) error {
	if len(value) > 255 {
		return fmt.Errorf("%w: TLV value is %d bytes, max 255", ErrInvalidRequest, len(value))
	}
	sb.WriteByte(tlvType)
	sb.WriteByte(byte(len(value)))
	sb.WriteString(string(value))
	return nil
}

// putU64BE renders v as eight big-endian bytes.
func putU64BE(v uint64) []byte {
	return []byte{
		byte(v >> 56), byte(v >> 48), byte(v >> 40), byte(v >> 32),
		byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v),
	}
}

// ConnectURI renders the DIP carrier:
//
//	dashpay://connect?v=2&n=<m|t|d>&r=<canonical base64url(body)>[&cb=<https URL>]
//
// The carrier is REQUIRED on mainnet; the transitional dash-key: v2 carrier MAY
// be used on testnet/devnet but MUST NOT be presented there as mainnet. Binary
// values are canonical base64url (no padding; =, +, / refused). The callback is
// percent-encoded and advisory only — wallets never treat it as proof.
func ConnectURI(network string, body []byte, callback string) (string, error) {
	var code byte
	switch network {
	case NetworkMainnet:
		code = 'm'
	case NetworkTestnet:
		code = 't'
	case NetworkDevnet:
		code = 'd'
	default:
		return "", fmt.Errorf("%w: unknown network %q", ErrInvalidRequest, network)
	}
	if len(body) > maxRBodyLen {
		return "", fmt.Errorf("%w: body is %d bytes", ErrBodyTooLarge, len(body))
	}
	r := base64.RawURLEncoding.EncodeToString(body)
	if len(r) > maxRStringLen {
		return "", fmt.Errorf("%w: r parameter is %d chars", ErrURITooLarge, len(r))
	}
	var sb strings.Builder
	sb.WriteString("dashpay://connect?v=2&n=")
	sb.WriteByte(code)
	sb.WriteString("&r=")
	sb.WriteString(r)
	if callback != "" {
		u, err := url.Parse(callback)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return "", fmt.Errorf("%w: callback must be an https URL", ErrInvalidRequest)
		}
		sb.WriteString("&cb=")
		sb.WriteString(url.QueryEscape(callback))
	}
	uri := sb.String()
	if len(uri) > maxURILen {
		return "", fmt.Errorf("%w: URI is %d bytes", ErrURITooLarge, len(uri))
	}
	return uri, nil
}
