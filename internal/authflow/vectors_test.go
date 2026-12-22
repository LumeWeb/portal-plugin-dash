package authflow

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mr-tron/base58"
)

// vectors.json is carried verbatim from the pasta-app-connect DIP
// (dashpay/dips#181, dip-pasta-app-connect/vectors.json). It is the normative
// ground truth wallets must reproduce byte for byte; our codec and envelope
// crypto are pinned against it. Source note lives here because JSON has no
// comments: the file itself is unmodified upstream content.
type vectors struct {
	Inputs struct {
		AppEphemeralPrivateKey string   `json:"appEphemeralPrivateKey"`
		AppID                  string   `json:"appId"`
		GroupID                string   `json:"groupId"`
		DashpayContractID      string   `json:"dashpayContractId"`
		OwnerID                string   `json:"ownerId"`
		ConnectionID           string   `json:"connectionId"`
		CreatedAt              int64    `json:"createdAt"`
		ExpiresAt              int64    `json:"expiresAt"`
		WalletEphemeralPrivKey string   `json:"walletEphemeralPrivateKey"`
		Nonce                  string   `json:"nonce"`
		SlotPrivateKeys        []string `json:"slotPrivateKeys"`
	} `json:"inputs"`
	Request struct {
		AppEphemeralPubKey     string `json:"appEphemeralPubKey"`
		Bytes                  string `json:"bytes"`
		URI                    string `json:"uri"`
		AppEphemeralPubKeyHash string `json:"appEphemeralPubKeyHash"`
	} `json:"request"`
	Response struct {
		WalletEphemeralPubKey string   `json:"walletEphemeralPubKey"`
		SessionKey            string   `json:"sessionKey"`
		AAD                   string   `json:"aad"`
		Plaintext             string   `json:"plaintext"`
		EncryptedPayload      string   `json:"encryptedPayload"`
		SlotPublicKeys        []string `json:"slotPublicKeys"`
		SlotPublicKeyHashes   []string `json:"slotPublicKeyHashes"`
	} `json:"response"`
	RenewRequest struct {
		Bytes string `json:"bytes"`
		URI   string `json:"uri"`
	} `json:"renewRequest"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}
	return v
}

// mustHex decodes a hex string, tolerating the line wrapping used in the DIP.
func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	clean := strings.Join(strings.Fields(s), "")
	b, err := hex.DecodeString(clean)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return b
}

func mustBase58(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base58.Decode(s)
	if err != nil {
		t.Fatalf("base58 decode %q: %v", s, err)
	}
	return b
}
