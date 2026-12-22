package authflow

import (
	"bytes"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

// TestEnvelopeMatchesVector pins ECDH → HKDF → AAD → AES-GCM against the DIP
// response vector: shared secret, session key, AAD bytes, decrypted plaintext,
// and per-slot public keys/hashes.
func TestEnvelopeMatchesVector(t *testing.T) {
	v := loadVectors(t)

	appPriv, appPub := btcec.PrivKeyFromBytes(mustHex(t, v.Inputs.AppEphemeralPrivateKey))
	walletEphPub, err := btcec.ParsePubKey(mustHex(t, v.Response.WalletEphemeralPubKey))
	if err != nil {
		t.Fatalf("parse wallet ephemeral pub: %v", err)
	}
	ownerID := mustBase58(t, v.Inputs.OwnerID)
	appEphHash := Hash160(appPub.SerializeCompressed())

	shared, err := ECDHShared(appPriv, walletEphPub)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	sessionKey, err := SessionKey(shared)
	if err != nil {
		t.Fatalf("SessionKey: %v", err)
	}
	if got := hexEncode(sessionKey); got != v.Response.SessionKey {
		t.Fatalf("session key mismatch\n got: %s\nwant: %s", got, v.Response.SessionKey)
	}

	aad := EnvelopeAAD(appEphHash, toID32(t, ownerID))
	if got := hexEncode(aad); got != v.Response.AAD {
		t.Fatalf("aad mismatch\n got: %s\nwant: %s", got, v.Response.AAD)
	}

	slots, err := DecryptPayload(mustHex(t, v.Response.EncryptedPayload), appPriv, walletEphPub, appEphHash, toID32(t, ownerID))
	if err != nil {
		t.Fatalf("DecryptPayload: %v", err)
	}
	wantPlain := mustHex(t, v.Response.Plaintext)
	var gotPlain []byte
	for _, s := range slots {
		gotPlain = append(gotPlain, s[:]...)
	}
	if !bytes.Equal(gotPlain, wantPlain) {
		t.Fatalf("plaintext mismatch\n got: %x\nwant: %x", gotPlain, wantPlain)
	}

	for i, slot := range slots {
		pub, err := SlotPublicKey(slot)
		if err != nil {
			t.Fatalf("slot %d public key: %v", i, err)
		}
		if got := hexEncode(pub.SerializeCompressed()); got != v.Response.SlotPublicKeys[i] {
			t.Fatalf("slot %d pub mismatch: got %s want %s", i, got, v.Response.SlotPublicKeys[i])
		}
		h := Hash160(pub.SerializeCompressed())
		if got := hexEncode(h[:]); got != v.Response.SlotPublicKeyHashes[i] {
			t.Fatalf("slot %d hash160 mismatch: got %s want %s", i, got, v.Response.SlotPublicKeyHashes[i])
		}
	}
}

// TestDecryptPayloadRejectsTampering covers the fail-closed paths: corrupted
// ciphertext, wrong publishing identity (AAD binding), and size violations.
func TestDecryptPayloadRejectsTampering(t *testing.T) {
	v := loadVectors(t)
	appPriv, appPub := btcec.PrivKeyFromBytes(mustHex(t, v.Inputs.AppEphemeralPrivateKey))
	walletEphPub, err := btcec.ParsePubKey(mustHex(t, v.Response.WalletEphemeralPubKey))
	if err != nil {
		t.Fatalf("parse wallet ephemeral pub: %v", err)
	}
	ownerID := toID32(t, mustBase58(t, v.Inputs.OwnerID))
	appEphHash := Hash160(appPub.SerializeCompressed())
	payload := mustHex(t, v.Response.EncryptedPayload)

	t.Run("flipped ciphertext byte", func(t *testing.T) {
		bad := append([]byte(nil), payload...)
		bad[len(bad)/2] ^= 0x01
		if _, err := DecryptPayload(bad, appPriv, walletEphPub, appEphHash, ownerID); err == nil {
			t.Fatal("expected auth failure")
		}
	})

	t.Run("wrong owner id in AAD", func(t *testing.T) {
		wrong := [32]byte{}
		copy(wrong[:], ownerID[:])
		wrong[0] ^= 0xff
		if _, err := DecryptPayload(payload, appPriv, walletEphPub, appEphHash, wrong); err == nil {
			t.Fatal("expected AAD mismatch")
		}
	})

	t.Run("wrong request hash in AAD", func(t *testing.T) {
		wrong := Hash160([]byte("some other ephemeral key"))
		if _, err := DecryptPayload(payload, appPriv, walletEphPub, wrong, ownerID); err == nil {
			t.Fatal("expected AAD mismatch")
		}
	})

	t.Run("oversized payload", func(t *testing.T) {
		big := make([]byte, maxPayload+slotLen)
		if _, err := DecryptPayload(big, appPriv, walletEphPub, appEphHash, ownerID); err == nil {
			t.Fatal("expected size rejection")
		}
	})

	t.Run("non-slot-multiple payload", func(t *testing.T) {
		bad := make([]byte, 28+slotLen+1)
		if _, err := DecryptPayload(bad, appPriv, walletEphPub, appEphHash, ownerID); err == nil {
			t.Fatal("expected size rejection")
		}
	})

	t.Run("undersized payload", func(t *testing.T) {
		if _, err := DecryptPayload(make([]byte, 32), appPriv, walletEphPub, appEphHash, ownerID); err == nil {
			t.Fatal("expected size rejection")
		}
	})
}

func toID32(t *testing.T, b []byte) [32]byte {
	t.Helper()
	if len(b) != 32 {
		t.Fatalf("identity id is %d bytes, want 32", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}
