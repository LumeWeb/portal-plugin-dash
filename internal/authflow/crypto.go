package authflow

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"golang.org/x/crypto/ripemd160"
)

// The response is published on chain (document type loginKeyResponse in the App
// Connect system contract), not over a wire. The app decrypts it with an
// ephemeral envelope: no long-lived app secret exists anywhere.
var (
	ErrEnvelopeTooShort = errors.New("encrypted payload too short")
	ErrEnvelopeBadSize  = errors.New("encrypted payload size does not match slot count")
	ErrDecryptFailed    = errors.New("encrypted payload failed to decrypt or authenticate")
)

// Envelope constants, verbatim from the DIP. The AAD binds the request
// (via hash160 of the app ephemeral key) and the raw publishing identity id,
// so a response copied under another identity or request does not decrypt.
const (
	hkdfSalt  = "dash:key-exchange:v1"
	hkdfInfo  = "app-connect:v2"
	aadPrefix = "dash:app-connect:v2"

	nonceLen   = 12
	tagLen     = 16
	slotLen    = 32
	minSlots   = 1
	maxSlots   = 17
	minPayload = 28 + slotLen*minSlots // encryptedPayload field size floor (60)
	maxPayload = 28 + slotLen*maxSlots // ceiling (572)
)

// Hash160 is RIPEMD160(SHA256(b)) — Platform's key id for ECDSA_HASH160
// registrations, which both shipped wallets use today.
func Hash160(b []byte) [20]byte {
	s := sha256.Sum256(b)
	r := ripemd160.New()
	r.Write(s[:])
	var out [20]byte
	copy(out[:], r.Sum(nil))
	return out
}

// ECDHShared returns the 32-byte x-coordinate of the shared point, per RFC 5903.
func ECDHShared(priv *btcec.PrivateKey, pub *btcec.PublicKey) ([]byte, error) {
	if priv == nil || pub == nil {
		return nil, fmt.Errorf("%w: nil key material", ErrDecryptFailed)
	}
	shared := btcec.GenerateSharedSecret(priv, pub)
	if len(shared) != slotLen {
		return nil, fmt.Errorf("%w: shared secret is %d bytes", ErrDecryptFailed, len(shared))
	}
	return shared, nil
}

// SessionKey derives the AES-256 key from the ECDH shared secret. The DIP names
// this value `sessionKey` in its vectors; it is an envelope key, not a login key.
func SessionKey(shared []byte) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, shared, []byte(hkdfSalt), hkdfInfo, slotLen)
	if err != nil {
		return nil, fmt.Errorf("%w: hkdf: %v", ErrDecryptFailed, err)
	}
	return key, nil
}

// EnvelopeAAD renders "dash:app-connect:v2" ‖ hash160(appEphPub) ‖ ownerId.
func EnvelopeAAD(appEphPubHash [20]byte, ownerID [32]byte) []byte {
	aad := make([]byte, 0, len(aadPrefix)+20+32)
	aad = append(aad, aadPrefix...)
	aad = append(aad, appEphPubHash[:]...)
	aad = append(aad, ownerID[:]...)
	return aad
}

// DecryptPayload decrypts and authenticates a loginKeyResponse envelope and
// returns its slot private keys. Rules enforced here (DIP "App Processing"):
// the field is 28+32n bytes with 1 ≤ n ≤ 17, and it must decrypt under the
// ephemeral envelope. Slot *semantics* (which binding each key answers) are not
// trusted from position — callers classify each key by finding it on chain.
func DecryptPayload(encryptedPayload []byte, appPriv *btcec.PrivateKey, walletEphPub *btcec.PublicKey,
	appEphPubHash [20]byte, ownerID [32]byte) ([][slotLen]byte, error) {
	if len(encryptedPayload) < minPayload || len(encryptedPayload) > maxPayload {
		return nil, fmt.Errorf("%w: field is %d bytes", ErrEnvelopeTooShort, len(encryptedPayload))
	}
	n := (len(encryptedPayload) - 28) / slotLen
	if (len(encryptedPayload)-28)%slotLen != 0 || n < minSlots || n > maxSlots {
		return nil, fmt.Errorf("%w: %d bytes does not resolve to a slot count", ErrEnvelopeBadSize, len(encryptedPayload))
	}
	shared, err := ECDHShared(appPriv, walletEphPub)
	if err != nil {
		return nil, err
	}
	key, err := SessionKey(shared)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptFailed, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptFailed, err)
	}
	nonce := encryptedPayload[:nonceLen]
	// GCM Open takes ciphertext ‖ tag as one slice; the trailing 16 bytes are the tag.
	ciphertextAndTag := encryptedPayload[nonceLen:]
	plaintext, err := gcm.Open(nil, nonce, ciphertextAndTag, EnvelopeAAD(appEphPubHash, ownerID))
	if err != nil {
		// Auth failure: wrong identity, wrong request, or corrupted record.
		// Never fall back to weaker checks; the framework expires on repeats.
		return nil, fmt.Errorf("%w: %v", ErrDecryptFailed, err)
	}
	if len(plaintext) != n*slotLen {
		return nil, fmt.Errorf("%w: plaintext is %d bytes for %d slots", ErrEnvelopeBadSize, len(plaintext), n)
	}
	slots := make([][slotLen]byte, 0, n)
	for i := 0; i < n; i++ {
		var slot [slotLen]byte
		copy(slot[:], plaintext[i*slotLen:(i+1)*slotLen])
		slots = append(slots, slot)
	}
	return slots, nil
}

// SlotPublicKey returns the compressed secp256k1 public key for a slot private
// key. Callers verify each slot against the approver identity's registered keys
// by point (ECDSA_SECP256K1) or by hash160 of the point (ECDSA_HASH160).
func SlotPublicKey(slot [slotLen]byte) (*btcec.PublicKey, error) {
	priv, pub := btcec.PrivKeyFromBytes(slot[:])
	if priv == nil {
		return nil, fmt.Errorf("%w: slot is not a valid secp256k1 private key", ErrDecryptFailed)
	}
	return pub, nil
}
