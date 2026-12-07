package cryptoutil

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
)

func DeriveKey(masterHex string, agentID string) ([]byte, error) {
	master, err := hex.DecodeString(masterHex)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(append(append(master, '|'), []byte(agentID)...))
	return h[:], nil
}

func Encrypt(masterHex, agentID string, plaintext []byte) (string, error) {
	key, err := DeriveKey(masterHex, agentID)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, []byte(agentID))
	out := append(nonce, ct...)
	return base64.StdEncoding.EncodeToString(out), nil
}

func Decrypt(masterHex, agentID string, blobB64 string) ([]byte, error) {
	key, err := DeriveKey(masterHex, agentID)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(blobB64)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns+16 {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := raw[:ns], raw[ns:]
	return gcm.Open(nil, nonce, ct, []byte(agentID))
}
