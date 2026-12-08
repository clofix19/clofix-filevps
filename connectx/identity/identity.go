// Package identity generates ConnectX agent CF-IDs and Ed25519 key material.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const IDPrefix = "CF-ID-"

// Agent holds a VPS agent identity.
type Agent struct {
	ID         string
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

// Generate creates a new agent identity.
func Generate() (*Agent, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sum := make([]byte, 8)
	if _, err := rand.Read(sum); err != nil {
		return nil, err
	}
	id := IDPrefix + hex.EncodeToString(sum)
	return &Agent{ID: id, PublicKey: pub, PrivateKey: priv}, nil
}

// PublicKeyB64 returns the public key as base64.
func (a *Agent) PublicKeyB64() string {
	return base64.StdEncoding.EncodeToString(a.PublicKey)
}

// Sign signs a message with the agent private key.
func (a *Agent) Sign(msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(a.PrivateKey, msg))
}

// VerifyPub verifies a signature against a base64 public key.
func VerifyPub(pubB64, sigB64 string, msg []byte) bool {
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

// FormatID validates CF-ID shape.
func FormatID(raw string) (string, error) {
	if len(raw) < len(IDPrefix)+8 || raw[:len(IDPrefix)] != IDPrefix {
		return "", fmt.Errorf("invalid agent id")
	}
	return raw, nil
}
