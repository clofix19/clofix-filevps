package sshtunnel

import (
	"path/filepath"
	"testing"
)

func TestLoadOrCreateAndParseHostKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hostkey")
	signer, err := LoadOrCreateHostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	b64 := PublicKeyB64(signer)
	pk, err := ParseHostKeyB64(b64)
	if err != nil {
		t.Fatal(err)
	}
	if FingerprintSHA256(pk) == "" {
		t.Fatal("empty fingerprint")
	}
	auth := PublicKeyAuthorized(signer)
	pk2, err := ParseHostKeyB64(auth)
	if err != nil {
		t.Fatal(err)
	}
	if FingerprintSHA256(pk) != FingerprintSHA256(pk2) {
		t.Fatal("fingerprint mismatch")
	}
	// reload
	signer2, err := LoadOrCreateHostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if PublicKeyB64(signer) != PublicKeyB64(signer2) {
		t.Fatal("reloaded key differs")
	}
}
