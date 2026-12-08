package identity_test

import (
	"strings"
	"testing"

	"github.com/clofix/connectx/identity"
)

func TestGenerateSignVerify(t *testing.T) {
	a, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a.ID, identity.IDPrefix) {
		t.Fatalf("id %s", a.ID)
	}
	msg := []byte("hello")
	sig := a.Sign(msg)
	if !identity.VerifyPub(a.PublicKeyB64(), sig, msg) {
		t.Fatal("verify failed")
	}
}
