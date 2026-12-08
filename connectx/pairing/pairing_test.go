package pairing_test

import (
	"strings"
	"testing"
	"time"

	"github.com/clofix/connectx/pairing"
)

func TestGenerateParseMatchOpaque(t *testing.T) {
	pepper := "test-pepper"
	rec, err := pairing.Generate(pepper, "vps-1", "acct-1", "cx01")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rec.KeyDisplay, "CF-") {
		t.Fatalf("key %q", rec.KeyDisplay)
	}
	if strings.Contains(strings.ToLower(rec.KeyDisplay), "-cx01") {
		t.Fatalf("route must not be hyphen-separated: %q", rec.KeyDisplay)
	}
	if !strings.HasSuffix(rec.KeyDisplay, "C9X1") {
		t.Fatalf("expected C9X1 suffix: %q", rec.KeyDisplay)
	}
	if rec.AdminRoute != "C9X1" {
		t.Fatalf("admin route %q", rec.AdminRoute)
	}
	tok, route, err := pairing.Parse(rec.KeyDisplay)
	if err != nil || route != "C9X1" || len(tok) != pairing.TokenChars {
		t.Fatalf("parse %v %q %q", err, tok, route)
	}
	if !pairing.MatchHash(pepper, rec.KeyDisplay, rec.TokenHash) {
		t.Fatal("hash mismatch")
	}
}

func TestParseLegacyHyphen(t *testing.T) {
	tok, route, err := pairing.Parse("CF-BNPFKYS64K28ZX817SRZZ2XFXPNCEB9S-cx01")
	if err != nil || route != "C9X1" || tok != "BNPFKYS64K28ZX817SRZZ2XFXPNCEB9S" {
		t.Fatalf("got %v %q %q", err, tok, route)
	}
}

func TestParseOpaqueUpper(t *testing.T) {
	tok, route, err := pairing.Parse("CF-921YEA1PN9QZX5YWJMM6MHQP6EJV2KMYC9X1")
	if err != nil || route != "C9X1" || tok != "921YEA1PN9QZX5YWJMM6MHQP6EJV2KMY" {
		t.Fatalf("got %v %q %q", err, tok, route)
	}
}

func TestParseLegacyLowerSuffix(t *testing.T) {
	tok, route, err := pairing.Parse("CF-921YEA1PN9QZX5YWJMM6MHQP6EJV2KMYcx01")
	if err != nil || route != "C9X1" || tok != "921YEA1PN9QZX5YWJMM6MHQP6EJV2KMY" {
		t.Fatalf("got %v %q %q", err, tok, route)
	}
}

func TestParseInvalid(t *testing.T) {
	if _, _, err := pairing.Parse("not-a-key"); err != pairing.ErrInvalidFormat {
		t.Fatalf("got %v", err)
	}
}

func TestRefreshStatus(t *testing.T) {
	r := pairing.Record{Status: "unused", ExpiresAt: time.Now().UTC().Add(-time.Minute)}
	r.RefreshStatus(time.Now().UTC())
	if r.Status != "expired" {
		t.Fatalf("got %s", r.Status)
	}
}

func TestMaskDisplay(t *testing.T) {
	m := pairing.MaskDisplay("cx01")
	if m != "CF-••••C9X1" {
		t.Fatalf("got %q", m)
	}
}
