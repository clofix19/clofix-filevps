// Package otp implements ConnectX mandatory OTP (8 digits, 5 min, 5 attempts).
package otp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"time"
)

const (
	Digits      = 8
	TTL         = 5 * time.Minute
	MaxAttempts = 5
)

// Hash returns hex HMAC-SHA256 of the OTP code.
func Hash(pepper, code string) string {
	mac := hmac.New(sha256.New, []byte(pepper))
	_, _ = mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

// Equal compares code to stored hash.
func Equal(pepper, code, hashHex string) bool {
	want, err := hex.DecodeString(hashHex)
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(Hash(pepper, code))
	if err != nil || len(got) != len(want) {
		return false
	}
	return hmac.Equal(got, want)
}

// Generate returns an 8-digit CSPRNG OTP and its hash.
func Generate(pepper string) (code, hash string, expires time.Time, err error) {
	max := big.NewInt(100_000_000) // 10^8
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", "", time.Time{}, err
	}
	code = fmt.Sprintf("%08d", n.Int64())
	return code, Hash(pepper, code), time.Now().UTC().Add(TTL), nil
}
