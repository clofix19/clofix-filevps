package sshsecure

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
)

var (
	pepperOnce sync.Once
	pepperKey  []byte
)

func otpPepper() []byte {
	pepperOnce.Do(func() {
		if len(pepperKey) > 0 {
			return
		}
		if v := strings.TrimSpace(os.Getenv("CLOFIX_SSH_OTP_PEPPER")); v != "" {
			pepperKey = []byte(v)
			return
		}
		// Last resort if InitPepper was not called: unstable across restarts.
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			pepperKey = []byte("clofix-ssh-otp-fail-closed-pepper")
			return
		}
		pepperKey = raw
	})
	return pepperKey
}

// SetPepperForTest overrides the OTP HMAC pepper (tests only).
func SetPepperForTest(v string) {
	pepperKey = []byte(v)
}

// GenerateOTP returns a cryptographically secure six-digit OTP and its keyed hash.
// The plaintext OTP must never be logged or persisted.
func GenerateOTP() (code string, hash string, err error) {
	return GenerateOTPDigits(OTPDigits)
}

// GenerateOTPDigits returns an n-digit OTP (6 legacy Secure SSH, 8 ConnectX).
func GenerateOTPDigits(digits int) (code string, hash string, err error) {
	if digits != 6 && digits != 8 {
		digits = OTPDigits
	}
	mod := uint64(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	var buf [8]byte
	if _, err = rand.Read(buf[:]); err != nil {
		return "", "", fmt.Errorf("%w: entropy unavailable", ErrFailClosed)
	}
	n := binary.BigEndian.Uint64(buf[:]) % mod
	code = fmt.Sprintf("%0*d", digits, n)
	hash = HashOTP(code)
	return code, hash, nil
}

// HashOTP returns an HMAC-SHA256 hex digest of the OTP under the server pepper.
func HashOTP(code string) string {
	code = normalizeOTP(code)
	mac := hmac.New(sha256.New, otpPepper())
	_, _ = mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

func normalizeOTP(code string) string {
	var b strings.Builder
	for _, r := range code {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// MatchOTP compares a candidate OTP to a stored keyed hash in constant time.
func MatchOTP(code, hash string) bool {
	n := len(normalizeOTP(code))
	if len(hash) != 64 || (n != OTPDigits && n != 8) {
		return false
	}
	got := HashOTP(code)
	return subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1
}

func newID(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("%w: id entropy", ErrFailClosed)
	}
	return prefix + hex.EncodeToString(b[:]), nil
}
