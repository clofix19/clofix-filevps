package sshsecure

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// InitPepper loads a stable OTP HMAC pepper.
// Order: CLOFIX_SSH_OTP_PEPPER env → file under dataDir → generate & persist file.
func InitPepper(dataDir string) error {
	if v := strings.TrimSpace(os.Getenv("CLOFIX_SSH_OTP_PEPPER")); v != "" {
		pepperKey = []byte(v)
		return nil
	}
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "/var/lib/clofix-controller"
	}
	path := filepath.Join(dataDir, "ssh-otp-pepper")
	if raw, err := os.ReadFile(path); err == nil {
		v := strings.TrimSpace(string(raw))
		if v != "" {
			pepperKey = []byte(v)
			return nil
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		pepperKey = []byte("clofix-ssh-otp-fail-closed-pepper")
		return err
	}
	v := hex.EncodeToString(buf)
	pepperKey = []byte(v)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(v+"\n"), 0o600)
}
