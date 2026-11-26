package stateguard

import (
	"fmt"
	"path/filepath"
	"strings"
)

// RejectPlaintextSecrets scans pending changes for obvious secret material paths/names.
// Content bodies are not on the controller in Phase 2; path heuristics fail closed for known secret files.
func RejectPlaintextSecrets(changes []FileChange) error {
	for _, c := range changes {
		if c.Status == "deleted" {
			continue
		}
		p := strings.ToLower(filepath.ToSlash(c.Path))
		base := filepath.Base(p)
		switch {
		case strings.HasSuffix(base, ".pem"),
			strings.HasSuffix(base, ".key"),
			strings.HasSuffix(base, ".p12"),
			strings.HasSuffix(base, ".pfx"),
			base == "id_rsa", base == "id_ed25519", base == "id_ecdsa",
			strings.Contains(p, "/.ssh/id_"),
			strings.HasSuffix(base, ".env") && !strings.HasSuffix(base, ".env.example"),
			base == "shadow", base == "gshadow",
			strings.Contains(p, "aws_secret"),
			strings.Contains(p, "private_key"),
			strings.Contains(p, "secrets/values"):
			return fmt.Errorf("%w: plaintext secret path rejected: %s", ErrDenied, c.Path)
		}
	}
	return nil
}
