// Package pairing implements CloFix CISP pairing keys: CF-<TOKEN><ROUTE>
// Token is fixed-length UPPER base32; route is UPPER+digits mixed in (no hyphen)
// so the full string looks like one opaque credential.
package pairing

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	Prefix       = "CF"
	TokenBits    = 160
	// TokenChars is encoded length for TokenBits (20 bytes → 32 Crockford chars).
	TokenChars   = 32
	PairTTL      = 5 * time.Minute // one-time key window; logged-in sessions use idle TTL instead
	// DefaultRoute is mixed UPPER+digits (not a lowercase "-cx01" tell).
	DefaultRoute = "C9X1"
)

var (
	ErrInvalidFormat = errors.New("invalid pairing key format")
	ErrExpired       = errors.New("pairing key expired")
	ErrUsed          = errors.New("pairing key already used")
	ErrNotFound      = errors.New("pairing key not found")
)

// Alphabet is Crockford-like base32 without ambiguous characters (canonical, no dictionary words).
var encode = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// Record is a server-side pairing credential.
type Record struct {
	ID          string     `json:"id"`
	InstanceID  string     `json:"instance_id"`
	AccountID   string     `json:"account_id,omitempty"`
	AdminRoute  string     `json:"admin_route"`
	TokenHash   string     `json:"-"`
	KeyDisplay  string     `json:"key,omitempty"`
	Status      string     `json:"status"` // unused|pending|used|expired
	ChallengeID string     `json:"challenge_id,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	UsedAt      *time.Time `json:"used_at,omitempty"`
}

// NormalizeRoute canonicalizes discovery routes to UPPER alnum (legacy cx01 → C9X1).
func NormalizeRoute(route string) string {
	route = strings.TrimSpace(route)
	if route == "" {
		return DefaultRoute
	}
	switch strings.ToLower(route) {
	case "cx01", "c9x1", "cx1":
		return DefaultRoute
	}
	var b strings.Builder
	for _, r := range route {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToUpper(r))
		}
	}
	if b.Len() == 0 {
		return DefaultRoute
	}
	return b.String()
}

// Parse accepts:
//   - CF-<TOKEN><ROUTE>   (preferred; TOKEN = 32 UPPER chars, ROUTE UPPER+digits)
//   - CF-<TOKEN>-<route>  (legacy hyphen)
//   - CF-<TOKEN><route>   (legacy lowercase route suffix)
func Parse(key string) (token, route string, err error) {
	key = strings.TrimSpace(key)
	if key == "" || !strings.HasPrefix(strings.ToUpper(key), Prefix+"-") {
		return "", "", ErrInvalidFormat
	}
	rest := key[len(Prefix)+1:] // after "CF-"
	if rest == "" {
		return "", "", ErrInvalidFormat
	}

	// Legacy: CF-TOKEN-route (hyphen before route)
	if i := strings.LastIndex(rest, "-"); i > 0 {
		tok, rte := rest[:i], rest[i+1:]
		if tok != "" && rte != "" {
			return tok, NormalizeRoute(rte), nil
		}
	}

	// Preferred: fixed-length token, remainder = route (UPPER or mixed).
	if len(rest) > TokenChars {
		tok, rte := rest[:TokenChars], rest[TokenChars:]
		if tok != "" && rte != "" && !containsLower(tok) {
			return tok, NormalizeRoute(rte), nil
		}
	}

	// Legacy opaque: TOKEN UPPER then lowercase route starts.
	for i, r := range rest {
		if unicode.IsLower(r) {
			tok, rte := rest[:i], rest[i:]
			if tok == "" || rte == "" {
				return "", "", ErrInvalidFormat
			}
			return tok, NormalizeRoute(rte), nil
		}
	}
	return "", "", ErrInvalidFormat
}

func containsLower(s string) bool {
	for _, r := range s {
		if unicode.IsLower(r) {
			return true
		}
	}
	return false
}

// HashToken returns hex HMAC-SHA256 of the token with pepper.
func HashToken(pepper, token string) string {
	mac := hmac.New(sha256.New, []byte(pepper))
	_, _ = mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

// Generate creates a new unused pairing record (CSPRNG ≥160 bits).
func Generate(pepper, instanceID, accountID, adminRoute string) (Record, error) {
	adminRoute = NormalizeRoute(adminRoute)
	n := TokenBits / 8
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return Record{}, err
	}
	token := encode.EncodeToString(buf)
	if len(token) != TokenChars {
		return Record{}, fmt.Errorf("unexpected token length %d", len(token))
	}
	key := FormatKey(token, adminRoute)
	now := time.Now().UTC()
	id := "cxp-" + hex.EncodeToString(buf[:8])
	return Record{
		ID:         id,
		InstanceID: instanceID,
		AccountID:  accountID,
		AdminRoute: adminRoute,
		TokenHash:  HashToken(pepper, token),
		KeyDisplay: key,
		Status:     "unused",
		CreatedAt:  now,
		ExpiresAt:  now.Add(PairTTL),
	}, nil
}

// MatchHash reports whether key matches stored hash.
func MatchHash(pepper, key, tokenHash string) bool {
	token, _, err := Parse(key)
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(tokenHash)
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(HashToken(pepper, token))
	if err != nil || len(got) != len(want) {
		return false
	}
	return hmac.Equal(got, want)
}

// RefreshStatus updates expired unused/pending keys.
func (r *Record) RefreshStatus(now time.Time) {
	if r.Status == "used" {
		return
	}
	if now.After(r.ExpiresAt) {
		r.Status = "expired"
	}
}

// MaskDisplay is the dashboard/list form (opaque UPPER route).
func MaskDisplay(adminRoute string) string {
	return fmt.Sprintf("%s-••••%s", Prefix, NormalizeRoute(adminRoute))
}

// FormatKey builds CF-<TOKEN><ROUTE> (no hyphen; route UPPER+digits).
func FormatKey(token, adminRoute string) string {
	return fmt.Sprintf("%s-%s%s", Prefix, token, NormalizeRoute(adminRoute))
}
