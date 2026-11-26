package stateguard

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Signer signs and verifies StateGuard commit payloads with Ed25519.
type Signer interface {
	EnsureKey(accountID string) (SigningKeyMeta, error)
	SignPayload(kid string, payload []byte) (sigB64 string, err error)
	VerifyPayload(kid string, payload []byte, sigB64 string) bool
}

// FileSigner stores private keys under dir (chmod 0700); public meta goes to Repository.
type FileSigner struct {
	Dir  string
	Repo Repository
	mu   sync.Mutex
}

func NewFileSigner(dir string, repo Repository) *FileSigner {
	return &FileSigner{Dir: dir, Repo: repo}
}

func (f *FileSigner) EnsureKey(accountID string) (SigningKeyMeta, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if meta, err := f.Repo.GetActiveSigningKey(accountID); err == nil {
		return meta, nil
	}
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return SigningKeyMeta{}, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SigningKeyMeta{}, err
	}
	id, err := newID("sgk-")
	if err != nil {
		return SigningKeyMeta{}, err
	}
	now := time.Now().UTC()
	privPath := filepath.Join(f.Dir, id+".ed25519")
	if err := os.WriteFile(privPath, priv, 0o600); err != nil {
		return SigningKeyMeta{}, err
	}
	meta := SigningKeyMeta{
		ID: id, AccountID: accountID, Algorithm: "ed25519",
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Status: "active", CreatedAt: now,
	}
	if err := f.Repo.SaveSigningKey(meta); err != nil {
		_ = os.Remove(privPath)
		return SigningKeyMeta{}, err
	}
	return meta, nil
}

func (f *FileSigner) loadPriv(kid string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(filepath.Join(f.Dir, kid+".ed25519"))
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key size")
	}
	return ed25519.PrivateKey(b), nil
}

func (f *FileSigner) SignPayload(kid string, payload []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	priv, err := f.loadPriv(kid)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, payload)
	return base64.StdEncoding.EncodeToString(sig), nil
}

func (f *FileSigner) VerifyPayload(kid string, payload []byte, sigB64 string) bool {
	meta, err := f.Repo.GetSigningKey(kid)
	if err != nil || meta.Status != "active" {
		return false
	}
	pub, err := base64.StdEncoding.DecodeString(meta.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), payload, sig)
}

// MemorySigner keeps keys in process memory (tests).
type MemorySigner struct {
	Repo Repository
	mu   sync.Mutex
	priv map[string]ed25519.PrivateKey
}

func NewMemorySigner(repo Repository) *MemorySigner {
	return &MemorySigner{Repo: repo, priv: map[string]ed25519.PrivateKey{}}
}

func (m *MemorySigner) EnsureKey(accountID string) (SigningKeyMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if meta, err := m.Repo.GetActiveSigningKey(accountID); err == nil {
		return meta, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SigningKeyMeta{}, err
	}
	id, err := newID("sgk-")
	if err != nil {
		return SigningKeyMeta{}, err
	}
	m.priv[id] = priv
	meta := SigningKeyMeta{
		ID: id, AccountID: accountID, Algorithm: "ed25519",
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Status: "active", CreatedAt: time.Now().UTC(),
	}
	if err := m.Repo.SaveSigningKey(meta); err != nil {
		return SigningKeyMeta{}, err
	}
	return meta, nil
}

func (m *MemorySigner) SignPayload(kid string, payload []byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	priv, ok := m.priv[kid]
	if !ok {
		return "", ErrNotFound
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload)), nil
}

func (m *MemorySigner) VerifyPayload(kid string, payload []byte, sigB64 string) bool {
	meta, err := m.Repo.GetSigningKey(kid)
	if err != nil {
		return false
	}
	pub, err := base64.StdEncoding.DecodeString(meta.PublicKey)
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), payload, sig)
}

// CommitSignPayload is the canonical bytes signed for a commit.
type CommitSignPayload struct {
	TenantID     string   `json:"tenant_id"`
	InstanceID   string   `json:"instance_id"`
	CommitID     string   `json:"commit_id"`
	ManifestHash string   `json:"manifest_hash"`
	Artifacts    []string `json:"artifacts"`
	Generation   int64    `json:"generation"`
	Author       string   `json:"author"`
}

func EncodeSignPayload(p CommitSignPayload) ([]byte, error) {
	return json.Marshal(p)
}

func ManifestHashFromChanges(changes []FileChange) string {
	parts := make([]string, 0, len(changes))
	for _, c := range changes {
		parts = append(parts, c.Path+"|"+c.Status+"|"+c.OldHash+"|"+c.NewHash)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}
