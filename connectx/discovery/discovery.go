// Package discovery resolves admin_route → Admin endpoint with Ed25519 signatures.
package discovery

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
)

var ErrUnknownRoute = errors.New("unknown admin route")

// Response is the signed discovery payload returned to clients.
type Response struct {
	AdminRoute string `json:"admin_route"`
	AdminURL   string `json:"admin_url"`
	RelayURL   string `json:"relay_url,omitempty"`
	RelaySSH   string `json:"relay_ssh,omitempty"` // host:port for SSH data plane
	HostKey    string `json:"host_key,omitempty"`  // relay SSH host public key (wire base64)
	IssuedAt   int64  `json:"issued_at"`
	ExpiresAt  int64  `json:"expires_at"`
	Signature  string `json:"signature"`
}

// Registry maps route → endpoints.
type Registry struct {
	Routes map[string]Endpoint
	Priv   ed25519.PrivateKey
	Pub    ed25519.PublicKey
}

// Endpoint is one Admin (+ optional relay) location.
type Endpoint struct {
	AdminURL string
	RelayURL string
	RelaySSH string
	HostKey  string
}

// NewRegistry creates a signing registry (ephemeral key if priv nil).
func NewRegistry(priv ed25519.PrivateKey) (*Registry, error) {
	var pub ed25519.PublicKey
	if priv == nil {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
	} else {
		pub = priv.Public().(ed25519.PublicKey)
	}
	return &Registry{Routes: map[string]Endpoint{}, Priv: priv, Pub: pub}, nil
}

func canonRoute(route string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(route) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToUpper(r))
		}
	}
	s := b.String()
	switch s {
	case "CX01", "CX1":
		return "C9X1"
	}
	return s
}

func (r *Registry) Put(route string, ep Endpoint) {
	r.Routes[canonRoute(route)] = ep
}

func (r *Registry) Resolve(route string, ttl time.Duration) (Response, error) {
	route = canonRoute(route)
	ep, ok := r.Routes[route]
	if !ok || ep.AdminURL == "" {
		return Response{}, ErrUnknownRoute
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := time.Now().UTC()
	resp := Response{
		AdminRoute: route,
		AdminURL:   ep.AdminURL,
		RelayURL:   ep.RelayURL,
		RelaySSH:   ep.RelaySSH,
		HostKey:    ep.HostKey,
		IssuedAt:   now.Unix(),
		ExpiresAt:  now.Add(ttl).Unix(),
	}
	msg, err := canonical(resp)
	if err != nil {
		return Response{}, err
	}
	sig := ed25519.Sign(r.Priv, msg)
	resp.Signature = base64.StdEncoding.EncodeToString(sig)
	return resp, nil
}

// Verify checks signature with the trust-anchor public key.
func Verify(pub ed25519.PublicKey, resp Response) bool {
	sig, err := base64.StdEncoding.DecodeString(resp.Signature)
	if err != nil {
		return false
	}
	copyResp := resp
	copyResp.Signature = ""
	msg, err := canonical(copyResp)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

func canonical(resp Response) ([]byte, error) {
	type bare struct {
		AdminRoute string `json:"admin_route"`
		AdminURL   string `json:"admin_url"`
		RelayURL   string `json:"relay_url,omitempty"`
		RelaySSH   string `json:"relay_ssh,omitempty"`
		HostKey    string `json:"host_key,omitempty"`
		IssuedAt   int64  `json:"issued_at"`
		ExpiresAt  int64  `json:"expires_at"`
	}
	return json.Marshal(bare{
		AdminRoute: resp.AdminRoute, AdminURL: resp.AdminURL, RelayURL: resp.RelayURL,
		RelaySSH: resp.RelaySSH, HostKey: resp.HostKey,
		IssuedAt: resp.IssuedAt, ExpiresAt: resp.ExpiresAt,
	})
}

// PublicKeyPEM-ish raw base64 for client embedding.
func (r *Registry) PublicKeyB64() string {
	return base64.StdEncoding.EncodeToString(r.Pub)
}
