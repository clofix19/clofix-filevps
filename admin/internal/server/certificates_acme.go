package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

const (
	letsEncryptStagingURL   = "https://acme-staging-v02.api.letsencrypt.org/directory"
	certRenewDaysDefault    = 30
	certInternalRenewWindow = 7 * 24 * time.Hour
	certPendingStale        = 15 * time.Minute
	certRenewInterval       = 6 * time.Hour
)

// acmeSettings are edited on the Certificates page; empty fields fall back to the environment.
type acmeSettings struct {
	Email     string `json:"email,omitempty"`
	Staging   bool   `json:"staging,omitempty"`
	AutoRenew *bool  `json:"auto_renew,omitempty"` // nil = on
	RenewDays int    `json:"renew_days,omitempty"` // 0 = 30
}

func (a acmeSettings) autoRenew() bool { return a.AutoRenew == nil || *a.AutoRenew }

func (a acmeSettings) renewDays() int {
	if a.RenewDays < 1 || a.RenewDays > 60 {
		return certRenewDaysDefault
	}
	return a.RenewDays
}

// acmeConfig returns the effective email and directory. Caller holds d's lock.
func (d *certificateStore) acmeConfig() (email, directory string, staging bool) {
	email = d.email
	if d.Settings.Email != "" {
		email = d.Settings.Email
	}
	if d.Settings.Staging {
		return email, letsEncryptStagingURL, true
	}
	return email, d.directory, d.directory == letsEncryptStagingURL
}

// accountKey loads or creates the ACME account key so every order reuses one account
// (Let's Encrypt limits new registrations per IP).
func (d *certificateStore) accountKey() (*ecdsa.PrivateKey, error) {
	path := filepath.Join(filepath.Dir(d.path), "acme-account.key")
	if b, err := os.ReadFile(path); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return k, nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600); err != nil {
		return nil, err
	}
	return k, nil
}

func acmeRegister(ctx context.Context, client *acme.Client, email string) error {
	_, err := client.Register(ctx, &acme.Account{Contact: []string{"mailto:" + email}}, acme.AcceptTOS)
	if errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil
	}
	return err
}

// certificateDue reports whether the renewal job should (re)issue rec now.
func certificateDue(rec certificateRecord, set acmeSettings, now time.Time) bool {
	if rec.NoAutoRenew || !set.autoRenew() || now.Before(rec.NextAttempt) {
		return false
	}
	switch rec.State {
	case "issued":
		window := time.Duration(set.renewDays()) * 24 * time.Hour
		if rec.Issuer == "internal" {
			window = certInternalRenewWindow
		}
		return !rec.Expires.IsZero() && rec.Expires.Sub(now) <= window
	case "failed":
		return true
	case "pending":
		return now.Sub(rec.Updated) > certPendingStale
	}
	return false
}

// certRetryBackoff doubles from 1h up to 24h between failed attempts.
func certRetryBackoff(attempts int) time.Duration {
	d := time.Hour
	for i := 1; i < attempts && d < 24*time.Hour; i++ {
		d *= 2
	}
	if d > 24*time.Hour {
		d = 24 * time.Hour
	}
	return d
}

// RunCertificateRenewal renews Let's Encrypt certificates before expiry and retries failures.
func (s *Server) RunCertificateRenewal(ctx context.Context) {
	if s.certificates == nil {
		return
	}
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n := s.renewDueCertificates(time.Now()); n > 0 {
				log.Printf("certificates: renewing %d", n)
			}
			t.Reset(certRenewInterval)
		}
	}
}

func (s *Server) renewDueCertificates(now time.Time) int {
	d := s.certificates
	d.Lock()
	set := d.Settings
	email, _, _ := d.acmeConfig()
	var due []certificateRecord
	for _, rec := range d.Items {
		if certificateDue(rec, set, now) {
			due = append(due, rec)
		}
	}
	d.Unlock()
	n := 0
	for _, rec := range due {
		if rec.Issuer == "internal" {
			s.issueInternalCertificate(rec.Domain)
			n++
			continue
		}
		if email == "" {
			continue
		}
		s.issueCertificate(rec.Domain)
		n++
	}
	return n
}

func (s *Server) renewCertificate(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(r.PathValue("domain")))
	d := s.certificates
	d.Lock()
	rec, ok := d.Items[domain]
	email, _, _ := d.acmeConfig()
	d.Unlock()
	if !ok || !s.canAccessCertificate(r, rec) {
		fail(w, 404, "certificate not found")
		return
	}
	s.audit(r, "certificate.renew", domain, rec.Target+":"+rec.ResourceID, nil)
	if rec.Issuer == "internal" {
		writeJSON(w, 200, map[string]any{"certificate": s.issueInternalCertificate(domain), "queued": false})
		return
	}
	if email == "" {
		fail(w, 409, "set a Let's Encrypt email on the Certificates page first")
		return
	}
	d.Lock()
	rec = d.Items[domain]
	rec.NextAttempt = time.Time{}
	d.Items[domain] = rec
	_ = d.save()
	d.Unlock()
	go s.issueCertificate(domain)
	writeJSON(w, 202, map[string]any{"certificate": rec, "queued": true})
}

func (s *Server) setCertificateAutoRenew(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AutoRenew bool `json:"auto_renew"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in) != nil {
		fail(w, 400, "invalid request")
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.PathValue("domain")))
	d := s.certificates
	d.Lock()
	rec, ok := d.Items[domain]
	d.Unlock()
	if !ok || !s.canAccessCertificate(r, rec) {
		fail(w, 404, "certificate not found")
		return
	}
	d.Lock()
	rec = d.Items[domain]
	rec.NoAutoRenew = !in.AutoRenew
	d.Items[domain] = rec
	_ = d.save()
	d.Unlock()
	writeJSON(w, 200, map[string]any{"certificate": rec})
}

func (s *Server) certificateSettingsView(r *http.Request) map[string]any {
	d := s.certificates
	d.Lock()
	defer d.Unlock()
	email, directory, staging := d.acmeConfig()
	return map[string]any{
		"email": email, "email_from_env": d.Settings.Email == "" && d.email != "",
		"staging": staging, "directory": directory,
		"auto_renew": d.Settings.autoRenew(), "renew_days": d.Settings.renewDays(),
		"can_edit": dockerPlatformAdmin(principalFrom(r)),
	}
}

func (s *Server) saveCertificateSettings(w http.ResponseWriter, r *http.Request) {
	if !dockerPlatformAdmin(principalFrom(r)) {
		fail(w, 403, "only platform administrators can change Let's Encrypt settings")
		return
	}
	var in struct {
		Email     string `json:"email"`
		Staging   bool   `json:"staging"`
		AutoRenew bool   `json:"auto_renew"`
		RenewDays int    `json:"renew_days"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil {
		fail(w, 400, "invalid settings")
		return
	}
	email := strings.TrimSpace(in.Email)
	if email != "" && (len(email) > 254 || strings.ContainsAny(email, " \t\r\n<>\"',;") || strings.Count(email, "@") != 1 || strings.HasPrefix(email, "@") || !strings.Contains(email[strings.Index(email, "@"):], ".")) {
		fail(w, 400, "enter a valid email address")
		return
	}
	if in.RenewDays != 0 && (in.RenewDays < 1 || in.RenewDays > 60) {
		fail(w, 400, "renew days must be between 1 and 60 (Let's Encrypt certificates last 90 days)")
		return
	}
	auto := in.AutoRenew
	d := s.certificates
	d.Lock()
	prev := d.Settings
	d.Settings = acmeSettings{Email: email, Staging: in.Staging, AutoRenew: &auto, RenewDays: in.RenewDays}
	if err := d.save(); err != nil {
		d.Settings = prev
		d.Unlock()
		fail(w, 500, "could not save settings")
		return
	}
	d.Unlock()
	s.audit(r, "certificate.settings", "acme", email, map[string]any{"staging": in.Staging, "auto_renew": auto, "renew_days": in.RenewDays})
	writeJSON(w, 200, s.certificateSettingsView(r))
}
