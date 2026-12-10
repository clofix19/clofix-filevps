package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

type certificateRecord struct {
	Domain     string    `json:"domain"`
	Target     string    `json:"target"` // alb | managed-app | docker | vps | cks
	ResourceID string    `json:"resource_id"`
	Port       int       `json:"port,omitempty"`   // backend HTTP port; 0 = resource default
	Issuer     string    `json:"issuer,omitempty"` // acme | internal
	State      string    `json:"state"`            // pending|issued|failed
	Error      string    `json:"error,omitempty"`
	Issued     time.Time `json:"issued,omitempty"`
	Expires    time.Time `json:"expires,omitempty"`
	Updated    time.Time `json:"updated"`
	Staging    bool      `json:"staging,omitempty"`
	// NoAutoRenew opts a single certificate out of the renewal job.
	NoAutoRenew bool      `json:"no_auto_renew,omitempty"`
	Renewals    int       `json:"renewals,omitempty"`
	Attempts    int       `json:"attempts,omitempty"`
	NextAttempt time.Time `json:"next_attempt,omitempty"`
	RenewAfter  time.Time `json:"renew_after,omitempty"`
}

type certificateStore struct {
	sync.Mutex
	path       string
	Items      map[string]certificateRecord `json:"items"`
	Settings   acmeSettings                 `json:"settings"`
	Challenges map[string]string            `json:"-"` // token -> keyAuth
	certs      map[string]*tls.Certificate  `json:"-"`
	issuing    map[string]bool
	email      string
	directory  string
}

func loadCertificates(dir string) *certificateStore {
	d := &certificateStore{
		path: filepath.Join(dir, "certificates.json"), Items: map[string]certificateRecord{},
		Challenges: map[string]string{}, certs: map[string]*tls.Certificate{}, issuing: map[string]bool{},
		email:     strings.TrimSpace(os.Getenv("CLOFIX_ACME_EMAIL")),
		directory: strings.TrimSpace(os.Getenv("CLOFIX_ACME_DIRECTORY")),
	}
	if d.directory == "" {
		d.directory = acme.LetsEncryptURL
	}
	b, err := os.ReadFile(d.path)
	if err == nil {
		_ = json.Unmarshal(b, d)
	}
	if d.Items == nil {
		d.Items = map[string]certificateRecord{}
	}
	return d
}

func (d *certificateStore) save() error {
	b, err := json.MarshalIndent(struct {
		Items    map[string]certificateRecord `json:"items"`
		Settings acmeSettings                 `json:"settings"`
	}{Items: d.Items, Settings: d.Settings}, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, d.path)
}

func (s *Server) certificateRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/certificates", s.auth(s.listCertificates))
	m.HandleFunc("POST /api/certificates", s.auth(s.requestCertificate))
	m.HandleFunc("DELETE /api/certificates/{domain}", s.auth(s.deleteCertificate))
	m.HandleFunc("POST /api/certificates/{domain}/renew", s.auth(s.renewCertificate))
	m.HandleFunc("PUT /api/certificates/{domain}/auto-renew", s.auth(s.setCertificateAutoRenew))
	m.HandleFunc("PUT /api/certificates/settings", s.auth(s.saveCertificateSettings))
}

func (s *Server) listCertificates(w http.ResponseWriter, r *http.Request) {
	d := s.certificates
	d.Lock()
	all := make([]certificateRecord, 0, len(d.Items))
	window := time.Duration(d.Settings.renewDays()) * 24 * time.Hour
	for _, item := range d.Items {
		if item.State == "issued" && !item.Expires.IsZero() {
			if item.Issuer == "internal" {
				item.RenewAfter = item.Expires.Add(-certInternalRenewWindow)
			} else {
				item.RenewAfter = item.Expires.Add(-window)
			}
		}
		all = append(all, item)
	}
	acmeEmail, _, _ := d.acmeConfig()
	email := acmeEmail != ""
	d.Unlock()
	items := make([]certificateRecord, 0, len(all))
	for _, item := range all {
		if s.canAccessCertificate(r, item) {
			items = append(items, item)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Domain < items[j].Domain })
	writeJSON(w, 200, map[string]any{
		"items": items, "acme_email_configured": email, "zone": s.dnsZoneDomain(),
		"settings": s.certificateSettingsView(r),
		"note":     "Pick a VPS, Docker app, CKS cluster/service/ingress, managed app or ALB and a hostname. The controller routes that name to the resource on :80 and :443. Names in the CloFix zone are signed at once by the CloFix internal CA; public names get a Let's Encrypt certificate via HTTP-01 (point A/AAAA at this controller and open TCP 80 to the internet), renewed automatically before expiry.",
	})
}

// certificateResource maps a certificate target to its DNS resource kind.
func certificateResource(target string) string {
	switch target {
	case "alb":
		return "lb"
	case "managed-app":
		return "app"
	}
	return target
}

func (s *Server) canAccessCertificate(r *http.Request, rec certificateRecord) bool {
	if principalFrom(r).Kind == "admin" {
		return true
	}
	return rec.ResourceID != "" && s.canAccessDNSTarget(r, certificateResource(rec.Target), rec.ResourceID)
}

func (s *Server) inDNSZone(host string) bool {
	zone := s.dnsZoneDomain()
	return zone != "" && (host == zone || strings.HasSuffix(host, "."+zone))
}

// certificateBinding returns the resource a hostname was attached to on the Certificates page.
func (s *Server) certificateBinding(host string) (certificateRecord, bool) {
	if s.certificates == nil {
		return certificateRecord{}, false
	}
	host = canonicalCloFixName(host)
	s.certificates.Lock()
	rec, ok := s.certificates.Items[host]
	s.certificates.Unlock()
	return rec, ok && rec.ResourceID != ""
}

func (s *Server) certificateHTTPPort(host string) (int, bool) {
	rec, ok := s.certificateBinding(host)
	if !ok || rec.Target == "alb" {
		return 0, false
	}
	if p := s.publishHTTPPort(dnsRecord{Resource: certificateResource(rec.Target), ResourceID: rec.ResourceID, Port: rec.Port}); p > 0 {
		return p, true
	}
	return 0, false
}

func (s *Server) requestCertificate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain     string `json:"domain"`
		Target     string `json:"target"`
		ResourceID string `json:"resource_id"`
		Port       int    `json:"port"`
		Issuer     string `json:"issuer"` // auto | letsencrypt | internal
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in) != nil {
		fail(w, 400, "invalid certificate request")
		return
	}
	domain := strings.ToLower(strings.TrimSpace(in.Domain))
	if !validALBDomain(domain) {
		fail(w, 400, "enter a valid DNS hostname")
		return
	}
	target := strings.ToLower(strings.TrimSpace(in.Target))
	if target == "app" {
		target = "managed-app"
	}
	switch target {
	case "alb", "managed-app", "docker", "vps", "cks":
	default:
		fail(w, 400, "target must be vps, docker, cks, managed-app or alb")
		return
	}
	resourceID := strings.TrimSpace(in.ResourceID)
	if resourceID == "" {
		fail(w, 400, "resource_id is required")
		return
	}
	if in.Port < 0 || in.Port > 65535 {
		fail(w, 400, "port must be between 1 and 65535, or empty for the default")
		return
	}
	resource := certificateResource(target)
	t, ok := dnsFindTarget(s.dnsTargets(), resource, resourceID)
	if !ok || !s.canAccessDNSTarget(r, resource, resourceID) {
		fail(w, 404, target+" resource not found")
		return
	}
	internal := s.inDNSZone(domain)
	if target == "alb" {
		s.balancers.Lock()
		b := s.balancers.Items[resourceID]
		found := false
		if b != nil {
			for _, d := range b.Domains {
				found = found || d == domain
			}
		}
		nlb := b == nil || b.Mode == "nlb"
		s.balancers.Unlock()
		if nlb {
			fail(w, 404, "ALB not found")
			return
		}
		if !found && !internal {
			fail(w, 400, "attach the domain to the ALB before requesting a certificate")
			return
		}
	}
	port := in.Port
	if port == 0 && (target == "docker" || target == "managed-app") {
		port = t.Port
	}
	if _, served := s.dnsServedZone(domain); internal || served {
		if msg := s.dnsNameConflict(domain, resource, resourceID); msg != "" {
			fail(w, 409, msg)
			return
		}
	}
	switch strings.ToLower(strings.TrimSpace(in.Issuer)) {
	case "", "auto":
	case "letsencrypt", "acme":
		if internal {
			fail(w, 400, "Let's Encrypt only issues for public domains; names in "+s.dnsZoneDomain()+" use the CloFix internal CA")
			return
		}
	case "internal":
		if !internal {
			fail(w, 400, "the CloFix internal CA only signs names in "+s.dnsZoneDomain()+"; use Let's Encrypt for public domains")
			return
		}
	default:
		fail(w, 400, "issuer must be auto, letsencrypt or internal")
		return
	}
	d := s.certificates
	d.Lock()
	prev, had := d.Items[domain]
	email, _, staging := d.acmeConfig()
	d.Unlock()
	if had && (prev.Target != target || prev.ResourceID != resourceID) && !s.canAccessCertificate(r, prev) {
		fail(w, 409, domain+" is already attached to another resource")
		return
	}
	issuer := "acme"
	if internal {
		issuer, staging = "internal", false
	} else if email == "" {
		fail(w, 409, "set a Let's Encrypt email on the Certificates page (or CLOFIX_ACME_EMAIL) before issuing public certificates")
		return
	}
	d.Lock()
	rec := certificateRecord{Domain: domain, Target: target, ResourceID: resourceID, Port: port, Issuer: issuer, Staging: staging, State: "pending", Updated: time.Now().UTC()}
	if had {
		rec.NoAutoRenew, rec.Renewals = prev.NoAutoRenew, prev.Renewals
		if prev.State == "issued" && prev.Issuer == issuer {
			rec.State, rec.Issued, rec.Expires = "issued", prev.Issued, prev.Expires
		}
	}
	d.Items[domain] = rec
	delete(d.certs, domain)
	_ = d.save()
	d.Unlock()
	s.audit(r, "certificate.request", domain, target+":"+resourceID, map[string]any{"issuer": issuer, "port": port})
	if internal {
		rec = s.issueInternalCertificate(domain)
		writeJSON(w, 201, map[string]any{"certificate": rec, "queued": false})
		return
	}
	go s.issueCertificate(domain)
	writeJSON(w, 202, map[string]any{"certificate": rec, "queued": true})
}

// dnsNameConflict reports when a zone name already has DNS records for a different resource,
// since those records win over the certificate binding when routing.
func (s *Server) dnsNameConflict(domain, resource, resourceID string) string {
	_ = s.refreshDNS()
	s.dns.Lock()
	defer s.dns.Unlock()
	for _, rec := range s.dns.Records {
		if rec.Name != domain {
			continue
		}
		if rec.Resource == resource && rec.ResourceID == resourceID {
			continue
		}
		owner := rec.Resource
		if rec.ResourceID != "" {
			owner += " " + rec.ResourceID
		}
		return domain + " already has a " + rec.Type + " record for " + owner + "; pick another name or change that record"
	}
	return ""
}

func (s *Server) issueInternalCertificate(domain string) certificateRecord {
	d := s.certificates
	cert, err := s.zoneCertificate(domain)
	d.Lock()
	defer d.Unlock()
	rec := d.Items[domain]
	now := time.Now().UTC()
	rec.Updated = now
	if err != nil {
		rec.State, rec.Error = "failed", err.Error()
		rec.Attempts++
		rec.NextAttempt = now.Add(certRetryBackoff(rec.Attempts))
	} else {
		if cert.Leaf != nil && !cert.Leaf.NotAfter.Equal(rec.Expires) {
			if !rec.Expires.IsZero() {
				rec.Renewals++
			}
			rec.Issued, rec.Expires = cert.Leaf.NotBefore.UTC(), cert.Leaf.NotAfter.UTC()
		}
		rec.State, rec.Error, rec.Attempts, rec.NextAttempt = "issued", "", 0, time.Time{}
	}
	d.Items[domain] = rec
	_ = d.save()
	return rec
}

func (s *Server) deleteCertificate(w http.ResponseWriter, r *http.Request) {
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
	delete(d.Items, domain)
	delete(d.certs, domain)
	_ = d.save()
	dir := filepath.Join(filepath.Dir(d.path), "certs")
	_ = os.Remove(filepath.Join(dir, domain+".crt"))
	_ = os.Remove(filepath.Join(dir, domain+".key"))
	d.Unlock()
	s.audit(r, "certificate.delete", domain, rec.Target+":"+rec.ResourceID, nil)
	writeJSON(w, 200, map[string]string{"deleted": domain})
}

func (s *Server) issueCertificate(domain string) {
	d := s.certificates
	d.Lock()
	if d.issuing[domain] {
		d.Unlock()
		return
	}
	d.issuing[domain] = true
	email, directory, staging := d.acmeConfig()
	d.Unlock()
	defer func() {
		d.Lock()
		delete(d.issuing, domain)
		d.Unlock()
	}()
	// A failed renewal keeps serving the current certificate until it actually expires.
	failRec := func(msg string) {
		d.Lock()
		rec, ok := d.Items[domain]
		if !ok {
			d.Unlock()
			return
		}
		now := time.Now().UTC()
		rec.Error, rec.Updated = msg, now
		rec.Attempts++
		rec.NextAttempt = now.Add(certRetryBackoff(rec.Attempts))
		if rec.State == "issued" && rec.Expires.After(now) {
			rec.Error = "renewal failed (current certificate still valid): " + msg
		} else {
			rec.State = "failed"
		}
		d.Items[domain] = rec
		_ = d.save()
		d.Unlock()
		log.Printf("certificate %s: %s", domain, msg)
	}
	if email == "" {
		failRec("Let's Encrypt email not configured")
		return
	}
	key, err := d.accountKey()
	if err != nil {
		failRec("ACME account key: " + err.Error())
		return
	}
	client := &acme.Client{Key: key, DirectoryURL: directory}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := acmeRegister(ctx, client, email); err != nil {
		failRec("ACME register: " + err.Error())
		return
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		failRec("ACME order: " + err.Error())
		return
	}
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			failRec(err.Error())
			return
		}
		var challenge *acme.Challenge
		for i := range authz.Challenges {
			if authz.Challenges[i].Type == "http-01" {
				challenge = authz.Challenges[i]
				break
			}
		}
		if challenge == nil {
			failRec("HTTP-01 challenge unavailable")
			return
		}
		resp, err := client.HTTP01ChallengeResponse(challenge.Token)
		if err != nil {
			failRec(err.Error())
			return
		}
		d.Lock()
		d.Challenges[challenge.Token] = resp
		d.Unlock()
		defer func(token string) {
			d.Lock()
			delete(d.Challenges, token)
			d.Unlock()
		}(challenge.Token)
		if _, err := client.Accept(ctx, challenge); err != nil {
			failRec("ACME accept: " + err.Error())
			return
		}
		if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
			failRec("ACME authorization: " + err.Error())
			return
		}
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		failRec(err.Error())
		return
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{domain}}, certKey)
	if err != nil {
		failRec(err.Error())
		return
	}
	ders, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		failRec("ACME finalize: " + err.Error())
		return
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil {
		failRec(err.Error())
		return
	}
	var pemCert strings.Builder
	for _, der := range ders {
		_ = pem.Encode(&pemCert, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		failRec(err.Error())
		return
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair([]byte(pemCert.String()), keyPEM)
	if err != nil {
		failRec(err.Error())
		return
	}
	dir := filepath.Join(filepath.Dir(d.path), "certs")
	_ = os.MkdirAll(dir, 0700)
	_ = os.WriteFile(filepath.Join(dir, domain+".crt"), []byte(pemCert.String()), 0600)
	_ = os.WriteFile(filepath.Join(dir, domain+".key"), keyPEM, 0600)
	d.Lock()
	d.certs[domain] = &pair
	rec, ok := d.Items[domain]
	if !ok {
		delete(d.certs, domain)
		d.Unlock()
		return
	}
	if rec.State == "issued" && !rec.Expires.IsZero() {
		rec.Renewals++
	}
	now := time.Now().UTC()
	rec.State, rec.Error, rec.Issued, rec.Expires, rec.Updated = "issued", "", now, leaf.NotAfter.UTC(), now
	rec.Staging, rec.Attempts, rec.NextAttempt = staging, 0, time.Time{}
	d.Items[domain] = rec
	_ = d.save()
	d.Unlock()
}

func (s *Server) serveACMEChallenge(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		return false
	}
	token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return true
	}
	s.certificates.Lock()
	resp := s.certificates.Challenges[token]
	s.certificates.Unlock()
	if resp == "" {
		http.NotFound(w, r)
		return true
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(resp))
	return true
}

func (s *Server) ServeHTTPSNames(addr string) {
	if addr == "" {
		return
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("HTTPS names listen %s: %v", addr, err)
		return
	}
	log.Printf("HTTPS names on %s (ACME certificates, else CloFix zone CA)", addr)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.getNamedCertificate, NextProtos: []string{"h2", "http/1.1"}}
	srv := &http.Server{Handler: http.HandlerFunc(s.serveNamedHTTP), ReadHeaderTimeout: 5 * time.Second, TLSConfig: cfg}
	_ = srv.Serve(tls.NewListener(ln, cfg))
}

func (s *Server) getNamedCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if s.certificates != nil {
		if cert, err := s.getACMECertificate(hello); err == nil {
			return cert, nil
		}
	}
	return s.zoneCertificate(hello.ServerName)
}

func (s *Server) getACMECertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.ToLower(strings.TrimSpace(hello.ServerName))
	s.certificates.Lock()
	defer s.certificates.Unlock()
	if rec, ok := s.certificates.Items[host]; !ok || rec.Issuer == "internal" {
		return nil, os.ErrNotExist
	}
	if cert := s.certificates.certs[host]; cert != nil {
		return cert, nil
	}
	dir := filepath.Join(filepath.Dir(s.certificates.path), "certs")
	crt, err := os.ReadFile(filepath.Join(dir, host+".crt"))
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(filepath.Join(dir, host+".key"))
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return nil, err
	}
	s.certificates.certs[host] = &pair
	return &pair, nil
}
