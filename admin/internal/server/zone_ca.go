package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// zoneCA issues TLS certificates for names inside the controller DNS zone, which public
// CAs cannot cover (.internal). The root is name-constrained to the zone, so trusting it
// cannot vouch for any other domain.
type zoneCA struct {
	mu     sync.Mutex
	zone   string
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pem    []byte
	leaves map[string]*tls.Certificate
}

const zoneLeafLifetime = 90 * 24 * time.Hour

func zoneCASerial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

func loadOrCreateZoneCA(dir, zone string) (*zoneCA, error) {
	dir = filepath.Join(dir, "zone-ca", zone)
	crtPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	ca := &zoneCA{zone: zone, leaves: map[string]*tls.Certificate{}}
	if crt, err := os.ReadFile(crtPath); err == nil {
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		cb, _ := pem.Decode(crt)
		kb, _ := pem.Decode(keyPEM)
		if cb == nil || kb == nil {
			return nil, fmt.Errorf("zone CA files in %s are corrupt", dir)
		}
		if ca.cert, err = x509.ParseCertificate(cb.Bytes); err != nil {
			return nil, err
		}
		if ca.key, err = x509.ParseECPrivateKey(kb.Bytes); err != nil {
			return nil, err
		}
		ca.pem = crt
		return ca, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:                zoneCASerial(),
		Subject:                     pkix.Name{CommonName: "CloFix Internal CA (" + zone + ")", Organization: []string{"CloFix"}},
		NotBefore:                   time.Now().Add(-time.Hour),
		NotAfter:                    time.Now().AddDate(10, 0, 0),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{zone},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	ca.pem = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(crtPath, ca.pem, 0o644); err != nil {
		return nil, err
	}
	ca.cert, _ = x509.ParseCertificate(der)
	ca.key = key
	return ca, nil
}

func (ca *zoneCA) leaf(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c := ca.leaves[host]; c != nil && time.Until(c.Leaf.NotAfter) > 7*24*time.Hour {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: zoneCASerial(),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(zoneLeafLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key, Leaf: leaf}
	ca.leaves[host] = c
	return c, nil
}

// zoneAuthority returns the CA for the current zone, creating it on first use.
func (s *Server) zoneAuthority() (*zoneCA, error) {
	zone := s.dnsZoneDomain()
	s.zoneCAMu.Lock()
	defer s.zoneCAMu.Unlock()
	if s.zoneCA != nil && s.zoneCA.zone == zone {
		return s.zoneCA, nil
	}
	ca, err := loadOrCreateZoneCA(filepath.Dir(s.dns.file), zone)
	if err != nil {
		return nil, err
	}
	s.zoneCA = ca
	return ca, nil
}

// zoneCertificate issues a certificate for host when it is a served name inside the zone.
func (s *Server) zoneCertificate(host string) (*tls.Certificate, error) {
	host = canonicalCloFixName(host)
	zone := s.dnsZoneDomain()
	if host == "" || (host != zone && !strings.HasSuffix(host, "."+zone)) {
		return nil, fmt.Errorf("no certificate for %q", host)
	}
	if _, ok := s.namedHTTPPort(host); !ok {
		if _, ok := s.namedLoadBalancer(host); !ok {
			return nil, fmt.Errorf("no CloFix service named %q", host)
		}
	}
	ca, err := s.zoneAuthority()
	if err != nil {
		return nil, err
	}
	return ca.leaf(host)
}

func (s *Server) downloadZoneCA(w http.ResponseWriter, r *http.Request) {
	ca, err := s.zoneAuthority()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="clofix-internal-ca-`+ca.zone+`.crt"`)
	_, _ = w.Write(ca.pem)
}
