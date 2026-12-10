package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	dnsDomainVerifyLabel = "_clofix-challenge"
	dnsDomainLimit       = 50
)

// dnsDomain is a customer domain served next to the CloFix zone. Domains added by
// platform admins are active at once; others serve only after the TXT check passes,
// so nobody can answer for a domain they do not control.
type dnsDomain struct {
	Name       string    `json:"name"`
	Owner      string    `json:"owner,omitempty"` // account id
	AddedBy    string    `json:"added_by,omitempty"`
	Token      string    `json:"verify_token"`
	Verified   bool      `json:"verified"`
	VerifiedAt time.Time `json:"verified_at,omitempty"`
	Checked    time.Time `json:"checked,omitempty"`
	CheckError string    `json:"check_error,omitempty"`
	// Mirror answers <name>.<domain> with the record for <name>.<zone>, so every
	// automatic VPS, ALB, CKS, app and Docker name also works under this domain.
	Mirror  bool      `json:"mirror"`
	Created time.Time `json:"created"`
	// Delegated is true once public DNS lists our nameservers for the domain.
	Delegated bool `json:"delegated,omitempty"`
}

func publicResolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, network, "1.1.1.1:53")
		if err != nil {
			return d.DialContext(ctx, network, "8.8.8.8:53")
		}
		return conn, nil
	}}
}

var dnsVerifyLookupTXT = func(ctx context.Context, name string) ([]string, error) {
	return publicResolver().LookupTXT(ctx, name)
}

var dnsVerifyLookupNS = func(ctx context.Context, name string) ([]string, error) {
	recs, err := publicResolver().LookupNS(ctx, name)
	out := make([]string, 0, len(recs))
	for _, ns := range recs {
		out = append(out, strings.ToLower(strings.TrimSuffix(ns.Host, ".")))
	}
	return out, err
}

// nameservers are the hosts customers enter at their registrar. Caller holds d's lock.
func (d *dnsStore) nameservers() []string {
	if len(d.Zone.Nameservers) > 0 {
		return d.Zone.Nameservers
	}
	if env := strings.TrimSpace(envOr("CLOFIX_DNS_NAMESERVERS", "")); env != "" {
		var out []string
		for _, n := range strings.Split(env, ",") {
			if n = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(n, "."))); validDNSZone(n) {
				out = append(out, n)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return []string{"ns1." + d.Zone.Domain, "ns2." + d.Zone.Domain}
}

func (s *Server) dnsNameservers() []string {
	s.dns.Lock()
	defer s.dns.Unlock()
	return append([]string(nil), s.dns.nameservers()...)
}

func dnsUnder(name, zone string) bool {
	return zone != "" && (name == zone || strings.HasSuffix(name, "."+zone))
}

// domainFor returns the customer domain that contains name (longest match). Caller holds d's lock.
func (d *dnsStore) domainFor(name string) (dnsDomain, bool) {
	var best dnsDomain
	for _, dom := range d.Domains {
		if dnsUnder(name, dom.Name) && len(dom.Name) > len(best.Name) {
			best = dom
		}
	}
	return best, best.Name != ""
}

// dnsServedZone returns the apex that answers name: the CloFix zone or a verified domain.
func (s *Server) dnsServedZone(name string) (string, bool) {
	s.dns.Lock()
	defer s.dns.Unlock()
	if dom, ok := s.dns.domainFor(name); ok {
		return dom.Name, dom.Verified
	}
	if dnsUnder(name, s.dns.Zone.Domain) {
		return s.dns.Zone.Domain, true
	}
	return "", false
}

// dnsUnverifiedName reports names inside a domain that has not passed verification.
func (s *Server) dnsUnverifiedName(name string) bool {
	s.dns.Lock()
	defer s.dns.Unlock()
	dom, ok := s.dns.domainFor(name)
	return ok && !dom.Verified
}

// dnsMirrorName maps a name in a mirroring domain to the same name in the CloFix zone.
func (s *Server) dnsMirrorName(name string) (mirrored, domain, zone string) {
	s.dns.Lock()
	defer s.dns.Unlock()
	dom, ok := s.dns.domainFor(name)
	if !ok || !dom.Verified || !dom.Mirror {
		return "", "", ""
	}
	zone = s.dns.Zone.Domain
	if name == dom.Name {
		return zone, dom.Name, zone
	}
	return strings.TrimSuffix(name, "."+dom.Name) + "." + zone, dom.Name, zone
}

func dnsRezone(name, from, to string) string {
	name = strings.TrimSuffix(name, ".")
	if name == from {
		return to
	}
	if strings.HasSuffix(name, "."+from) {
		return strings.TrimSuffix(name, "."+from) + "." + to
	}
	return name
}

func (s *Server) canManageDNSDomain(p iamPrincipal, dom dnsDomain) bool {
	if dockerPlatformAdmin(p) {
		return true
	}
	return dom.Owner != "" && s.canAccessAccount(p, dom.Owner)
}

func dnsDomainView(dom dnsDomain, ns []string) map[string]any {
	return map[string]any{
		"name": dom.Name, "owner": dom.Owner, "verified": dom.Verified, "verified_at": dom.VerifiedAt,
		"checked": dom.Checked, "check_error": dom.CheckError, "mirror": dom.Mirror, "created": dom.Created,
		"verify_name": dnsDomainVerifyLabel + "." + dom.Name, "verify_value": "clofix-verify=" + dom.Token,
		"nameservers": ns, "delegated": dom.Delegated,
	}
}

// dnsDomainsFor lists domains visible to the caller. Caller holds d's lock.
func (s *Server) dnsDomainsFor(r *http.Request, d *dnsStore) []map[string]any {
	p := principalFrom(r)
	out := []map[string]any{}
	names := make([]string, 0, len(d.Domains))
	for name := range d.Domains {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if dom := d.Domains[name]; s.canManageDNSDomain(p, dom) {
			out = append(out, dnsDomainView(dom, d.nameservers()))
		}
	}
	return out
}

func (s *Server) addDNSDomain(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string `json:"name"`
		Mirror bool   `json:"mirror"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&in) != nil {
		fail(w, 400, "invalid json")
		return
	}
	p := principalFrom(r)
	admin := dockerPlatformAdmin(p)
	name := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(in.Name, ".")))
	if !validDNSZone(name) || net.ParseIP(name) != nil {
		fail(w, 400, "enter a domain such as example.com")
		return
	}
	if in.Mirror && !admin {
		fail(w, 403, "only platform administrators can mirror automatic records")
		return
	}
	owner := p.AccountID
	if owner == "" && !admin {
		fail(w, 403, "your user has no account to own the domain")
		return
	}
	d := s.dns
	d.Lock()
	defer d.Unlock()
	if dnsUnder(name, d.Zone.Domain) || dnsUnder(d.Zone.Domain, name) {
		fail(w, 409, name+" overlaps the CloFix zone "+d.Zone.Domain)
		return
	}
	for _, dom := range d.Domains {
		if dnsUnder(name, dom.Name) || dnsUnder(dom.Name, name) {
			fail(w, 409, name+" overlaps the existing domain "+dom.Name)
			return
		}
	}
	mine := 0
	for _, dom := range d.Domains {
		if dom.Owner == owner {
			mine++
		}
	}
	if mine >= dnsDomainLimit {
		fail(w, 409, "domain limit reached")
		return
	}
	now := time.Now().UTC()
	dom := dnsDomain{Name: name, Owner: owner, AddedBy: p.Email, Token: randHex(16), Verified: admin, Mirror: in.Mirror, Created: now}
	if admin {
		dom.VerifiedAt = now
	}
	if d.Domains == nil {
		d.Domains = map[string]dnsDomain{}
	}
	d.Domains[name] = dom
	if err := d.save(); err != nil {
		delete(d.Domains, name)
		fail(w, 500, "could not save domain")
		return
	}
	s.audit(r, "dns.domain.add", name, owner, map[string]any{"verified": dom.Verified, "mirror": dom.Mirror})
	writeJSON(w, 201, map[string]any{"domain": dnsDomainView(dom, d.nameservers())})
}

func (s *Server) updateDNSDomain(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mirror bool `json:"mirror"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in) != nil {
		fail(w, 400, "invalid json")
		return
	}
	p := principalFrom(r)
	name := strings.ToLower(r.PathValue("name"))
	d := s.dns
	d.Lock()
	defer d.Unlock()
	dom, ok := d.Domains[name]
	if !ok || !s.canManageDNSDomain(p, dom) {
		fail(w, 404, "domain not found")
		return
	}
	if in.Mirror && !dockerPlatformAdmin(p) {
		fail(w, 403, "only platform administrators can mirror automatic records")
		return
	}
	prev := dom
	dom.Mirror = in.Mirror
	d.Domains[name] = dom
	if err := d.save(); err != nil {
		d.Domains[name] = prev
		fail(w, 500, "could not save domain")
		return
	}
	s.audit(r, "dns.domain.update", name, dom.Owner, map[string]any{"mirror": dom.Mirror})
	writeJSON(w, 200, map[string]any{"domain": dnsDomainView(dom, d.nameservers())})
}

func (s *Server) verifyDNSDomain(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	name := strings.ToLower(r.PathValue("name"))
	d := s.dns
	d.Lock()
	dom, ok := d.Domains[name]
	d.Unlock()
	if !ok || !s.canManageDNSDomain(p, dom) {
		fail(w, 404, "domain not found")
		return
	}
	ours := map[string]bool{}
	for _, n := range s.dnsNameservers() {
		ours[n] = true
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	delegated := false
	nsList, nsErr := dnsVerifyLookupNS(ctx, name)
	for _, n := range nsList {
		delegated = delegated || ours[n]
	}
	txtOK := false
	if !dom.Verified && !delegated {
		want := "clofix-verify=" + dom.Token
		txts, _ := dnsVerifyLookupTXT(ctx, dnsDomainVerifyLabel+"."+name)
		for _, t := range txts {
			txtOK = txtOK || strings.TrimSpace(t) == want
		}
	}
	checkErr := ""
	if !delegated {
		current := "none found"
		if len(nsList) > 0 {
			current = strings.Join(nsList, ", ")
		} else if nsErr != nil {
			current = "lookup failed"
		}
		checkErr = "nameservers are not pointing here yet (currently: " + current + ")"
	}
	d.Lock()
	defer d.Unlock()
	dom, ok = d.Domains[name]
	if !ok {
		fail(w, 404, "domain not found")
		return
	}
	now := time.Now().UTC()
	dom.Checked, dom.Delegated = now, delegated
	dom.CheckError = checkErr
	if (delegated || txtOK) && !dom.Verified {
		dom.Verified, dom.VerifiedAt = true, now
	}
	if dom.Verified && txtOK {
		dom.CheckError = ""
	}
	d.Domains[name] = dom
	_ = d.save()
	if dom.Verified {
		s.audit(r, "dns.domain.verify", name, dom.Owner, nil)
	}
	writeJSON(w, 200, map[string]any{"domain": dnsDomainView(dom, d.nameservers())})
}

func (s *Server) deleteDNSDomain(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	name := strings.ToLower(r.PathValue("name"))
	d := s.dns
	d.Lock()
	defer d.Unlock()
	dom, ok := d.Domains[name]
	if !ok || !s.canManageDNSDomain(p, dom) {
		fail(w, 404, "domain not found")
		return
	}
	removed := map[string]dnsRecord{}
	for id, rec := range d.Records {
		if rec.Source != "auto" && dnsUnder(rec.Name, name) {
			removed[id] = rec
			delete(d.Records, id)
		}
	}
	delete(d.Domains, name)
	if err := d.save(); err != nil {
		d.Domains[name] = dom
		for id, rec := range removed {
			d.Records[id] = rec
		}
		fail(w, 500, "could not delete domain")
		return
	}
	s.audit(r, "dns.domain.delete", name, dom.Owner, map[string]any{"records": len(removed)})
	writeJSON(w, 200, map[string]any{"deleted": name, "records": len(removed)})
}

// dnsRecordZone resolves where a new record lives and whether the caller may write there.
// Caller holds d's lock.
func (s *Server) dnsRecordZone(r *http.Request, d *dnsStore, zone, name string) (string, int, string) {
	zone = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(zone, ".")))
	if zone == "" {
		zone = d.Zone.Domain
		if dom, ok := d.domainFor(strings.ToLower(strings.TrimSpace(strings.TrimSuffix(name, ".")))); ok {
			zone = dom.Name
		}
	}
	if zone != d.Zone.Domain {
		if _, ok := d.Domains[zone]; !ok {
			return "", 404, "domain " + zone + " is not added on the Zone page"
		}
	}
	abs := dnsAbsoluteName(name, zone)
	if dom, ok := d.domainFor(abs); ok {
		if !s.canManageDNSDomain(principalFrom(r), dom) {
			return "", 403, "you do not manage " + dom.Name
		}
		return abs, 0, ""
	}
	if !dnsUnder(abs, d.Zone.Domain) {
		return "", 400, abs + " is outside " + d.Zone.Domain + "; add the domain on the Zone page first"
	}
	return abs, 0, ""
}

// canEditDNSRecordName guards edits and deletes of records inside customer domains.
// Caller holds d's lock.
func (s *Server) canEditDNSRecordName(r *http.Request, d *dnsStore, name string) bool {
	dom, ok := d.domainFor(name)
	return !ok || s.canManageDNSDomain(principalFrom(r), dom)
}
