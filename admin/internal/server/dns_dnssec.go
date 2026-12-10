package server

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	dnssecInsecure = iota
	dnssecSecure
	dnssecBogus
)

// IANA root zone KSK trust anchors: KSK-2017 (20326) and KSK-2024 (38696).
var rootTrustAnchorDS = []string{
	". 172800 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
	". 172800 IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
}

func rootTrustAnchors() []*dns.DS {
	out := []*dns.DS{}
	for _, s := range rootTrustAnchorDS {
		if rr, err := dns.NewRR(s); err == nil {
			out = append(out, rr.(*dns.DS))
		}
	}
	return out
}

func rootTrustAnchorStrings() []string {
	out := []string{}
	for _, ds := range rootTrustAnchors() {
		out = append(out, fmt.Sprintf("%d %s %s", ds.KeyTag, dns.AlgorithmToString[ds.Algorithm], ds.Digest[:16]+"…"))
	}
	return out
}

type dnssecZone struct {
	state   int
	notCut  bool
	nx      bool
	keys    []*dns.DNSKEY
	reason  string
	expires time.Time
}

type dnssecValidator struct {
	anchors []*dns.DS
	query   func(name string, qtype uint16) (*dns.Msg, error)
	now     func() time.Time
	mu      sync.Mutex
	zones   map[string]dnssecZone
}

func newDNSSECValidator(anchors []*dns.DS, query func(string, uint16) (*dns.Msg, error)) *dnssecValidator {
	return &dnssecValidator{anchors: anchors, query: query, now: time.Now, zones: map[string]dnssecZone{}}
}

func (v *dnssecValidator) cached(name string) (dnssecZone, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	z, ok := v.zones[name]
	if !ok || v.now().After(z.expires) {
		return dnssecZone{}, false
	}
	return z, true
}

func (v *dnssecValidator) store(name string, z dnssecZone) dnssecZone {
	ttl := time.Hour
	if z.state == dnssecBogus {
		ttl = time.Minute
	}
	z.expires = v.now().Add(ttl)
	v.mu.Lock()
	if len(v.zones) > 50000 {
		v.zones = map[string]dnssecZone{}
	}
	v.zones[name] = z
	v.mu.Unlock()
	return z
}

func dnsRRSet(rrs []dns.RR, name string, t uint16) []dns.RR {
	out := []dns.RR{}
	for _, rr := range rrs {
		h := rr.Header()
		if h.Rrtype == t && strings.EqualFold(h.Name, name) {
			out = append(out, rr)
		}
	}
	return out
}

func dnsSigs(rrs []dns.RR, name string, covered uint16) []*dns.RRSIG {
	out := []*dns.RRSIG{}
	for _, rr := range rrs {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == covered && strings.EqualFold(sig.Hdr.Name, name) {
			out = append(out, sig)
		}
	}
	return out
}

// verifyWith reports whether one of sigs over rrset validates with one of keys.
func (v *dnssecValidator) verifyWith(rrset []dns.RR, sigs []*dns.RRSIG, keys []*dns.DNSKEY) error {
	if len(rrset) == 0 {
		return fmt.Errorf("empty RRset")
	}
	if len(sigs) == 0 {
		return fmt.Errorf("missing RRSIG for %s %s", rrset[0].Header().Name, dns.TypeToString[rrset[0].Header().Rrtype])
	}
	last := fmt.Errorf("no DNSKEY matches RRSIG")
	for _, sig := range sigs {
		if !sig.ValidityPeriod(v.now()) {
			last = fmt.Errorf("RRSIG for %s expired or not yet valid", sig.Hdr.Name)
			continue
		}
		for _, k := range keys {
			if k.KeyTag() != sig.KeyTag || k.Algorithm != sig.Algorithm || !strings.EqualFold(k.Hdr.Name, sig.SignerName) {
				continue
			}
			if err := sig.Verify(k, rrset); err == nil {
				return nil
			} else {
				last = fmt.Errorf("RRSIG for %s does not verify: %v", sig.Hdr.Name, err)
			}
		}
	}
	return last
}

func dnsKeys(rrs []dns.RR) []*dns.DNSKEY {
	out := []*dns.DNSKEY{}
	for _, rr := range rrs {
		if k, ok := rr.(*dns.DNSKEY); ok {
			out = append(out, k)
		}
	}
	return out
}

// zoneKeysFromDS fetches zone's DNSKEY set and accepts it only when a key matching
// one of the trusted DS records signs the whole set.
func (v *dnssecValidator) zoneKeysFromDS(zone string, ds []*dns.DS) ([]*dns.DNSKEY, error) {
	m, err := v.query(zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, fmt.Errorf("DNSKEY %s: %v", zone, err)
	}
	set := dnsRRSet(m.Answer, zone, dns.TypeDNSKEY)
	keys := dnsKeys(set)
	if len(keys) == 0 {
		return nil, fmt.Errorf("zone %s has DS but no DNSKEY", zone)
	}
	trusted := []*dns.DNSKEY{}
	for _, k := range keys {
		for _, d := range ds {
			if k.KeyTag() != d.KeyTag || k.Algorithm != d.Algorithm {
				continue
			}
			if got := k.ToDS(d.DigestType); got != nil && strings.EqualFold(got.Digest, d.Digest) {
				trusted = append(trusted, k)
			}
		}
	}
	if len(trusted) == 0 {
		return nil, fmt.Errorf("no DNSKEY in %s matches its DS", zone)
	}
	if err := v.verifyWith(set, dnsSigs(m.Answer, zone, dns.TypeDNSKEY), trusted); err != nil {
		return nil, fmt.Errorf("DNSKEY %s: %v", zone, err)
	}
	return keys, nil
}

func dnssecSupported(alg uint8) bool {
	switch alg {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	}
	return false
}

func (v *dnssecValidator) root() dnssecZone {
	if z, ok := v.cached("."); ok {
		return z
	}
	keys, err := v.zoneKeysFromDS(".", v.anchors)
	if err != nil {
		return v.store(".", dnssecZone{state: dnssecBogus, reason: "root: " + err.Error()})
	}
	return v.store(".", dnssecZone{state: dnssecSecure, keys: keys})
}

// child classifies child below a secure parent: secure (DS + DNSKEY verified),
// insecure (zone cut without DS), not a cut, or nonexistent.
func (v *dnssecValidator) child(child string, parent dnssecZone) dnssecZone {
	if z, ok := v.cached(child); ok {
		return z
	}
	m, err := v.query(child, dns.TypeDS)
	if err != nil {
		return dnssecZone{state: dnssecInsecure, notCut: true, reason: err.Error()}
	}
	if m.Rcode == dns.RcodeNameError {
		return v.store(child, dnssecZone{nx: true})
	}
	set := dnsRRSet(m.Answer, child, dns.TypeDS)
	if len(set) > 0 {
		if err := v.verifyWith(set, dnsSigs(m.Answer, child, dns.TypeDS), parent.keys); err != nil {
			return v.store(child, dnssecZone{state: dnssecBogus, reason: "DS " + child + ": " + err.Error()})
		}
		ds := []*dns.DS{}
		for _, rr := range set {
			if d := rr.(*dns.DS); dnssecSupported(d.Algorithm) {
				ds = append(ds, d)
			}
		}
		if len(ds) == 0 {
			return v.store(child, dnssecZone{state: dnssecInsecure, reason: "unsupported DNSSEC algorithm"})
		}
		keys, err := v.zoneKeysFromDS(child, ds)
		if err != nil {
			return v.store(child, dnssecZone{state: dnssecBogus, reason: err.Error()})
		}
		return v.store(child, dnssecZone{state: dnssecSecure, keys: keys})
	}
	soa, err := v.query(child, dns.TypeSOA)
	if err == nil && len(dnsRRSet(soa.Answer, child, dns.TypeSOA)) > 0 {
		return v.store(child, dnssecZone{state: dnssecInsecure, reason: "unsigned delegation " + child})
	}
	return v.store(child, dnssecZone{notCut: true})
}

// chain walks from the root to name and returns the deepest enclosing zone with its state.
func (v *dnssecValidator) chain(name string) (string, dnssecZone) {
	name = dns.Fqdn(strings.ToLower(name))
	cur, curName := v.root(), "."
	if cur.state != dnssecSecure || name == "." {
		return curName, cur
	}
	labels := dns.SplitDomainName(name)
	for i := len(labels) - 1; i >= 0; i-- {
		child := dns.Fqdn(strings.Join(labels[i:], "."))
		z := v.child(child, cur)
		switch {
		case z.nx:
			return curName, cur
		case z.notCut:
			continue
		case z.state != dnssecSecure:
			return child, z
		}
		cur, curName = z, child
	}
	return curName, cur
}

func dnsGroupRRsets(rrs []dns.RR) [][]dns.RR {
	idx := map[string]int{}
	out := [][]dns.RR{}
	for _, rr := range rrs {
		h := rr.Header()
		if h.Rrtype == dns.TypeRRSIG || h.Rrtype == dns.TypeOPT {
			continue
		}
		k := strings.ToLower(h.Name) + "|" + dns.TypeToString[h.Rrtype]
		if i, ok := idx[k]; ok {
			out[i] = append(out[i], rr)
			continue
		}
		idx[k] = len(out)
		out = append(out, []dns.RR{rr})
	}
	return out
}

func (v *dnssecValidator) rrsetStatus(rrset []dns.RR, section []dns.RR) (int, string) {
	h := rrset[0].Header()
	sigs := dnsSigs(section, h.Name, h.Rrtype)
	if len(sigs) == 0 {
		zone, z := v.chain(h.Name)
		switch z.state {
		case dnssecBogus:
			return dnssecBogus, z.reason
		case dnssecSecure:
			return dnssecBogus, "missing signature for " + h.Name + " in signed zone " + zone
		}
		return dnssecInsecure, ""
	}
	signer := dns.Fqdn(strings.ToLower(sigs[0].SignerName))
	if !dns.IsSubDomain(signer, dns.Fqdn(strings.ToLower(h.Name))) {
		return dnssecBogus, "signer " + signer + " is not a parent of " + h.Name
	}
	zone, z := v.chain(signer)
	if z.state == dnssecBogus {
		return dnssecBogus, z.reason
	}
	if z.state != dnssecSecure || zone != signer {
		return dnssecInsecure, ""
	}
	if err := v.verifyWith(rrset, sigs, z.keys); err != nil {
		return dnssecBogus, err.Error()
	}
	return dnssecSecure, ""
}

// validate classifies an upstream answer. Positive answers need every RRset signed by
// a key chained to the root. Negative answers in validate mode pass without AD; strict
// mode also verifies the signatures on the SOA/NSEC/NSEC3 denial records.
func (v *dnssecValidator) validate(m *dns.Msg, q dns.Question, strict bool) (int, string) {
	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return dnssecInsecure, ""
	}
	sets := dnsGroupRRsets(m.Answer)
	if len(sets) == 0 {
		_, z := v.chain(q.Name)
		if z.state != dnssecSecure {
			return z.state, z.reason
		}
		if !strict {
			return dnssecInsecure, ""
		}
		denial := dnsGroupRRsets(m.Ns)
		if len(denial) == 0 {
			return dnssecBogus, "negative answer from signed zone has no denial records"
		}
		for _, set := range denial {
			if st, why := v.rrsetStatus(set, m.Ns); st != dnssecSecure {
				if st == dnssecInsecure {
					return dnssecBogus, "unsigned denial record " + set[0].Header().Name + " from signed zone"
				}
				return dnssecBogus, why
			}
		}
		return dnssecSecure, ""
	}
	result := dnssecSecure
	for _, set := range sets {
		st, why := v.rrsetStatus(set, m.Answer)
		if st == dnssecBogus {
			return dnssecBogus, why
		}
		if st == dnssecInsecure {
			result = dnssecInsecure
		}
	}
	return result, ""
}
