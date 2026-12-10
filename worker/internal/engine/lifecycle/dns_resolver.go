package lifecycle

import (
	"log"

	"github.com/clofix/filevps/worker/internal/dnsstub"
)

// GuestDNSStub is the bridge gateway guests use when the controller resolver is on.
const GuestDNSStub = "10.231.0.1"

const publicResolvConf = "nameserver 1.1.1.1\nnameserver 8.8.8.8\n"

func (e *Engine) guestResolvConf() string {
	e.dnsMu.Lock()
	defer e.dnsMu.Unlock()
	if e.dnsStubActive {
		return "# CloFix DNS (firewall, blocklist, DNSSEC) via the worker stub\nnameserver " + GuestDNSStub + "\noptions timeout:2 attempts:2\n"
	}
	return publicResolvConf
}

// SetDNSResolver starts the guest stub towards addr (host:port), or stops it when
// addr is empty, then rewrites resolv.conf in running guests when the mode changes.
func (e *Engine) SetDNSResolver(addr string) {
	e.dnsMu.Lock()
	if e.dnsStub == nil {
		e.dnsStub = dnsstub.New(GuestDNSStub + ":53")
	}
	stub := e.dnsStub
	changedAddr := addr != e.dnsStubAddr
	wasActive := e.dnsStubActive
	e.dnsMu.Unlock()
	err := stub.SetUpstream(addr)
	if err != nil && changedAddr {
		log.Printf("guest DNS stub: %v (guests keep public resolvers until the bridge is up)", err)
	}
	active := addr != "" && err == nil && stub.Running()
	e.dnsMu.Lock()
	if err == nil || addr == "" {
		e.dnsStubAddr = addr
	}
	e.dnsStubActive = active
	e.dnsMu.Unlock()
	if active == wasActive {
		return
	}
	e.mu.Lock()
	ids := make([]string, 0, len(e.meta))
	for id := range e.meta {
		ids = append(ids, id)
	}
	e.mu.Unlock()
	for _, id := range ids {
		if m, err := e.get(id); err == nil && isMounted(e.merged(id)) {
			if err := e.configureDNS(m); err != nil {
				log.Printf("guest DNS %s: %v", id, err)
			}
		}
	}
}
