package agent

import "testing"

func TestGuestResolverAddr(t *testing.T) {
	if got := guestResolverAddr("", "https://admin:8443"); got != "" {
		t.Fatalf("resolver off: %q", got)
	}
	if got := guestResolverAddr("auto", "https://admin:8443"); got != "admin:53" {
		t.Fatalf("auto uses the controller host: %q", got)
	}
	if got := guestResolverAddr("10.0.0.5", "https://admin:8443"); got != "10.0.0.5:53" {
		t.Fatalf("bare host gets :53: %q", got)
	}
	t.Setenv("CLOFIX_DNS_RESOLVER", "dns.internal:5353")
	if got := guestResolverAddr("auto", "https://admin:8443"); got != "dns.internal:5353" {
		t.Fatalf("worker override: %q", got)
	}
}
