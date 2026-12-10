package agent

import (
	"net"
	"net/url"
	"os"
	"strings"
)

// guestResolverAddr turns the heartbeat's dns_resolver into host:port. "auto" uses
// CLOFIX_DNS_RESOLVER on the worker, else the controller URL host on port 53.
func guestResolverAddr(fromController, controllerURL string) string {
	v := strings.TrimSpace(fromController)
	if v == "" {
		return ""
	}
	if env := strings.TrimSpace(os.Getenv("CLOFIX_DNS_RESOLVER")); env != "" {
		v = env
	}
	if v == "auto" {
		u, err := url.Parse(controllerURL)
		if err != nil || u.Hostname() == "" {
			return ""
		}
		return net.JoinHostPort(u.Hostname(), "53")
	}
	if _, _, err := net.SplitHostPort(v); err != nil {
		return net.JoinHostPort(v, "53")
	}
	return v
}
