// Package clientcfg loads CloFix ConnectX client settings from config.cf.
// Preferred path: /etc/clofix/config.cf (override with CLOFIX_CONFIG).
package clientcfg

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const DefaultPath = "/etc/clofix/config.cf"

// Config is public client-side ConnectX settings (never Admin URL / pairing secrets).
type Config struct {
	Path                string
	DiscoveryURL        string
	RelayURL            string
	Route               string
	DiscoveryPublicKey  string
	Source              string // which file was loaded (empty if none)
}

// Paths returns candidate config.cf locations in priority order.
func Paths() []string {
	out := []string{}
	if p := strings.TrimSpace(os.Getenv("CLOFIX_CONFIG")); p != "" {
		out = append(out, p)
	}
	out = append(out, DefaultPath)
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		out = append(out, filepath.Join(home, ".clofix", "config.cf"))
	}
	return out
}

// Load reads the first readable config.cf, then applies env overrides.
func Load() Config {
	cfg := Config{Path: DefaultPath}
	for _, p := range Paths() {
		m, err := ParseFile(p)
		if err != nil {
			continue
		}
		cfg.Source = p
		cfg.Path = p
		cfg.DiscoveryURL = m["discovery_url"]
		cfg.RelayURL = m["relay_url"]
		cfg.Route = m["route"]
		cfg.DiscoveryPublicKey = firstNonEmpty(m["discovery_public_key"], m["trust_public_key"])
		break
	}
	if v := strings.TrimSpace(os.Getenv("CLOFIX_DISCOVERY_URL")); v != "" {
		cfg.DiscoveryURL = v
	}
	if v := strings.TrimSpace(os.Getenv("CLOFIX_RELAY_URL")); v != "" {
		cfg.RelayURL = v
	}
	if v := strings.TrimSpace(os.Getenv("CLOFIX_CONNECTX_ADMIN_ROUTE")); v != "" {
		cfg.Route = v
	}
	if v := strings.TrimSpace(os.Getenv("CLOFIX_DISCOVERY_PUBLIC_KEY")); v != "" {
		cfg.DiscoveryPublicKey = v
	}
	cfg.DiscoveryURL = strings.TrimRight(strings.TrimSpace(cfg.DiscoveryURL), "/")
	cfg.RelayURL = strings.TrimRight(strings.TrimSpace(cfg.RelayURL), "/")
	cfg.Route = strings.TrimSpace(cfg.Route)
	cfg.DiscoveryPublicKey = strings.TrimSpace(cfg.DiscoveryPublicKey)
	return cfg
}

// ParseFile parses key=value lines from a config.cf file.
func ParseFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		if k != "" {
			out[k] = v
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Render writes a config.cf body for operators / UI (no secrets beyond trust pub).
func Render(discoveryURL, relayURL, route, trustPub string) string {
	discoveryURL = strings.TrimRight(strings.TrimSpace(discoveryURL), "/")
	relayURL = strings.TrimRight(strings.TrimSpace(relayURL), "/")
	route = strings.TrimSpace(route)
	trustPub = strings.TrimSpace(trustPub)
	var b strings.Builder
	b.WriteString("# CloFix ConnectX client — install as /etc/clofix/config.cf\n")
	b.WriteString("# Client stores Discovery + trust pub only (never Admin URL).\n")
	b.WriteString("# Env CLOFIX_* overrides these values when set.\n")
	b.WriteString("\n")
	fmt.Fprintf(&b, "discovery_url=%s\n", discoveryURL)
	fmt.Fprintf(&b, "relay_url=%s\n", relayURL)
	fmt.Fprintf(&b, "route=%s\n", route)
	fmt.Fprintf(&b, "discovery_public_key=%s\n", trustPub)
	return b.String()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
