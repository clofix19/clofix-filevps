// clofix-discovery resolves admin_route → signed Admin/Relay URLs (client trust-anchor only).
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/clofix/connectx/discovery"
)

func env(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func main() {
	var priv ed25519.PrivateKey
	if raw := env("CLOFIX_DISCOVERY_PRIVATE_KEY", ""); raw != "" {
		b, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || len(b) != ed25519.PrivateKeySize {
			log.Fatal("CLOFIX_DISCOVERY_PRIVATE_KEY must be base64 ed25519 private key")
		}
		priv = ed25519.PrivateKey(b)
	}
	reg, err := discovery.NewRegistry(priv)
	if err != nil {
		log.Fatal(err)
	}
	route := env("CLOFIX_CONNECTX_ADMIN_ROUTE", "C9X1")
	hostKey := strings.TrimSpace(env("CLOFIX_RELAY_HOST_KEY_PUB", ""))
	if hostKey == "" {
		relayHTTP := env("CLOFIX_RELAY_URL", "http://127.0.0.1:8091")
		for i := 0; i < 10 && hostKey == ""; i++ {
			hostKey = fetchRelayHostKey(relayHTTP)
			if hostKey == "" {
				time.Sleep(300 * time.Millisecond)
			}
		}
	}
	ep := discovery.Endpoint{
		AdminURL: env("CLOFIX_ADMIN_URL", "http://127.0.0.1:8080"),
		RelayURL: env("CLOFIX_RELAY_URL", "http://127.0.0.1:8091"),
		RelaySSH: env("CLOFIX_RELAY_SSH", "127.0.0.1:8091"),
		HostKey:  hostKey,
	}
	reg.Put(route, ep)
	// Aliases so old clients still resolve.
	reg.Put("cx01", ep)
	reg.Put("CX01", ep)
	// Optional extra routes: CLOFIX_DISCOVERY_ROUTES=C9X2=https://a|http://relay:8091|host:8091|hostkeyb64
	if extra := env("CLOFIX_DISCOVERY_ROUTES", ""); extra != "" {
		for _, part := range strings.Split(extra, ",") {
			part = strings.TrimSpace(part)
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				continue
			}
			urls := strings.Split(kv[1], "|")
			extraEP := discovery.Endpoint{AdminURL: urls[0], RelaySSH: ep.RelaySSH, HostKey: ep.HostKey}
			if len(urls) > 1 {
				extraEP.RelayURL = urls[1]
			}
			if len(urls) > 2 && strings.TrimSpace(urls[2]) != "" {
				extraEP.RelaySSH = strings.TrimSpace(urls[2])
			}
			if len(urls) > 3 && strings.TrimSpace(urls[3]) != "" {
				extraEP.HostKey = strings.TrimSpace(urls[3])
			}
			reg.Put(strings.TrimSpace(kv[0]), extraEP)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/discover/{route}", func(w http.ResponseWriter, r *http.Request) {
		resp, err := reg.Resolve(r.PathValue("route"), 5*time.Minute)
		if err != nil {
			http.Error(w, `{"error":"unknown route"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("GET /v1/trust-anchor", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"public_key": reg.PublicKeyB64()})
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})

	addr := env("CLOFIX_DISCOVERY_LISTEN", ":8092")
	log.Printf("clofix-discovery on %s route=%s pub=%s relay_ssh=%s host_key_set=%v", addr, route, reg.PublicKeyB64(), ep.RelaySSH, ep.HostKey != "")
	log.Fatal(http.ListenAndServe(addr, mux))
}

func fetchRelayHostKey(relayURL string) string {
	relayURL = strings.TrimRight(strings.TrimSpace(relayURL), "/")
	if relayURL == "" {
		return ""
	}
	resp, err := http.Get(relayURL + "/v1/relay/host-key")
	if err != nil {
		log.Printf("relay host-key fetch: %v", err)
		return ""
	}
	defer resp.Body.Close()
	var out struct {
		HostKey string `json:"host_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ""
	}
	return strings.TrimSpace(out.HostKey)
}
