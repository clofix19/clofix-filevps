package server

import (
	"strings"
	"testing"
)

func TestDNSBlocklistMigratesOldLists(t *testing.T) {
	sec := defaultDNSSecurity()
	sec.Blocklist.CustomBlock = []string{"Bad.Example", "bad.example"}
	sec.Blocklist.CustomAllow = []string{"good.example"}
	normalizeDNSSecurity(&sec)
	if len(sec.Blocklist.Entries) != 2 || sec.Blocklist.CustomBlock != nil || sec.Blocklist.CustomAllow != nil {
		t.Fatalf("migration: %+v", sec.Blocklist)
	}
	for _, e := range sec.Blocklist.Entries {
		if !e.Enabled || e.ID == "" {
			t.Fatalf("migrated entry: %+v", e)
		}
	}
}

func TestDNSBlocklistEntriesAPI(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	s, _ := newSrv(t)
	h := s.AdminHandler()
	add := do(h, "POST", "/api/dns/blocklist/entries", `{"domain":"Malware.Test","action":"block","enabled":true,"note":"phishing"}`, tok)
	if add.Code != 200 || !strings.Contains(add.Body.String(), `"domain":"malware.test"`) {
		t.Fatal(add.Code, add.Body.String())
	}
	if dup := do(h, "POST", "/api/dns/blocklist/entries", `{"domain":"malware.test","action":"block"}`, tok); dup.Code != 409 {
		t.Fatal("duplicate", dup.Code)
	}
	if bad := do(h, "POST", "/api/dns/blocklist/entries", `{"domain":"not a domain","action":"block"}`, tok); bad.Code != 400 {
		t.Fatal("bad domain", bad.Code)
	}
	if bad := do(h, "POST", "/api/dns/blocklist/entries", `{"domain":"x.test","action":"drop"}`, tok); bad.Code != 400 {
		t.Fatal("bad action", bad.Code)
	}
	if _, ok := s.dnsRT().blocklist.match("a.malware.test."); !ok {
		t.Fatal("enabled entry blocks")
	}
	s.dns.Lock()
	id := s.dns.Security.Blocklist.Entries[0].ID
	s.dns.Unlock()
	if off := do(h, "PUT", "/api/dns/blocklist/entries/"+id, `{"domain":"malware.test","action":"block","enabled":false}`, tok); off.Code != 200 {
		t.Fatal(off.Code, off.Body.String())
	}
	if _, ok := s.dnsRT().blocklist.match("a.malware.test."); ok {
		t.Fatal("disabled entry must not block")
	}
	// A full settings save from the page must not wipe the entries.
	if put := do(h, "PUT", "/api/dns/security", `{"resolver":{},"rate_limit":{},"ddos":{},"blocklist":{"enabled":true}}`, tok); put.Code != 200 || !strings.Contains(put.Body.String(), id) {
		t.Fatal(put.Code, put.Body.String())
	}
	if del := do(h, "DELETE", "/api/dns/blocklist/entries/"+id, "", tok); del.Code != 200 {
		t.Fatal(del.Code)
	}
	if missing := do(h, "DELETE", "/api/dns/blocklist/entries/"+id, "", tok); missing.Code != 404 {
		t.Fatal(missing.Code)
	}
}

func TestDNSBlocklistFeedsAPI(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	s, _ := newSrv(t)
	h := s.AdminHandler()
	if bad := do(h, "POST", "/api/dns/blocklist/feeds", `{"name":"x","url":"ftp://x"}`, tok); bad.Code != 400 {
		t.Fatal(bad.Code)
	}
	add := do(h, "POST", "/api/dns/blocklist/feeds", `{"name":"My feed","url":"https://feeds.example/hosts.txt","enabled":false}`, tok)
	if add.Code != 200 || !strings.Contains(add.Body.String(), "My feed") {
		t.Fatal(add.Code, add.Body.String())
	}
	var id string
	s.dns.Lock()
	for _, f := range s.dns.Security.Blocklist.Feeds {
		if f.Name == "My feed" {
			id = f.ID
		}
	}
	s.dns.Unlock()
	if dup := do(h, "POST", "/api/dns/blocklist/feeds", `{"url":"https://feeds.example/hosts.txt"}`, tok); dup.Code != 409 {
		t.Fatal(dup.Code)
	}
	if upd := do(h, "PUT", "/api/dns/blocklist/feeds/"+id, `{"name":"Renamed","url":"https://feeds.example/hosts.txt","enabled":false}`, tok); upd.Code != 200 || !strings.Contains(upd.Body.String(), "Renamed") {
		t.Fatal(upd.Code, upd.Body.String())
	}
	if del := do(h, "DELETE", "/api/dns/blocklist/feeds/"+id, "", tok); del.Code != 200 || strings.Contains(del.Body.String(), "Renamed") {
		t.Fatal(del.Code, del.Body.String())
	}
}
