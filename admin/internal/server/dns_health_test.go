package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDNSFailoverOptionalAndSelection(t *testing.T) {
	s, _ := newSrv(t)
	plain := dnsRecord{ID: "p", Name: "plain.clofix.internal", Type: "A", Value: "192.0.2.1", TTL: 300}
	prim := dnsRecord{ID: "a", Name: "web.clofix.internal", Type: "A", Value: "192.0.2.10", TTL: 300, Failover: "primary", Health: &dnsHealthSpec{Type: "tcp", Port: 80}}
	sec := dnsRecord{ID: "b", Name: "web.clofix.internal", Type: "A", Value: "192.0.2.20", TTL: 300, Failover: "secondary"}
	recs := []dnsRecord{plain, prim, sec}
	rt := s.dnsRT()
	set := func(id, status string) {
		rt.healthMu.Lock()
		rt.health[id] = dnsRecordHealth{Status: status}
		rt.healthMu.Unlock()
	}
	values := func() string {
		var out []string
		for _, r := range s.dnsSelectHealthy(recs, true) {
			out = append(out, r.Value)
		}
		return strings.Join(out, ",")
	}
	rt.healthMu.Lock()
	rt.health[plain.ID] = dnsRecordHealth{Status: "DOWN"}
	rt.healthMu.Unlock()
	if got := values(); got != "192.0.2.1,192.0.2.10" {
		t.Fatalf("record without failover is always answered; pending primary serves: %s", got)
	}
	set("a", "DOWN")
	if got := values(); got != "192.0.2.1,192.0.2.20" || rt.stats.Failovers.Load() != 1 {
		t.Fatalf("primary down serves secondary: %s failovers=%d", got, rt.stats.Failovers.Load())
	}
	set("b", "DOWN")
	if got := values(); got != "192.0.2.1,192.0.2.10" {
		t.Fatalf("all down fails open to primaries: %s", got)
	}
	for _, r := range s.dnsSelectHealthy(recs, false) {
		if r.Failover != "" && r.TTL != 30 {
			t.Fatalf("failover TTL capped at 30: %+v", r)
		}
		if r.ID == "p" && r.TTL != 300 {
			t.Fatal("plain record TTL unchanged")
		}
	}
}

func TestDNSFailoverInputValidation(t *testing.T) {
	base := func() dnsRecord {
		return dnsRecord{ID: "n", Name: "web.clofix.internal", Type: "A", Value: "192.0.2.5", TTL: 300}
	}
	plain := dnsRecord{ID: "x", Name: "web.clofix.internal", Type: "A", Value: "192.0.2.1"}
	prim := dnsRecord{ID: "y", Name: "web.clofix.internal", Type: "A", Value: "192.0.2.1", Failover: "primary", Health: &dnsHealthSpec{Type: "tcp"}}
	rec := base()
	if err := applyDNSFailoverInput(&rec, dnsRecordInput{Failover: "secondary"}, nil); err == nil || !strings.Contains(err.Error(), "primary") {
		t.Fatalf("secondary without primary rejected: %v", err)
	}
	rec = base()
	if err := applyDNSFailoverInput(&rec, dnsRecordInput{}, []dnsRecord{plain}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate plain record rejected: %v", err)
	}
	rec = base()
	if err := applyDNSFailoverInput(&rec, dnsRecordInput{Failover: "primary"}, nil); err == nil {
		t.Fatal("primary needs a health check")
	}
	rec = base()
	if err := applyDNSFailoverInput(&rec, dnsRecordInput{Failover: "secondary"}, []dnsRecord{prim}); err != nil || rec.Failover != "secondary" {
		t.Fatalf("secondary after primary: %v", err)
	}
	rec = base()
	if err := applyDNSFailoverInput(&rec, dnsRecordInput{Health: &dnsHealthSpec{Type: "http"}}, nil); err != nil || rec.Health.Path != "/" || rec.Health.Interval != 10 || rec.TTL != 30 {
		t.Fatalf("health defaults: %v %+v ttl=%d", err, rec.Health, rec.TTL)
	}
	rec = base()
	rec.Health, rec.Failover, rec.Pool = &dnsHealthSpec{Type: "tcp"}, "primary", "web"
	if err := applyDNSFailoverInput(&rec, dnsRecordInput{}, nil); err != nil || rec.Health != nil || rec.Failover != "" || rec.Pool != "" {
		t.Fatalf("turning failover off removes the fields: %v %+v", err, rec)
	}
	txt := dnsRecord{Name: "t.clofix.internal", Type: "TXT", Value: "x"}
	if err := applyDNSFailoverInput(&txt, dnsRecordInput{Health: &dnsHealthSpec{Type: "tcp"}}, nil); err == nil {
		t.Fatal("TXT has no failover")
	}
}

func TestDNSFailoverRecordAPIAndHealthCheck(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	s, _ := newSrv(t)
	h := s.AdminHandler()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer up.Close()
	_, portRaw, _ := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	port, _ := strconv.Atoi(portRaw)
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	primary := do(h, "POST", "/api/dns/records", `{"name":"app","type":"A","value":"192.0.2.1","resource":"manual","failover":"primary","health":{"type":"tcp","port":`+strconv.Itoa(deadPort)+`,"fall":1}}`, tok)
	if primary.Code != 200 {
		t.Fatal(primary.Code, primary.Body.String())
	}
	secondary := do(h, "POST", "/api/dns/records", `{"name":"app","type":"A","value":"127.0.0.1","resource":"manual","failover":"secondary","health":{"type":"http","port":`+strconv.Itoa(port)+`}}`, tok)
	if secondary.Code != 200 {
		t.Fatal(secondary.Code, secondary.Body.String())
	}
	if dup := do(h, "POST", "/api/dns/records", `{"name":"app","type":"A","value":"127.0.0.3","resource":"manual"}`, tok); dup.Code != 409 {
		t.Fatal("plain duplicate of a failover group must be rejected", dup.Code)
	}
	s.runDNSHealthOnce(context.Background(), time.Now())
	m := new(dns.Msg)
	m.SetQuestion("app.clofix.internal.", dns.TypeA)
	out, _ := s.processDNS(m, net.ParseIP("10.231.0.4"), "udp")
	if len(out.Answer) != 1 || out.Answer[0].(*dns.A).A.String() != "127.0.0.1" || out.Answer[0].Header().Ttl != 30 {
		t.Fatalf("dead primary must fail over to the secondary: %v", out)
	}
	view := s.dnsHealthView()
	if len(view) != 2 {
		t.Fatalf("health view %+v", view)
	}
	for _, row := range view {
		if row.Role == "secondary" && (!row.Serving || row.Status != "UP") {
			t.Fatalf("secondary row %+v", row)
		}
		if row.Role == "primary" && (row.Serving || row.Status != "DOWN") {
			t.Fatalf("primary row %+v", row)
		}
	}
	if states := s.dnsHealthStates(); len(states) != 2 || states[0].Kind != "dns" {
		t.Fatalf("health states for monitoring: %+v", states)
	}
}
