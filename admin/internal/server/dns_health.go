package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// dnsHealthSpec is an optional per-record check; records without one are never
// filtered by health.
type dnsHealthSpec struct {
	Type     string `json:"type"`
	Port     int    `json:"port,omitempty"`
	Path     string `json:"path,omitempty"`
	Interval int    `json:"interval,omitempty"`
	Fall     int    `json:"fall,omitempty"`
	Rise     int    `json:"rise,omitempty"`
}

type dnsRecordHealth struct {
	Status  string    `json:"status"`
	Detail  string    `json:"detail"`
	Checked time.Time `json:"checked"`
	fails   int
	passes  int
	next    time.Time
}

func (h *dnsHealthSpec) normalize() {
	intDefault(&h.Interval, 10, 5, 3600)
	intDefault(&h.Fall, 3, 1, 10)
	intDefault(&h.Rise, 2, 1, 10)
	if h.Type == "http" || h.Type == "https" {
		if h.Path == "" {
			h.Path = "/"
		}
		if !strings.HasPrefix(h.Path, "/") {
			h.Path = "/" + h.Path
		}
	} else {
		h.Path = ""
	}
}

func dnsFailoverRole(rec dnsRecord) string {
	if rec.Failover != "" {
		return rec.Failover
	}
	if rec.Health != nil {
		return "primary"
	}
	return ""
}

// dnsMultiValueType reports types where one name normally carries several records.
func dnsMultiValueType(t string) bool {
	switch t {
	case "TXT", "MX", "SRV", "CAA", "NS", "PTR":
		return true
	}
	return false
}

func dnsGroupKey(rec dnsRecord) string {
	return rec.Name + "|" + rec.Type + "|" + rec.Pool
}

// applyDNSFailoverInput validates the optional failover block and copies it onto rec.
// others are the other records in the zone (excluding the one being edited).
func applyDNSFailoverInput(rec *dnsRecord, in dnsRecordInput, others []dnsRecord) error {
	rec.Failover = strings.ToLower(strings.TrimSpace(in.Failover))
	rec.Pool = strings.ToLower(strings.TrimSpace(in.Pool))
	rec.Health = nil
	if in.Health != nil && in.Health.Type != "" {
		h := *in.Health
		h.Type = strings.ToLower(strings.TrimSpace(h.Type))
		switch h.Type {
		case "tcp", "http", "https":
		default:
			return fmt.Errorf("health check type must be tcp, http or https")
		}
		if h.Port < 0 || h.Port > 65535 {
			return fmt.Errorf("health check port must be between 1 and 65535")
		}
		if len(h.Path) > 200 {
			return fmt.Errorf("health check path is too long")
		}
		h.normalize()
		rec.Health = &h
	}
	switch rec.Failover {
	case "", "primary", "secondary":
	default:
		return fmt.Errorf("failover role must be primary or secondary")
	}
	if rec.Pool != "" && !validDNSName(rec.Pool) {
		return fmt.Errorf("pool must be a short label such as web")
	}
	failover := rec.Failover != "" || rec.Health != nil
	if failover && rec.Type != "A" && rec.Type != "AAAA" && rec.Type != "CNAME" {
		return fmt.Errorf("health check and failover apply to A, AAAA and CNAME records only")
	}
	if rec.Failover == "primary" && rec.Health == nil {
		return fmt.Errorf("a primary record needs a health check so it can fail over")
	}
	if !failover {
		rec.Pool = ""
	}
	hasPrimary := false
	for _, o := range others {
		if o.Name != rec.Name || o.Type != rec.Type {
			continue
		}
		if dnsMultiValueType(rec.Type) {
			if strings.EqualFold(o.Value, rec.Value) {
				return fmt.Errorf("a %s record with this name and value already exists", rec.Type)
			}
			continue
		}
		if !failover || dnsFailoverRole(o) == "" {
			return fmt.Errorf("a record with this name and type already exists — turn on Health check & failover on both records to use failover")
		}
		if o.Pool == rec.Pool && dnsFailoverRole(o) == "primary" {
			hasPrimary = true
		}
		if rec.Type == "CNAME" && o.Pool == rec.Pool && dnsFailoverRole(o) == dnsFailoverRole(*rec) {
			return fmt.Errorf("a CNAME failover group allows one primary and one secondary")
		}
	}
	if rec.Failover == "secondary" && !hasPrimary {
		return fmt.Errorf("add the primary record with this name first, then the secondary")
	}
	if rec.Health != nil && rec.TTL > 30 {
		rec.TTL = 30
	}
	return nil
}

func (s *Server) dnsHealthOf(id string) (dnsRecordHealth, bool) {
	rt := s.dnsRT()
	rt.healthMu.Lock()
	defer rt.healthMu.Unlock()
	h, ok := rt.health[id]
	return h, ok
}

func dnsHealthUp(h dnsRecordHealth, ok bool) bool {
	return !ok || h.Status != "DOWN"
}

// dnsSelectHealthy applies failover per name/type/pool group: healthy primaries,
// else healthy secondaries, else all primaries so a broken checker never blackholes a name.
func (s *Server) dnsSelectHealthy(recs []dnsRecord, count bool) []dnsRecord {
	groups := map[string][]int{}
	failover := map[string]bool{}
	for i, r := range recs {
		k := dnsGroupKey(r)
		groups[k] = append(groups[k], i)
		if dnsFailoverRole(r) != "" {
			failover[k] = true
		}
	}
	keep := make([]bool, len(recs))
	for k, idx := range groups {
		if !failover[k] {
			for _, i := range idx {
				keep[i] = true
			}
			continue
		}
		var primUp, secUp, prim, normal []int
		for _, i := range idx {
			r := recs[i]
			h, ok := s.dnsHealthOf(r.ID)
			switch dnsFailoverRole(r) {
			case "primary":
				prim = append(prim, i)
				if dnsHealthUp(h, ok) {
					primUp = append(primUp, i)
				}
			case "secondary":
				if dnsHealthUp(h, ok) {
					secUp = append(secUp, i)
				}
			default:
				normal = append(normal, i)
			}
		}
		chosen := primUp
		if len(chosen) == 0 && len(secUp) > 0 {
			chosen = secUp
			if count {
				s.dnsRT().stats.Failovers.Add(1)
			}
		}
		if len(chosen) == 0 {
			chosen = prim
		}
		if recs[idx[0]].Type == "CNAME" && len(chosen) > 1 {
			chosen = chosen[:1]
		}
		for _, i := range append(chosen, normal...) {
			keep[i] = true
		}
	}
	out := make([]dnsRecord, 0, len(recs))
	for i, r := range recs {
		if !keep[i] {
			continue
		}
		if failover[dnsGroupKey(r)] && r.TTL > 30 {
			r.TTL = 30
		}
		out = append(out, r)
	}
	return out
}

func dnsWorkerHost() string {
	if h := os.Getenv("CLOFIX_LB_WORKER_HOST"); h != "" {
		return h
	}
	return "127.0.0.1"
}

// dnsHealthTarget maps a record to a dialable host:port. Guest IPs (10.231.*) are only
// reachable through the worker's published ports, as for the named-HTTP proxy.
func (s *Server) dnsHealthTarget(rec dnsRecord, depth int) (string, int, error) {
	spec := rec.Health
	port := 0
	if spec != nil {
		port = spec.Port
	}
	if port == 0 {
		port = rec.Port
	}
	if port == 0 {
		port = 80
		if spec != nil && spec.Type == "https" {
			port = 443
		}
	}
	switch rec.Type {
	case "A", "AAAA":
		if strings.HasPrefix(rec.Value, "10.231.") {
			tmp := rec
			tmp.Port = port
			return dnsWorkerHost(), s.publishHTTPPort(tmp), nil
		}
		return rec.Value, port, nil
	case "CNAME":
		target := strings.ToLower(strings.TrimSuffix(rec.Value, "."))
		if depth < 4 {
			s.dns.Lock()
			var next *dnsRecord
			for _, o := range s.dns.Records {
				if o.Name == target && (o.Type == "A" || o.Type == "CNAME") {
					o := o
					next = &o
					break
				}
			}
			s.dns.Unlock()
			if next != nil {
				next.Health = &dnsHealthSpec{Port: port}
				if next.Port > 0 && rec.Port == 0 && (spec == nil || spec.Port == 0) {
					next.Health.Port = next.Port
				}
				return s.dnsHealthTarget(*next, depth+1)
			}
		}
		return target, port, nil
	}
	return "", 0, fmt.Errorf("record type %s has no health check", rec.Type)
}

func (s *Server) checkDNSRecord(ctx context.Context, rec dnsRecord) (bool, string) {
	host, port, err := s.dnsHealthTarget(rec, 0)
	if err != nil {
		return false, err.Error()
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	switch rec.Health.Type {
	case "tcp":
		c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return false, "TCP " + addr + " failed"
		}
		c.Close()
		return true, "TCP " + addr + " open"
	default:
		scheme := rec.Health.Type
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+addr+rec.Health.Path, nil)
		if err != nil {
			return false, "invalid health check URL"
		}
		req.Host = rec.Name
		client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: rec.Name}}}
		resp, err := client.Do(req)
		if err != nil {
			return false, strings.ToUpper(scheme) + " " + addr + " unreachable"
		}
		resp.Body.Close()
		detail := fmt.Sprintf("%s %d from %s", strings.ToUpper(scheme), resp.StatusCode, addr)
		return resp.StatusCode >= 200 && resp.StatusCode < 400, detail
	}
}

// RunDNSHealth checks every record that has a health check on its own interval.
func (s *Server) RunDNSHealth(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		s.runDNSHealthOnce(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) runDNSHealthOnce(ctx context.Context, now time.Time) {
	rt := s.dnsRT()
	s.dns.Lock()
	due := []dnsRecord{}
	live := map[string]bool{}
	for _, rec := range s.dns.Records {
		if rec.Health == nil {
			continue
		}
		live[rec.ID] = true
		rt.healthMu.Lock()
		h, ok := rt.health[rec.ID]
		rt.healthMu.Unlock()
		if !ok || !now.Before(h.next) {
			due = append(due, rec)
		}
	}
	s.dns.Unlock()
	rt.healthMu.Lock()
	for id := range rt.health {
		if !live[id] {
			delete(rt.health, id)
		}
	}
	for _, rec := range due {
		h := rt.health[rec.ID]
		h.next = now.Add(time.Duration(rec.Health.Interval) * time.Second)
		if h.Status == "" {
			h.Status = "PENDING"
		}
		rt.health[rec.ID] = h
	}
	rt.healthMu.Unlock()
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, rec := range due {
		wg.Add(1)
		sem <- struct{}{}
		go func(rec dnsRecord) {
			defer wg.Done()
			defer func() { <-sem }()
			ok, detail := s.checkDNSRecord(ctx, rec)
			rt.healthMu.Lock()
			defer rt.healthMu.Unlock()
			h, exists := rt.health[rec.ID]
			if !exists {
				return
			}
			h.Detail, h.Checked = detail, time.Now().UTC()
			if ok {
				h.fails, h.passes = 0, h.passes+1
				if h.Status != "UP" && (h.Status == "PENDING" || h.passes >= rec.Health.Rise) {
					h.Status = "UP"
				}
			} else {
				h.passes, h.fails = 0, h.fails+1
				if h.fails >= rec.Health.Fall {
					h.Status = "DOWN"
				}
			}
			rt.health[rec.ID] = h
		}(rec)
	}
	wg.Wait()
}

type dnsHealthRow struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Type    string    `json:"type"`
	Value   string    `json:"value"`
	Role    string    `json:"role"`
	Pool    string    `json:"pool,omitempty"`
	Status  string    `json:"status"`
	Detail  string    `json:"detail"`
	Checked time.Time `json:"checked"`
	Serving bool      `json:"serving"`
}

// dnsHealthView lists failover records with their check state and whether DNS
// currently answers with them.
func (s *Server) dnsHealthView() []dnsHealthRow {
	s.dns.Lock()
	all := make([]dnsRecord, 0, len(s.dns.Records))
	for _, rec := range s.dns.Records {
		all = append(all, rec)
	}
	s.dns.Unlock()
	serving := map[string]bool{}
	for _, r := range s.dnsSelectHealthy(all, false) {
		serving[r.ID] = true
	}
	out := []dnsHealthRow{}
	for _, r := range all {
		role := dnsFailoverRole(r)
		if role == "" {
			continue
		}
		row := dnsHealthRow{ID: r.ID, Name: r.Name, Type: r.Type, Value: r.Value, Role: role, Pool: r.Pool, Status: "NO CHECK", Serving: serving[r.ID]}
		if h, ok := s.dnsHealthOf(r.ID); ok {
			row.Status, row.Detail, row.Checked = h.Status, h.Detail, h.Checked
		} else if r.Health != nil {
			row.Status = "PENDING"
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Role < out[j].Role
	})
	return out
}

// dnsHealthStates feeds DNS record checks into the Health checks page and alerting.
func (s *Server) dnsHealthStates() []healthState {
	out := []healthState{}
	for _, row := range s.dnsHealthView() {
		if row.Status == "NO CHECK" {
			continue
		}
		status := row.Status
		if status != "UP" && status != "DOWN" {
			status = "PENDING"
		}
		detail := row.Detail
		if row.Serving {
			detail = strings.TrimSpace(detail + " · serving")
		}
		checked := row.Checked
		if checked.IsZero() {
			checked = time.Now().UTC()
		}
		out = append(out, healthState{ID: "dns:" + row.ID, Name: "DNS " + row.Name + " (" + row.Role + " " + row.Value + ")", Kind: "dns", Status: status, Detail: detail, Checked: checked})
	}
	return out
}
