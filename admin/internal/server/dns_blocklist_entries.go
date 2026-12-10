package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	dnsBlockEntryLimit = 10000
	dnsFeedLimit       = 16
)

// mutateDNSBlocklist applies fn to the blocklist config, saves, and reloads the runtime.
func (s *Server) mutateDNSBlocklist(w http.ResponseWriter, r *http.Request, action string, fn func(b *dnsBlocklistConfig) (int, error)) {
	if !s.requireDNSAdmin(w, r) {
		return
	}
	d := s.dns
	d.Lock()
	old := d.Security.Blocklist
	next := old
	next.Entries = append([]dnsBlockEntry(nil), old.Entries...)
	next.Feeds = append([]dnsFeed(nil), old.Feeds...)
	code, err := fn(&next)
	if err != nil {
		d.Unlock()
		fail(w, code, err.Error())
		return
	}
	d.Security.Blocklist = next
	if err = d.save(); err != nil {
		d.Security.Blocklist = old
		d.Unlock()
		fail(w, 500, "could not save the blocklist")
		return
	}
	sec := d.Security
	d.Unlock()
	rt := s.dnsRT()
	rt.apply(sec)
	rt.cache.flush()
	s.audit(r, action, "dns", "success", map[string]any{"entries": len(next.Entries), "feeds": len(next.Feeds)})
	writeJSON(w, 200, s.dnsSecurityView())
}

func decodeDNSBlockEntry(w http.ResponseWriter, r *http.Request) (dnsBlockEntry, bool) {
	var in dnsBlockEntry
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil {
		fail(w, 400, "invalid json")
		return in, false
	}
	clean := dnsCleanDomains([]string{in.Domain})
	if len(clean) != 1 || !validDNSZone(clean[0]) {
		fail(w, 400, "enter a domain such as bad.example (subdomains are covered too)")
		return in, false
	}
	in.Domain = clean[0]
	in.Action = strings.ToLower(strings.TrimSpace(in.Action))
	if in.Action == "" {
		in.Action = "block"
	}
	if in.Action != "block" && in.Action != "allow" {
		fail(w, 400, "action must be block or allow")
		return in, false
	}
	in.Note = strings.TrimSpace(in.Note)
	if len(in.Note) > 160 {
		fail(w, 400, "note is too long")
		return in, false
	}
	return in, true
}

func dnsEntryDuplicate(entries []dnsBlockEntry, in dnsBlockEntry, skipID string) bool {
	for _, e := range entries {
		if e.ID != skipID && e.Domain == in.Domain && e.Action == in.Action {
			return true
		}
	}
	return false
}

func (s *Server) createDNSBlockEntry(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeDNSBlockEntry(w, r)
	if !ok {
		return
	}
	now := time.Now().UTC()
	in.ID, in.Created, in.Updated = "dnsbl-"+randHex(6), now, now
	s.mutateDNSBlocklist(w, r, "dns.blocklist.entry.create", func(b *dnsBlocklistConfig) (int, error) {
		if len(b.Entries) >= dnsBlockEntryLimit {
			return 409, fmt.Errorf("custom domains are limited to %d", dnsBlockEntryLimit)
		}
		if dnsEntryDuplicate(b.Entries, in, "") {
			return 409, fmt.Errorf("%s is already on the %s list", in.Domain, in.Action)
		}
		b.Entries = append(b.Entries, in)
		return 0, nil
	})
}

func (s *Server) updateDNSBlockEntry(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	in, ok := decodeDNSBlockEntry(w, r)
	if !ok {
		return
	}
	s.mutateDNSBlocklist(w, r, "dns.blocklist.entry.update", func(b *dnsBlocklistConfig) (int, error) {
		if dnsEntryDuplicate(b.Entries, in, id) {
			return 409, fmt.Errorf("%s is already on the %s list", in.Domain, in.Action)
		}
		for i := range b.Entries {
			if b.Entries[i].ID == id {
				in.ID, in.Created, in.Updated = id, b.Entries[i].Created, time.Now().UTC()
				b.Entries[i] = in
				return 0, nil
			}
		}
		return 404, fmt.Errorf("blocklist entry not found")
	})
}

func (s *Server) deleteDNSBlockEntry(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mutateDNSBlocklist(w, r, "dns.blocklist.entry.delete", func(b *dnsBlocklistConfig) (int, error) {
		for i := range b.Entries {
			if b.Entries[i].ID == id {
				b.Entries = append(b.Entries[:i], b.Entries[i+1:]...)
				return 0, nil
			}
		}
		return 404, fmt.Errorf("blocklist entry not found")
	})
}

func decodeDNSFeed(w http.ResponseWriter, r *http.Request) (dnsFeed, bool) {
	var in dnsFeed
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil {
		fail(w, 400, "invalid json")
		return in, false
	}
	in.Name, in.URL = strings.TrimSpace(in.Name), strings.TrimSpace(in.URL)
	u, err := url.Parse(in.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(in.URL) > 500 {
		fail(w, 400, "feed URL must be http(s), e.g. https://example.org/hosts.txt")
		return in, false
	}
	if in.Name == "" {
		in.Name = u.Host
	}
	if len(in.Name) > 80 {
		fail(w, 400, "feed name is too long")
		return in, false
	}
	return in, true
}

func (s *Server) createDNSFeed(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeDNSFeed(w, r)
	if !ok {
		return
	}
	in.ID, in.Count, in.LastRefresh, in.Error = "feed-"+randHex(6), 0, time.Time{}, ""
	refresh := false
	s.mutateDNSBlocklistThen(w, r, "dns.blocklist.feed.create", func(b *dnsBlocklistConfig) (int, error) {
		if len(b.Feeds) >= dnsFeedLimit {
			return 409, fmt.Errorf("at most %d blocklist feeds", dnsFeedLimit)
		}
		for _, f := range b.Feeds {
			if f.URL == in.URL {
				return 409, fmt.Errorf("that feed URL is already listed as %s", f.Name)
			}
		}
		b.Feeds = append(b.Feeds, in)
		refresh = in.Enabled && b.Enabled
		return 0, nil
	}, &refresh)
}

func (s *Server) updateDNSFeed(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	in, ok := decodeDNSFeed(w, r)
	if !ok {
		return
	}
	refresh := false
	s.mutateDNSBlocklistThen(w, r, "dns.blocklist.feed.update", func(b *dnsBlocklistConfig) (int, error) {
		for _, f := range b.Feeds {
			if f.ID != id && f.URL == in.URL {
				return 409, fmt.Errorf("that feed URL is already listed as %s", f.Name)
			}
		}
		for i := range b.Feeds {
			if b.Feeds[i].ID != id {
				continue
			}
			prev := b.Feeds[i]
			in.ID = id
			if prev.URL == in.URL {
				in.Count, in.LastRefresh, in.Error = prev.Count, prev.LastRefresh, prev.Error
			}
			refresh = b.Enabled && in.Enabled && (prev.URL != in.URL || !prev.Enabled)
			b.Feeds[i] = in
			return 0, nil
		}
		return 404, fmt.Errorf("feed not found")
	}, &refresh)
}

func (s *Server) deleteDNSFeed(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	refresh := false
	s.mutateDNSBlocklistThen(w, r, "dns.blocklist.feed.delete", func(b *dnsBlocklistConfig) (int, error) {
		for i := range b.Feeds {
			if b.Feeds[i].ID == id {
				b.Feeds = append(b.Feeds[:i], b.Feeds[i+1:]...)
				refresh = b.Enabled
				return 0, nil
			}
		}
		return 404, fmt.Errorf("feed not found")
	}, &refresh)
}

// mutateDNSBlocklistThen also reloads feeds in the background when *refresh is set by fn.
func (s *Server) mutateDNSBlocklistThen(w http.ResponseWriter, r *http.Request, action string, fn func(b *dnsBlocklistConfig) (int, error), refresh *bool) {
	ok := false
	s.mutateDNSBlocklist(w, r, action, func(b *dnsBlocklistConfig) (int, error) {
		code, err := fn(b)
		ok = err == nil
		return code, err
	})
	if ok && *refresh {
		s.refreshDNSBlocklistAsync()
	}
}
