// Package dnsstub runs the guest-facing resolver on the bridge gateway. It forwards
// every query to the controller DNS with the guest address in EDNS Client Subnet so
// the controller can apply per-guest firewall, blocklist and rate limits.
package dnsstub

import (
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Fallback resolvers are used only when the controller DNS cannot be reached (fail-open).
var Fallback = []string{"1.1.1.1:53", "8.8.8.8:53"}

type Stub struct {
	listen string

	mu       sync.Mutex
	upstream string
	resolved string
	resolvAt time.Time
	udp, tcp *dns.Server

	failOpen  atomic.Int64
	lastWarn  atomic.Int64
	exchanger func(m *dns.Msg, addr, network string) (*dns.Msg, error)
}

func New(listen string) *Stub {
	return &Stub{listen: listen, exchanger: exchange}
}

func exchange(m *dns.Msg, addr, network string) (*dns.Msg, error) {
	c := &dns.Client{Net: network, Timeout: 2 * time.Second, UDPSize: 1232}
	resp, _, err := c.Exchange(m, addr)
	if err == nil && network == "udp" && resp != nil && resp.Truncated {
		return exchange(m, addr, "tcp")
	}
	return resp, err
}

// SetUpstream points the stub at the controller DNS; an empty address stops it.
func (s *Stub) SetUpstream(addr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if addr == s.upstream && (addr == "" || s.udp != nil) {
		return nil
	}
	s.upstream, s.resolved, s.resolvAt = addr, "", time.Time{}
	if addr == "" {
		s.stopLocked()
		return nil
	}
	if s.udp != nil {
		return nil
	}
	return s.startLocked()
}

func (s *Stub) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.udp != nil
}

func (s *Stub) startLocked() error {
	pc, err := net.ListenPacket("udp", s.listen)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.listen)
	if err != nil {
		pc.Close()
		return err
	}
	h := dns.HandlerFunc(s.ServeDNS)
	s.udp = &dns.Server{PacketConn: pc, Handler: h}
	s.tcp = &dns.Server{Listener: ln, Handler: h, ReadTimeout: 5 * time.Second}
	go func(srv *dns.Server) { _ = srv.ActivateAndServe() }(s.udp)
	go func(srv *dns.Server) { _ = srv.ActivateAndServe() }(s.tcp)
	log.Printf("guest DNS stub on %s → %s", s.listen, s.upstream)
	return nil
}

func (s *Stub) stopLocked() {
	if s.udp != nil {
		_ = s.udp.Shutdown()
		_ = s.tcp.Shutdown()
		s.udp, s.tcp = nil, nil
		log.Printf("guest DNS stub stopped")
	}
}

// target resolves the controller hostname at most once a minute.
func (s *Stub) target() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upstream == "" {
		return ""
	}
	if s.resolved != "" && time.Since(s.resolvAt) < time.Minute {
		return s.resolved
	}
	host, port, err := net.SplitHostPort(s.upstream)
	if err != nil {
		return ""
	}
	if net.ParseIP(host) == nil {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return s.resolved
		}
		host = ips[0].String()
	}
	s.resolved, s.resolvAt = net.JoinHostPort(host, port), time.Now()
	return s.resolved
}

func clientIP(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.UDPAddr:
		return v.IP
	case *net.TCPAddr:
		return v.IP
	}
	return nil
}

// WithClientSubnet replaces any client-supplied ECS with the real guest address.
func WithClientSubnet(req *dns.Msg, ip net.IP) *dns.Msg {
	m := req.Copy()
	opt := m.IsEdns0()
	if opt == nil {
		m.SetEdns0(1232, false)
		opt = m.IsEdns0()
	}
	kept := opt.Option[:0]
	for _, o := range opt.Option {
		if _, ok := o.(*dns.EDNS0_SUBNET); !ok {
			kept = append(kept, o)
		}
	}
	opt.Option = kept
	if ip != nil {
		e := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: ip.To4()}
		if ip.To4() == nil {
			e.Family, e.SourceNetmask, e.Address = 2, 128, ip
		}
		opt.Option = append(opt.Option, e)
	}
	return m
}

func (s *Stub) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	network := "udp"
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		network = "tcp"
	}
	var resp *dns.Msg
	var err error
	if up := s.target(); up != "" {
		resp, err = s.exchanger(WithClientSubnet(req, clientIP(w.RemoteAddr())), up, network)
	}
	if resp == nil {
		s.failOpen.Add(1)
		if now := time.Now().Unix(); now-s.lastWarn.Load() > 60 {
			s.lastWarn.Store(now)
			log.Printf("guest DNS stub: controller DNS unavailable (%v); forwarding to public resolvers without DNS firewall", err)
		}
		for _, fb := range Fallback {
			if resp, err = s.exchanger(req, fb, network); err == nil && resp != nil {
				break
			}
		}
	}
	if resp == nil {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
		return
	}
	resp.Id = req.Id
	if req.IsEdns0() == nil {
		extra := resp.Extra[:0]
		for _, rr := range resp.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, rr)
			}
		}
		resp.Extra = extra
	} else if opt := resp.IsEdns0(); opt != nil {
		kept := opt.Option[:0]
		for _, o := range opt.Option {
			if _, ok := o.(*dns.EDNS0_SUBNET); !ok {
				kept = append(kept, o)
			}
		}
		opt.Option = kept
	}
	if network == "udp" {
		size := dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > size {
			size = int(opt.UDPSize())
		}
		resp.Truncate(size)
	}
	_ = w.WriteMsg(resp)
}

// FailOpenCount reports queries answered by public resolvers while the controller was unreachable.
func (s *Stub) FailOpenCount() int64 { return s.failOpen.Load() }
