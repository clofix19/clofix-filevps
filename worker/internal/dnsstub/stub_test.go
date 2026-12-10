package dnsstub

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fakeWriter struct {
	remote net.Addr
	out    *dns.Msg
}

func (f *fakeWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("10.231.0.1"), Port: 53}
}
func (f *fakeWriter) RemoteAddr() net.Addr      { return f.remote }
func (f *fakeWriter) WriteMsg(m *dns.Msg) error { f.out = m; return nil }
func (f *fakeWriter) Write(b []byte) (int, error) {
	return len(b), nil
}
func (f *fakeWriter) Close() error        { return nil }
func (f *fakeWriter) TsigStatus() error   { return nil }
func (f *fakeWriter) TsigTimersOnly(bool) {}
func (f *fakeWriter) Hijack()             {}

func TestStubAddsGuestSubnetAndReplacesSpoofed(t *testing.T) {
	s := New("127.0.0.1:0")
	s.upstream, s.resolved = "198.51.100.53:53", "198.51.100.53:53"
	s.resolvAt = time.Now()
	var seen net.IP
	var seenTo string
	s.exchanger = func(m *dns.Msg, addr, network string) (*dns.Msg, error) {
		seenTo = addr
		opt := m.IsEdns0()
		subnets := 0
		for _, o := range opt.Option {
			if e, ok := o.(*dns.EDNS0_SUBNET); ok {
				seen = e.Address
				subnets++
			}
		}
		if subnets != 1 {
			t.Fatalf("exactly one ECS option, got %d", subnets)
		}
		r := new(dns.Msg)
		r.SetReply(m)
		r.SetEdns0(1232, false)
		r.IsEdns0().Option = append(r.IsEdns0().Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: seen})
		return r, nil
	}
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	req.SetEdns0(1232, false)
	req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: net.ParseIP("10.231.9.9").To4()})
	w := &fakeWriter{remote: &net.UDPAddr{IP: net.ParseIP("10.231.0.7"), Port: 5000}}
	s.ServeDNS(w, req)
	if seenTo != "198.51.100.53:53" || !seen.Equal(net.ParseIP("10.231.0.7")) {
		t.Fatalf("forwarded to %s with ECS %v", seenTo, seen)
	}
	for _, o := range w.out.IsEdns0().Option {
		if _, ok := o.(*dns.EDNS0_SUBNET); ok {
			t.Fatal("ECS must not leak back to the guest")
		}
	}
}

func TestStubFailsOpenToPublicResolvers(t *testing.T) {
	s := New("127.0.0.1:0")
	s.upstream, s.resolved, s.resolvAt = "198.51.100.53:53", "198.51.100.53:53", time.Now()
	var tried []string
	s.exchanger = func(m *dns.Msg, addr, network string) (*dns.Msg, error) {
		tried = append(tried, addr)
		if addr == "198.51.100.53:53" {
			return nil, errors.New("down")
		}
		r := new(dns.Msg)
		r.SetReply(m)
		return r, nil
	}
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	w := &fakeWriter{remote: &net.UDPAddr{IP: net.ParseIP("10.231.0.7"), Port: 5000}}
	s.ServeDNS(w, req)
	if len(tried) != 2 || tried[1] != Fallback[0] || w.out == nil || w.out.Rcode != dns.RcodeSuccess || s.FailOpenCount() != 1 {
		t.Fatalf("tried=%v out=%v failopen=%d", tried, w.out, s.FailOpenCount())
	}
	if w.out.IsEdns0() != nil {
		t.Fatal("client without EDNS gets no OPT back")
	}
}
