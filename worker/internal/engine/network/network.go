// Package network configures a private bridge for instances and forwards selected service ports.
package network

import (
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/clofix/filevps/worker/pkg/proto"
)

const (
	bridgeName = "cfbr0"
	bridgeAddr = "10.231.0.1/16"
	subnet     = "10.231.0.0/16"
)

type Manager struct{}

func New() *Manager { return &Manager{} }

func command(name string, args ...string) ([]byte, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %s: %w", name, strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return out, nil
}

func names(id string) (string, string) {
	h := sha256.Sum256([]byte(id))
	s := fmt.Sprintf("%x", h[:3])
	return "cfh" + s, "cfp" + s
}

// HostInterface is the host-side veth name for an instance.
func HostInterface(id string) string {
	host, _ := names(id)
	return host
}

// SetPortIsolated toggles bridge port isolation for an instance's host veth.
// Isolated ports cannot talk to other isolated ports on cfbr0.
func (m *Manager) SetPortIsolated(id string, isolated bool) error {
	hostIf := HostInterface(id)
	mode := "on"
	if !isolated {
		mode = "off"
	}
	if _, err := command("ip", "link", "show", hostIf); err != nil {
		return fmt.Errorf("host interface %s not found: %w", hostIf, err)
	}
	if _, err := command("bridge", "link", "set", "dev", hostIf, "isolated", mode); err != nil {
		return err
	}
	return nil
}

func firewall() error {
	if out, err := command("nft", "list", "table", "ip", "clofix"); err == nil {
		// Existing lab tables omitted east-west bridge traffic; Redis/cluster peers need it.
		if !strings.Contains(string(out), `iifname "cfbr0" oifname "cfbr0" accept`) {
			if _, err := command("nft", "insert", "rule", "ip", "clofix", "forward",
				"iifname", "cfbr0", "oifname", "cfbr0", "accept"); err != nil {
				return fmt.Errorf("enable VPS-to-VPS forwarding: %w", err)
			}
		}
		return nil
	}
	rules := `table ip clofix {
 chain forward {
  type filter hook forward priority filter; policy drop;
  iifname "cfbr0" ip daddr 169.254.169.254 drop
  iifname "cfbr0" oifname "cfbr0" accept
  iifname "cfbr0" oifname != "cfbr0" accept
  iifname != "cfbr0" oifname "cfbr0" ct status dnat accept
  iifname != "cfbr0" oifname "cfbr0" ct state established,related accept
 }
 chain prerouting { type nat hook prerouting priority dstnat; policy accept; }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
  oifname != "cfbr0" ip saddr 10.231.0.0/16 masquerade
 }
}`
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		if _, again := command("nft", "list", "table", "ip", "clofix"); again == nil {
			return nil
		}
		return fmt.Errorf("initialize nftables: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func ensureBridge() error {
	if _, err := command("ip", "link", "show", bridgeName); err != nil {
		if _, err = command("ip", "link", "add", bridgeName, "type", "bridge"); err != nil {
			return err
		}
	}
	if _, err := command("ip", "addr", "replace", bridgeAddr, "dev", bridgeName); err != nil {
		return err
	}
	if _, err := command("ip", "link", "set", bridgeName, "up"); err != nil {
		return err
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
		return fmt.Errorf("enable IPv4 forwarding: %w", err)
	}
	// Guests pick BBR in their own netns only if the host kernel has it loaded.
	_, _ = command("modprobe", "-q", "tcp_bbr")
	return firewall()
}

// Setup attaches a veth pair, assigns the private address and installs service port mappings.
func (m *Manager) Setup(id string, pid int, spec proto.InstanceSpec) error {
	address := spec.IPAddress
	sshPort := spec.SSHPort
	parsed := net.ParseIP(address).To4()
	_, network, _ := net.ParseCIDR(subnet)
	if parsed == nil || !network.Contains(parsed) || parsed[3] < 2 || !proto.ValidHostSSHPort(sshPort) || pid <= 0 {
		return fmt.Errorf("invalid instance network settings")
	}
	// Reconciliation may be recreating an instance after the worker process restarted.
	m.Cleanup(id, sshPort)
	if err := ensureBridge(); err != nil {
		return err
	}
	hostIf, peerIf := names(id)
	if _, err := command("ip", "link", "show", hostIf); err == nil {
		command("ip", "link", "del", hostIf)
	}
	if _, err := command("ip", "link", "add", hostIf, "type", "veth", "peer", "name", peerIf); err != nil {
		return err
	}
	cleanupLink := true
	defer func() {
		if cleanupLink {
			command("ip", "link", "del", hostIf)
		}
	}()
	isolated := "on"
	if spec.AllowVPCPeers != nil && *spec.AllowVPCPeers {
		isolated = "off"
	}
	steps := [][]string{
		{"ip", "link", "set", hostIf, "master", bridgeName},
		{"bridge", "link", "set", "dev", hostIf, "isolated", isolated},
		{"ip", "link", "set", hostIf, "up"},
		{"ip", "link", "set", peerIf, "netns", strconv.Itoa(pid)},
		{"nsenter", "-t", strconv.Itoa(pid), "-n", "ip", "link", "set", peerIf, "name", "eth0"},
		{"nsenter", "-t", strconv.Itoa(pid), "-n", "ip", "link", "set", "lo", "up"},
		{"nsenter", "-t", strconv.Itoa(pid), "-n", "ip", "addr", "add", address + "/16", "dev", "eth0"},
		{"nsenter", "-t", strconv.Itoa(pid), "-n", "ip", "link", "set", "eth0", "up"},
		{"nsenter", "-t", strconv.Itoa(pid), "-n", "ip", "route", "replace", "default", "via", "10.231.0.1"},
	}
	for _, extra := range spec.SecondaryIPs {
		if ValidGuestAddress(extra) && extra != address {
			steps = append(steps, []string{"nsenter", "-t", strconv.Itoa(pid), "-n", "ip", "addr", "add", extra + "/16", "dev", "eth0"})
		}
	}
	for _, step := range steps {
		if _, err := command(step[0], step[1:]...); err != nil {
			return err
		}
	}
	if err := m.SyncPorts(id, address, sshPort, spec); err != nil {
		return err
	}
	cleanupLink = false
	return nil
}

// ValidGuestAddress reports whether address can be assigned to a guest on cfbr0.
func ValidGuestAddress(address string) bool {
	parsed := net.ParseIP(address).To4()
	_, network, _ := net.ParseCIDR(subnet)
	return parsed != nil && network.Contains(parsed) && parsed[3] >= 2 && !(parsed[2] == 255 && parsed[3] == 255)
}

// ChangeAddress moves a running guest's eth0 from oldIP to newIP without restarting it.
func (m *Manager) ChangeAddress(pid int, oldIP, newIP string) error {
	if pid <= 0 || !ValidGuestAddress(newIP) {
		return fmt.Errorf("invalid instance network settings")
	}
	ns := []string{"nsenter", "-t", strconv.Itoa(pid), "-n", "ip"}
	if _, err := command(ns[0], append(ns[1:], "addr", "replace", newIP+"/16", "dev", "eth0")...); err != nil {
		return err
	}
	if oldIP != "" && oldIP != newIP {
		_, _ = command(ns[0], append(ns[1:], "addr", "del", oldIP+"/16", "dev", "eth0")...)
	}
	if _, err := command(ns[0], append(ns[1:], "route", "replace", "default", "via", "10.231.0.1")...); err != nil {
		return err
	}
	_, _ = command("ip", "neigh", "flush", "dev", bridgeName, "to", newIP)
	if oldIP != "" {
		_, _ = command("ip", "neigh", "flush", "dev", bridgeName, "to", oldIP)
	}
	return nil
}

// SyncSecondaryAddresses adds and removes extra eth0 addresses on a running guest.
func (m *Manager) SyncSecondaryAddresses(pid int, previous, next []string) error {
	if pid <= 0 {
		return fmt.Errorf("invalid instance network settings")
	}
	keep := map[string]bool{}
	for _, ip := range next {
		if !ValidGuestAddress(ip) {
			return fmt.Errorf("invalid secondary address %q", ip)
		}
		keep[ip] = true
	}
	ns := []string{"nsenter", "-t", strconv.Itoa(pid), "-n", "ip"}
	for _, ip := range previous {
		if !keep[ip] {
			_, _ = command(ns[0], append(ns[1:], "addr", "del", ip+"/16", "dev", "eth0")...)
			_, _ = command("ip", "neigh", "flush", "dev", bridgeName, "to", ip)
		}
	}
	for _, ip := range next {
		if _, err := command(ns[0], append(ns[1:], "addr", "replace", ip+"/16", "dev", "eth0")...); err != nil {
			return err
		}
		_, _ = command("ip", "neigh", "flush", "dev", bridgeName, "to", ip)
	}
	return nil
}

func (m *Manager) SyncPorts(id, address string, sshPort int, spec proto.InstanceSpec) error {
	mappings := spec.PortMappings
	for _, mapping := range mappings {
		protocol := strings.ToLower(mapping.Protocol)
		if (protocol != "tcp" && protocol != "udp") || !proto.ValidHostCustomPort(mapping.HostPort) || mapping.GuestPort < 1 || mapping.GuestPort > 65535 {
			return fmt.Errorf("invalid port mapping %s %d:%d", protocol, mapping.HostPort, mapping.GuestPort)
		}
	}
	m.removeRules(id)
	comment := "clofix-vps-" + id
	add := func(protocol string, hostPort, guestPort int) error {
		_, err := command("nft", "add", "rule", "ip", "clofix", "prerouting", protocol, "dport", strconv.Itoa(hostPort), "dnat", "to", net.JoinHostPort(address, strconv.Itoa(guestPort)), "comment", comment)
		return err
	}
	for _, mapping := range []struct {
		protocol    string
		host, guest int
	}{
		{"tcp", sshPort, 22},
		{"tcp", proto.HostHTTPPort(sshPort), 80},
		{"tcp", proto.HostHTTPSPort(sshPort), 443},
	} {
		if !proto.ManagedPublished(spec, mapping.guest) {
			continue
		}
		if err := add(mapping.protocol, mapping.host, mapping.guest); err != nil {
			return err
		}
	}
	for _, mapping := range mappings {
		protocol := strings.ToLower(mapping.Protocol)
		if err := add(protocol, mapping.HostPort, mapping.GuestPort); err != nil {
			return err
		}
	}
	return nil
}

// Cleanup removes an instance's DNAT rules and host-side veth.
func (m *Manager) Cleanup(id string, sshPort int) {
	hostIf, _ := names(id)
	m.removeRules(id)
	m.RemoveVPSFirewall(id)
	command("ip", "link", "del", hostIf)
}

func (m *Manager) removeRules(id string) {
	if out, err := command("nft", "-a", "list", "chain", "ip", "clofix", "prerouting"); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, "clofix-vps-"+id) {
				continue
			}
			fields := strings.Fields(line)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "handle" {
					command("nft", "delete", "rule", "ip", "clofix", "prerouting", "handle", fields[i+1])
					break
				}
			}
		}
	}
}
