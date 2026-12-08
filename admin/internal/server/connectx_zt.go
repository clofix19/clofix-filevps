package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/clofix/connectx/policy"
	cxadmin "github.com/clofix/filevps/admin/internal/connectx"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func connectXZT(spec proto.InstanceSpec) proto.ConnectXZeroTrust {
	zt := proto.DefaultConnectXZeroTrust()
	if spec.ConnectXZT != nil {
		zt = *spec.ConnectXZT
	}
	// Migrate legacy flat fields when ZT bag is empty/partial.
	if spec.ConnectXIdleMinutes != nil {
		zt.Session.IdleMinutes = policy.NormalizeIdleMinutes(*spec.ConnectXIdleMinutes)
	} else if spec.ConnectXJITMinutes != nil && zt.Session.IdleMinutes == 0 {
		zt.Session.IdleMinutes = policy.NormalizeIdleMinutes(*spec.ConnectXJITMinutes)
	}
	if spec.ConnectXMaxSessions != nil {
		switch *spec.ConnectXMaxSessions {
		case 1, 2, 3, 5:
			zt.Session.MaxSessions = *spec.ConnectXMaxSessions
		}
	}
	if spec.ConnectXRootLogin != nil {
		zt.Access.RootLogin = *spec.ConnectXRootLogin
	}
	if spec.ConnectXBindSourceIP != nil {
		zt.Access.BindSourceIP = *spec.ConnectXBindSourceIP
	}
	if spec.ConnectXDenyProfile != "" {
		zt.Commands.Profile = connectXDenyProfile(spec)
	}
	if spec.ConnectXDenyExtra != nil {
		zt.Commands.DenyExtra = append([]string{}, spec.ConnectXDenyExtra...)
	}
	return normalizeConnectXZT(zt)
}

func normalizeConnectXZT(z proto.ConnectXZeroTrust) proto.ConnectXZeroTrust {
	switch z.Session.IdleMinutes {
	case 5, 10, 15, 30:
	default:
		z.Session.IdleMinutes = 15
	}
	switch z.Session.MaxSessions {
	case 1, 2, 3, 5:
	default:
		z.Session.MaxSessions = 3
	}
	switch z.Session.MaxDurationMinutes {
	case 0, 15, 30, 60, 120:
	default:
		z.Session.MaxDurationMinutes = 60
	}
	switch z.Session.ReauthMinutes {
	case 0, 15, 30, 60:
	default:
		z.Session.ReauthMinutes = 0
	}
	z.Session.ForceDisconnect = true

	switch z.Access.JITMinutes {
	case 15, 30, 60:
	default:
		z.Access.JITMinutes = 30
	}
	if z.Access.OTPMode != "conditional" {
		z.Access.OTPMode = "always"
	}
	if z.Access.AdminApproval != "risk" {
		z.Access.AdminApproval = "always"
	}
	if z.Access.GeoMode != "allow" && z.Access.GeoMode != "block" {
		z.Access.GeoMode = "off"
	}
	if z.Access.AllowedCIDRs == nil {
		z.Access.AllowedCIDRs = []string{}
	}
	if z.Access.GuestUsers == nil {
		z.Access.GuestUsers = []string{}
	}
	if z.Access.GeoCountries == nil {
		z.Access.GeoCountries = []string{}
	}

	switch z.Commands.Profile {
	case policy.ProfileOff, policy.ProfileStrict, policy.ProfileCustom:
	default:
		z.Commands.Profile = policy.ProfileCustom
	}
	if z.Commands.DenyExtra == nil {
		z.Commands.DenyExtra = []string{}
	}

	if z.Network.RateLimitPerMin <= 0 {
		z.Network.RateLimitPerMin = 30
	}
	if z.Network.ConnectTimeoutSec <= 0 {
		z.Network.ConnectTimeoutSec = 60
	}
	switch z.Network.ConcurrentLimit {
	case 1, 2, 3, 5:
	default:
		z.Network.ConcurrentLimit = 3
	}
	z.Network.RelayOnly = true
	if z.Network.DirectGuestSSH != "restricted" {
		z.Network.DirectGuestSSH = "disabled"
	}
	if z.Network.SuspiciousAction != "alert" {
		z.Network.SuspiciousAction = "block"
	}
	z.Network.NetworkIsolation = true
	if z.Network.AllowedSources == nil {
		z.Network.AllowedSources = []string{}
	}

	switch z.Auth.OTPExpiryMinutes {
	case 2, 5, 10:
	default:
		z.Auth.OTPExpiryMinutes = 5
	}
	switch z.Auth.OTPAttempts {
	case 3, 5:
	default:
		z.Auth.OTPAttempts = 5
	}
	z.Auth.OTPReuseNever = true
	switch z.Auth.PairingExpiryMinutes {
	case 5, 15, 30, 60:
	default:
		z.Auth.PairingExpiryMinutes = 5
	}
	z.Auth.PairingOneTime = true
	switch z.Auth.FailLockoutAttempts {
	case 5, 10:
	default:
		z.Auth.FailLockoutAttempts = 5
	}
	switch z.Auth.LockoutMinutes {
	case 5, 15, 30:
	default:
		z.Auth.LockoutMinutes = 15
	}
	if z.Auth.DeviceVerification != "required" {
		z.Auth.DeviceVerification = "optional"
	}

	if z.Files.MaxFileMB <= 0 {
		z.Files.MaxFileMB = 50
	}
	if z.Files.SensitiveMode != "approval" {
		z.Files.SensitiveMode = "block"
	}
	if z.Files.RestrictedPaths == nil {
		z.Files.RestrictedPaths = []string{}
	}

	z.Audit.LoginAudit = true
	z.Audit.SessionAudit = true
	z.Audit.TamperEvident = true
	switch z.Audit.RetentionDays {
	case 30, 90, 180, 365:
	default:
		z.Audit.RetentionDays = 30
	}
	return z
}

func syncLegacyFromZT(spec *proto.InstanceSpec, zt proto.ConnectXZeroTrust) {
	idle := zt.Session.IdleMinutes
	max := zt.Session.MaxSessions
	root := zt.Access.RootLogin
	bind := zt.Access.BindSourceIP
	spec.ConnectXIdleMinutes = &idle
	spec.ConnectXJITMinutes = &idle
	spec.ConnectXMaxSessions = &max
	spec.ConnectXRootLogin = &root
	spec.ConnectXBindSourceIP = &bind
	spec.ConnectXDenyProfile = zt.Commands.Profile
	spec.ConnectXDenyExtra = append([]string{}, zt.Commands.DenyExtra...)
	cp := zt
	spec.ConnectXZT = &cp
}

func connectXIdleMinutes(spec proto.InstanceSpec) int {
	return connectXZT(spec).Session.IdleMinutes
}

func connectXMaxDurationMinutes(spec proto.InstanceSpec) int {
	zt := connectXZT(spec)
	if !zt.Session.AutoExpiry {
		return 0
	}
	return zt.Session.MaxDurationMinutes
}

// connectXHardExpiryMinutes is the hard wall-clock cap (max duration and/or reauth).
func connectXHardExpiryMinutes(spec proto.InstanceSpec) int {
	zt := connectXZT(spec)
	maxDur := 0
	if zt.Session.AutoExpiry {
		maxDur = zt.Session.MaxDurationMinutes
	}
	if re := zt.Session.ReauthMinutes; re > 0 {
		if maxDur == 0 || re < maxDur {
			maxDur = re
		}
	}
	return maxDur
}

func pairPolicyFromZT(zt proto.ConnectXZeroTrust) cxadmin.PairPolicy {
	ttlMin := zt.Auth.PairingExpiryMinutes
	if ttlMin <= 0 {
		ttlMin = 5
	}
	rate := zt.Network.RateLimitPerMin
	if rate <= 0 {
		rate = 30
	}
	fail := zt.Auth.FailLockoutAttempts
	if fail <= 0 {
		fail = 5
	}
	lock := zt.Auth.LockoutMinutes
	if lock <= 0 {
		lock = 15
	}
	attempts := zt.Auth.OTPAttempts
	if attempts <= 0 {
		attempts = 5
	}
	return cxadmin.PairPolicy{
		RatePerMin: rate, FailThreshold: fail, LockMinutes: lock,
		OTPAttempts: attempts, ChallengeTTL: time.Duration(ttlMin) * time.Minute,
	}
}

func connectXGuestAllowed(spec proto.InstanceSpec, user string) bool {
	user = strings.TrimSpace(strings.ToLower(user))
	list := connectXZT(spec).Access.GuestUsers
	if len(list) == 0 {
		return true
	}
	for _, u := range list {
		if strings.EqualFold(strings.TrimSpace(u), user) {
			return true
		}
	}
	return false
}

func connectXIPAllowed(spec proto.InstanceSpec, ipStr string) bool {
	zt := connectXZT(spec)
	cidrs := append([]string{}, zt.Access.AllowedCIDRs...)
	cidrs = append(cidrs, zt.Network.AllowedSources...)
	if len(cidrs) == 0 {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			_, n, err := net.ParseCIDR(raw)
			if err == nil && n.Contains(ip) {
				return true
			}
			continue
		}
		if p := net.ParseIP(raw); p != nil && p.Equal(ip) {
			return true
		}
	}
	return false
}

func cleanDenyExtra(extra []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(extra))
	for _, r := range extra {
		r = strings.TrimSpace(r)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	return out
}

// effectiveCommandDeny returns rules bound to the relay.
// Only Custom Command Rules (deny_extra) are enforced — no hardcoded
// category/builtins/file shell injections.
func effectiveCommandDeny(spec proto.InstanceSpec) (profile string, extra []string) {
	zt := connectXZT(spec)
	if !zt.Commands.ShellAccess {
		return policy.ProfileCustom, []string{".*"} // fail closed: deny everything (best-effort)
	}
	if zt.Commands.Profile == policy.ProfileOff {
		return policy.ProfileOff, nil
	}
	extra = cleanDenyExtra(zt.Commands.DenyExtra)
	if len(extra) == 0 {
		return policy.ProfileOff, nil
	}
	return policy.ProfileCustom, extra
}

func connectXCountry(r *http.Request) string {
	if r == nil {
		return ""
	}
	for _, h := range []string{"CF-IPCountry", "X-Clofix-Country", "X-Country-Code", "CloudFront-Viewer-Country"} {
		c := strings.ToUpper(strings.TrimSpace(r.Header.Get(h)))
		if c != "" && c != "XX" && c != "T1" {
			if len(c) > 2 {
				c = c[:2]
			}
			return c
		}
	}
	return ""
}

func connectXGeoAllowed(spec proto.InstanceSpec, country string) bool {
	zt := connectXZT(spec)
	mode := strings.ToLower(strings.TrimSpace(zt.Access.GeoMode))
	if mode == "" || mode == "off" {
		return true
	}
	list := make(map[string]bool, len(zt.Access.GeoCountries))
	for _, c := range zt.Access.GeoCountries {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		if len(c) > 2 {
			c = c[:2]
		}
		list[c] = true
	}
	if len(list) == 0 {
		return mode != "allow" // allow-list with no entries → deny; block-list empty → allow
	}
	country = strings.ToUpper(strings.TrimSpace(country))
	if country == "" {
		// Unknown country: fail closed for allow-list, open for block-list.
		return mode != "allow"
	}
	in := list[country]
	if mode == "allow" {
		return in
	}
	return !in
}

func connectXDeviceClientID(username, clientID string) string {
	clientID = strings.TrimSpace(clientID)
	if clientID != "" {
		return clientID
	}
	// Challenge username may be "connectx:<client_id>".
	u := strings.TrimSpace(username)
	if strings.HasPrefix(strings.ToLower(u), "connectx:") {
		return strings.TrimSpace(u[len("connectx:"):])
	}
	return ""
}

func connectXScheduleAllowed(spec proto.InstanceSpec, now time.Time) bool {
	raw := strings.TrimSpace(connectXZT(spec).Access.Schedule)
	if raw == "" {
		return true
	}
	// Formats: "Mon-Fri 09:00-18:00 UTC" or "09:00-18:00" (UTC).
	now = now.UTC()
	parts := strings.Fields(raw)
	dayPart, timePart := "", ""
	if len(parts) >= 2 {
		dayPart, timePart = parts[0], parts[1]
	} else if len(parts) == 1 && strings.Contains(parts[0], "-") && strings.Contains(parts[0], ":") {
		timePart = parts[0]
	} else {
		return true
	}
	if dayPart != "" && !scheduleDayOK(dayPart, now.Weekday()) {
		return false
	}
	if timePart == "" {
		return true
	}
	return scheduleTimeOK(timePart, now)
}

func scheduleDayOK(expr string, wd time.Weekday) bool {
	expr = strings.ToLower(strings.TrimSpace(expr))
	names := map[string]time.Weekday{
		"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
		"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
	}
	if strings.Contains(expr, "-") {
		ab := strings.SplitN(expr, "-", 2)
		if len(ab) != 2 {
			return true
		}
		a, okA := names[ab[0][:min(3, len(ab[0]))]]
		b, okB := names[ab[1][:min(3, len(ab[1]))]]
		if !okA || !okB {
			return true
		}
		for d := a; ; d = (d + 1) % 7 {
			if d == wd {
				return true
			}
			if d == b {
				break
			}
		}
		return false
	}
	key := expr
	if len(key) > 3 {
		key = key[:3]
	}
	want, ok := names[key]
	return !ok || want == wd
}

func scheduleTimeOK(expr string, now time.Time) bool {
	expr = strings.TrimSpace(expr)
	ab := strings.SplitN(expr, "-", 2)
	if len(ab) != 2 {
		return true
	}
	parse := func(s string) (int, bool) {
		s = strings.TrimSpace(s)
		var h, m int
		if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil {
			return 0, false
		}
		if h < 0 || h > 23 || m < 0 || m > 59 {
			return 0, false
		}
		return h*60 + m, true
	}
	start, ok1 := parse(ab[0])
	end, ok2 := parse(ab[1])
	if !ok1 || !ok2 {
		return true
	}
	cur := now.Hour()*60 + now.Minute()
	if start <= end {
		return cur >= start && cur <= end
	}
	// overnight window
	return cur >= start || cur <= end
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
