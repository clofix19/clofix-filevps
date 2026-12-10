package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ScanVulnLimit caps the findings returned to the controller; counts always cover every finding.
const ScanVulnLimit = 300

var scanImageRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,254}$`)

var scanSeverityRank = map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}

type ScanFinding struct {
	ID        string `json:"id"`
	Severity  string `json:"severity"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
	Title     string `json:"title,omitempty"`
	URL       string `json:"url,omitempty"`
	Target    string `json:"target,omitempty"`
}

type ScanSummary struct {
	Status          string         `json:"status"`
	Reason          string         `json:"reason,omitempty"`
	Image           string         `json:"image"`
	Scanner         string         `json:"scanner,omitempty"`
	OS              string         `json:"os,omitempty"`
	Counts          map[string]int `json:"counts"`
	Total           int            `json:"total"`
	Fixable         int            `json:"fixable"`
	Vulnerabilities []ScanFinding  `json:"vulnerabilities"`
	Truncated       bool           `json:"truncated,omitempty"`
}

type trivyReport struct {
	Metadata struct {
		OS *struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
		} `json:"OS"`
	} `json:"Metadata"`
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
			PrimaryURL       string `json:"PrimaryURL"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func summarizeTrivy(image string, raw []byte) (ScanSummary, error) {
	var rep trivyReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return ScanSummary{}, fmt.Errorf("unreadable trivy report: %w", err)
	}
	sum := ScanSummary{Status: "completed", Image: image, Counts: map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}, Vulnerabilities: []ScanFinding{}}
	if rep.Metadata.OS != nil {
		sum.OS = strings.TrimSpace(rep.Metadata.OS.Family + " " + rep.Metadata.OS.Name)
	}
	seen := map[string]bool{}
	for _, res := range rep.Results {
		for _, v := range res.Vulnerabilities {
			key := v.VulnerabilityID + "|" + v.PkgName + "|" + v.InstalledVersion
			if seen[key] {
				continue
			}
			seen[key] = true
			sev := strings.ToUpper(v.Severity)
			if _, ok := scanSeverityRank[sev]; !ok {
				sev = "UNKNOWN"
			}
			sum.Counts[sev]++
			sum.Total++
			if v.FixedVersion != "" {
				sum.Fixable++
			}
			sum.Vulnerabilities = append(sum.Vulnerabilities, ScanFinding{ID: v.VulnerabilityID, Severity: sev, Package: v.PkgName, Installed: v.InstalledVersion, Fixed: v.FixedVersion, Title: trimRunes(v.Title, 200), URL: v.PrimaryURL, Target: res.Target})
		}
	}
	sort.SliceStable(sum.Vulnerabilities, func(i, j int) bool {
		a, b := sum.Vulnerabilities[i], sum.Vulnerabilities[j]
		if scanSeverityRank[a.Severity] != scanSeverityRank[b.Severity] {
			return scanSeverityRank[a.Severity] < scanSeverityRank[b.Severity]
		}
		if (a.Fixed != "") != (b.Fixed != "") {
			return a.Fixed != ""
		}
		return a.ID < b.ID
	})
	if len(sum.Vulnerabilities) > ScanVulnLimit {
		sum.Vulnerabilities, sum.Truncated = sum.Vulnerabilities[:ScanVulnLimit], true
	}
	return sum, nil
}

func trimRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func (m *Manager) securityScan(ctx context.Context, image string) (string, any, error) {
	image = strings.TrimSpace(image)
	if !scanImageRe.MatchString(image) {
		return "", nil, fmt.Errorf("enter an image reference such as nginx:1.27-alpine")
	}
	bin, err := exec.LookPath("trivy")
	if err != nil {
		return "", ScanSummary{Status: "unavailable", Reason: "trivy is not installed on this worker", Image: image, Counts: map[string]int{}, Vulnerabilities: []ScanFinding{}}, nil
	}
	cache := filepath.Join(m.stateDir, "trivy-cache")
	_ = os.MkdirAll(cache, 0o700)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, bin, "image", "--quiet", "--format", "json", "--scanners", "vuln", "--cache-dir", cache, "--timeout", "14m", "--", image)
	c.Env = m.dockerEnv()
	var stdout, stderr bytes.Buffer
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if ctx.Err() != nil {
			msg = "scan timed out after 15 minutes"
		}
		return trimRunes(msg, 4000), nil, fmt.Errorf("trivy scan failed: %s", trimRunes(lastLine(msg), 300))
	}
	sum, err := summarizeTrivy(image, stdout.Bytes())
	if err != nil {
		return "", nil, err
	}
	sum.Scanner = trivyVersion(ctx, bin)
	return fmt.Sprintf("%d vulnerabilities (%d critical, %d high)\n", sum.Total, sum.Counts["CRITICAL"], sum.Counts["HIGH"]), sum, nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		return strings.TrimSpace(s[i+1:])
	}
	return s
}

func trivyVersion(ctx context.Context, bin string) string {
	out, err := exec.CommandContext(ctx, bin, "--version").Output()
	if err != nil {
		return "trivy"
	}
	return "trivy " + strings.TrimSpace(strings.TrimPrefix(strings.SplitN(string(out), "\n", 2)[0], "Version:"))
}
