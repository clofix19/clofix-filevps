// Package stateguard implements host-side StateGuard capture and local repo layout.
package stateguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// FileChange mirrors controller pending-diff entries.
type FileChange struct {
	Path    string `json:"path"`
	Status  string `json:"status"`
	OldHash string `json:"old_hash,omitempty"`
	NewHash string `json:"new_hash,omitempty"`
}

// CaptureResult is written to disk and returned via OpResult.
type CaptureResult struct {
	InstanceID string       `json:"instance_id"`
	BaseCommit string       `json:"base_commit,omitempty"`
	Changes    []FileChange `json:"changes"`
	FileCount  int          `json:"file_count"`
	CapturedAt time.Time    `json:"captured_at"`
	Error      string       `json:"error,omitempty"`
}

// hashEntry is one file in the baseline inventory.
type hashEntry struct {
	Path string `json:"path"`
	Hash string `json:"hash"`
	Size int64  `json:"size"`
	Mode string `json:"mode"`
}

var excludePrefixes = []string{
	"/tmp/", "/var/tmp/", "/var/log/", "/var/cache/", "/run/", "/proc/", "/sys/", "/dev/",
	"/var/lib/mysql/", "/var/lib/postgresql/", "/var/lib/mongo/", "/var/lib/redis/",
	"/home/", "/root/.cache/", "/var/lib/docker/",
}

func excluded(rel string) bool {
	p := "/" + strings.TrimPrefix(filepath.ToSlash(rel), "/")
	if p == "/tmp" || p == "/var/log" || p == "/run" {
		return true
	}
	for _, ex := range excludePrefixes {
		if p == strings.TrimSuffix(ex, "/") || strings.HasPrefix(p, ex) {
			return true
		}
	}
	base := filepath.Base(p)
	if strings.HasSuffix(base, ".sock") || strings.HasSuffix(base, ".pid") {
		return true
	}
	return false
}

func root(stateDir, instanceID string) string {
	return filepath.Join(stateDir, "instances", instanceID, "stateguard")
}

// InitRepo creates the local StateGuard directory layout and optional bare git repo.
func InitRepo(stateDir, instanceID string) (localPath string, err error) {
	base := root(stateDir, instanceID)
	repo := filepath.Join(base, "repo.git")
	work := filepath.Join(base, "work")
	for _, d := range []string{
		repo, work,
		filepath.Join(base, "blobs"),
		filepath.Join(base, "commits"),
		filepath.Join(work, "packages"),
		filepath.Join(work, "configuration"),
		filepath.Join(work, "applications"),
		filepath.Join(work, "services"),
		filepath.Join(work, "security"),
		filepath.Join(work, "filesystem"),
		filepath.Join(work, "secrets"),
		filepath.Join(work, "recovery"),
		filepath.Join(work, "metadata"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", err
		}
	}
	writeIfMissing := func(path string, body []byte) error {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		return os.WriteFile(path, body, 0o600)
	}
	manifest := map[string]any{
		"version": 1, "instance_id": instanceID, "created_at": time.Now().UTC().Format(time.RFC3339),
		"exclusions": excludePrefixes,
	}
	b, _ := json.MarshalIndent(manifest, "", "  ")
	if err := writeIfMissing(filepath.Join(work, "manifest.json"), b); err != nil {
		return "", err
	}
	policy := map[string]any{"exclude_data_dirs": true, "modes": []string{"disabled", "monitor", "auto-heal", "strict"}}
	pb, _ := json.MarshalIndent(policy, "", "  ")
	_ = writeIfMissing(filepath.Join(work, "recovery", "policy.json"), pb)
	_ = writeIfMissing(filepath.Join(work, "secrets", "references.json"), []byte("[]\n"))
	_ = writeIfMissing(filepath.Join(work, "filesystem", "hashes.json"), []byte("{}\n"))

	if _, err := exec.LookPath("git"); err == nil {
		if _, statErr := os.Stat(filepath.Join(repo, "HEAD")); statErr != nil {
			cmd := exec.Command("git", "init", "--bare", repo)
			if out, err := cmd.CombinedOutput(); err != nil {
				return "", fmt.Errorf("git init: %s: %w", string(out), err)
			}
		}
	}
	return "instances/" + instanceID + "/stateguard/repo.git", nil
}

// CaptureUpper inventories the overlay upperdir and diffs against the last baseline.
func CaptureUpper(stateDir, instanceID, upperDir string) (CaptureResult, error) {
	res := CaptureResult{InstanceID: instanceID, Changes: []FileChange{}, CapturedAt: time.Now().UTC()}
	if _, err := InitRepo(stateDir, instanceID); err != nil {
		res.Error = err.Error()
		return res, err
	}
	base := root(stateDir, instanceID)
	work := filepath.Join(base, "work")
	prevPath := filepath.Join(work, "filesystem", "hashes.json")
	prev := map[string]hashEntry{}
	if b, err := os.ReadFile(prevPath); err == nil {
		_ = json.Unmarshal(b, &prev)
	}

	next := map[string]hashEntry{}
	err := filepath.Walk(upperDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(upperDir, path)
		if err != nil || rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			if excluded(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if excluded(rel) {
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		sum, err := hashFile(path)
		if err != nil {
			return nil
		}
		next[rel] = hashEntry{Path: rel, Hash: sum, Size: info.Size(), Mode: info.Mode().String()}
		_ = storeBlob(base, sum, path)
		return nil
	})
	if err != nil {
		res.Error = err.Error()
		return res, err
	}

	changes := make([]FileChange, 0)
	for path, ent := range next {
		old, ok := prev[path]
		if !ok {
			changes = append(changes, FileChange{Path: "/" + path, Status: "added", NewHash: ent.Hash})
			continue
		}
		if old.Hash != ent.Hash {
			changes = append(changes, FileChange{Path: "/" + path, Status: "modified", OldHash: old.Hash, NewHash: ent.Hash})
		}
	}
	for path, old := range prev {
		if _, ok := next[path]; !ok {
			changes = append(changes, FileChange{Path: "/" + path, Status: "deleted", OldHash: old.Hash})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	res.Changes = changes
	res.FileCount = len(next)

	nb, _ := json.MarshalIndent(next, "", "  ")
	_ = os.WriteFile(prevPath, nb, 0o600)
	meta := map[string]any{"file_count": len(next), "captured_at": res.CapturedAt, "change_count": len(changes)}
	mb, _ := json.MarshalIndent(meta, "", "  ")
	_ = os.WriteFile(filepath.Join(work, "filesystem", "metadata.json"), mb, 0o600)

	rb, _ := json.MarshalIndent(res, "", "  ")
	_ = os.WriteFile(filepath.Join(base, "last-capture.json"), rb, 0o600)
	return res, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func blobPath(base, hash string) string {
	hash = strings.TrimSpace(hash)
	if len(hash) < 4 {
		return filepath.Join(base, "blobs", hash)
	}
	return filepath.Join(base, "blobs", hash[:2], hash)
}

func storeBlob(base, hash, src string) error {
	dst := blobPath(base, hash)
	if st, err := os.Stat(dst); err == nil && st.Size() > 0 {
		return nil
	}
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	mode := fi.Mode().Perm()
	if mode == 0 {
		mode = 0o644
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	return os.Rename(tmp, dst)
}

func commitInventoryPath(base, commitID string) string {
	return filepath.Join(base, "commits", commitID, "hashes.json")
}

func loadInventory(path string) (map[string]hashEntry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]hashEntry{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func saveInventory(path string, inv map[string]hashEntry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(inv, "", "  ")
	return os.WriteFile(path, b, 0o600)
}

// modeFromEntry recovers file perms from inventory Mode ("-rwxr-xr-x").
// Older captures may have lost +x after a 0600 restore; path heuristics repair that.
func modeFromEntry(ent hashEntry) os.FileMode {
	mode := os.FileMode(0o644)
	m := ent.Mode
	if len(m) >= 10 && (m[0] == '-' || m[0] == 'L') {
		var perm os.FileMode
		bits := []struct {
			i   int
			bit os.FileMode
		}{
			{1, 0o400}, {2, 0o200}, {3, 0o100},
			{4, 0o040}, {5, 0o020}, {6, 0o010},
			{7, 0o004}, {8, 0o002}, {9, 0o001},
		}
		for _, b := range bits {
			if m[b.i] != '-' {
				perm |= b.bit
			}
		}
		if perm != 0 {
			mode = perm
		}
	}
	if mode&0o111 == 0 && typicallyExecutable(ent.Path) {
		// Prefer normal exec perms over OR-ing +x onto a broken 0600 capture.
		mode = 0o755
	}
	return mode
}

func typicallyExecutable(rel string) bool {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "/")
	base := filepath.Base(rel)
	dir := filepath.Dir(rel)
	switch dir {
	case "bin", "sbin", "usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin",
		"etc/init.d", "etc/rc.local":
		return true
	}
	if strings.HasPrefix(rel, "etc/init.d/") || (strings.HasPrefix(rel, "opt/") && strings.Contains(rel, "/bin/")) {
		return true
	}
	// Common service helpers shipped without a standard bin dir prefix.
	if base == "nginx" || base == "apache2" || base == "httpd" || base == "redis-server" ||
		base == "mysqld" || base == "mariadbd" || base == "php-fpm" || base == "php-fpm8.3" {
		return true
	}
	return false
}

func restoreBlobTo(base, hash, dst string, mode os.FileMode) error {
	src := blobPath(base, hash)
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("missing blob %s: %w", hash[:12], err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if mode == 0 {
		mode = 0o644
	}
	tmp := dst + ".sgrestore"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}

// restoreUpperToInventory makes the live rootfs match trusted inventory using content blobs.
// upperDir is walked for inventory drift (overlay upper only). Mutations go through liveRoot
// (merged overlay mount) so deletes create proper whiteouts and avoid ghost inodes.
func restoreUpperToInventory(base, upperDir, liveRoot string, trusted map[string]hashEntry) error {
	if liveRoot == "" {
		liveRoot = upperDir
	}
	current := map[string]string{}
	_ = filepath.Walk(upperDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		rel, err := filepath.Rel(upperDir, path)
		if err != nil || rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			if excluded(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		// Clear stale whiteouts / char devices left from prior deletes when we will restore.
		if !info.Mode().IsRegular() {
			if _, ok := trusted[rel]; ok {
				_ = os.Remove(filepath.Join(liveRoot, filepath.FromSlash(rel)))
				_ = os.Remove(path)
			}
			return nil
		}
		if excluded(rel) {
			return nil
		}
		sum, err := hashFile(path)
		if err != nil {
			return nil
		}
		current[rel] = sum
		want, ok := trusted[rel]
		if !ok {
			// Delete via merged mount so overlayfs records the unlink correctly.
			_ = os.Remove(filepath.Join(liveRoot, filepath.FromSlash(rel)))
			_ = os.Remove(path)
			return nil
		}
		if want.Hash != sum {
			_ = os.Remove(filepath.Join(liveRoot, filepath.FromSlash(rel)))
			_ = os.Remove(path)
			delete(current, rel)
		}
		return nil
	})
	for rel, ent := range trusted {
		dst := filepath.Join(liveRoot, filepath.FromSlash(rel))
		wantMode := modeFromEntry(ent)
		if have, ok := current[rel]; ok && have == ent.Hash {
			if fi, err := os.Stat(dst); err == nil && fi.Mode().IsRegular() {
				// Content ok — still repair perms (older restores left 0600 on bins/init.d).
				if fi.Mode().Perm() != wantMode {
					_ = os.Chmod(dst, wantMode)
				}
				continue
			}
		}
		if err := restoreBlobTo(base, ent.Hash, dst, wantMode); err != nil {
			return fmt.Errorf("restore %s: %w", rel, err)
		}
	}
	return nil
}

// FreezeCommitInventory saves the current capture as a named commit without restoring.
func FreezeCommitInventory(stateDir, instanceID, commitID string) error {
	if _, err := InitRepo(stateDir, instanceID); err != nil {
		return err
	}
	base := root(stateDir, instanceID)
	hashes := filepath.Join(base, "work", "filesystem", "hashes.json")
	trusted := filepath.Join(base, "work", "filesystem", "trusted-hashes.json")
	b, err := os.ReadFile(hashes)
	if err != nil {
		return fmt.Errorf("no capture to freeze: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(base, "commits", commitID), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(commitInventoryPath(base, commitID), b, 0o600); err != nil {
		return err
	}
	_ = os.WriteFile(trusted, b, 0o600)
	meta := map[string]any{
		"commit_id": commitID, "frozen_at": time.Now().UTC().Format(time.RFC3339),
	}
	mb, _ := json.MarshalIndent(meta, "", "  ")
	return os.WriteFile(filepath.Join(base, "active.json"), mb, 0o600)
}

// ActivateCommit records the active trusted commit. If restoreFrom (or commitID) has a
// saved inventory, live rootfs is restored from content blobs to that inventory.
// upperDir is the overlay upper; liveRoot should be the merged mount when available.
func ActivateCommit(stateDir, instanceID, commitID, restoreFrom, upperDir, liveRoot string) error {
	if _, err := InitRepo(stateDir, instanceID); err != nil {
		return err
	}
	base := root(stateDir, instanceID)
	work := filepath.Join(base, "work")
	hashes := filepath.Join(work, "filesystem", "hashes.json")
	trusted := filepath.Join(work, "filesystem", "trusted-hashes.json")
	if liveRoot == "" {
		liveRoot = upperDir
	}

	srcID := strings.TrimSpace(restoreFrom)
	if srcID == "" {
		srcID = strings.TrimSpace(commitID)
	}
	inv, invErr := loadInventory(commitInventoryPath(base, srcID))
	if invErr != nil && srcID != commitID && commitID != "" {
		inv, invErr = loadInventory(commitInventoryPath(base, commitID))
	}
	if invErr == nil && len(inv) > 0 && upperDir != "" {
		if err := restoreUpperToInventory(base, upperDir, liveRoot, inv); err != nil {
			return err
		}
		_ = saveInventory(hashes, inv)
		_ = saveInventory(trusted, inv)
		if commitID != srcID {
			_ = saveInventory(commitInventoryPath(base, commitID), inv)
		}
	} else {
		// Freeze current capture as this commit's inventory (first activate / commit).
		if b, err := os.ReadFile(hashes); err == nil {
			_ = os.WriteFile(trusted, b, 0o600)
			_ = os.MkdirAll(filepath.Join(base, "commits", commitID), 0o700)
			_ = os.WriteFile(commitInventoryPath(base, commitID), b, 0o600)
		}
	}
	meta := map[string]any{
		"commit_id": commitID, "restore_from": srcID,
		"activated_at": time.Now().UTC().Format(time.RFC3339),
	}
	mb, _ := json.MarshalIndent(meta, "", "  ")
	return os.WriteFile(filepath.Join(base, "active.json"), mb, 0o600)
}

// VerifyAgainstTrusted diffs upper against trusted-hashes.json without rewriting the trusted baseline.
func VerifyAgainstTrusted(stateDir, instanceID, upperDir string) (CaptureResult, error) {
	res := CaptureResult{InstanceID: instanceID, Changes: []FileChange{}, CapturedAt: time.Now().UTC()}
	base := root(stateDir, instanceID)
	trustedPath := filepath.Join(base, "work", "filesystem", "trusted-hashes.json")
	prev := map[string]hashEntry{}
	if b, err := os.ReadFile(trustedPath); err == nil {
		_ = json.Unmarshal(b, &prev)
	} else {
		// fall back to last hashes / capture
		return CaptureUpper(stateDir, instanceID, upperDir)
	}
	next := map[string]hashEntry{}
	_ = filepath.Walk(upperDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		rel, err := filepath.Rel(upperDir, path)
		if err != nil || rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			if excluded(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if excluded(rel) || !info.Mode().IsRegular() {
			return nil
		}
		sum, err := hashFile(path)
		if err != nil {
			return nil
		}
		next[rel] = hashEntry{Path: rel, Hash: sum, Size: info.Size(), Mode: info.Mode().String()}
		return nil
	})
	changes := make([]FileChange, 0)
	for path, ent := range next {
		old, ok := prev[path]
		if !ok {
			changes = append(changes, FileChange{Path: "/" + path, Status: "added", NewHash: ent.Hash})
			continue
		}
		if old.Hash != ent.Hash {
			changes = append(changes, FileChange{Path: "/" + path, Status: "modified", OldHash: old.Hash, NewHash: ent.Hash})
		}
	}
	for path, old := range prev {
		if _, ok := next[path]; !ok {
			changes = append(changes, FileChange{Path: "/" + path, Status: "deleted", OldHash: old.Hash})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	res.Changes = changes
	res.FileCount = len(next)
	rb, _ := json.MarshalIndent(res, "", "  ")
	_ = os.WriteFile(filepath.Join(base, "last-verify.json"), rb, 0o600)
	return res, nil
}

// HealQuarantine quarantines drift and restores trusted file contents from blobs.
// liveRoot should be the merged overlay mount when available (falls back to upperDir).
func HealQuarantine(stateDir, instanceID, upperDir, liveRoot string) (CaptureResult, error) {
	res := CaptureResult{InstanceID: instanceID, Changes: []FileChange{}, CapturedAt: time.Now().UTC()}
	base := root(stateDir, instanceID)
	trustedPath := filepath.Join(base, "work", "filesystem", "trusted-hashes.json")
	hashesPath := filepath.Join(base, "work", "filesystem", "hashes.json")
	if liveRoot == "" {
		liveRoot = upperDir
	}
	trusted, err := loadInventory(trustedPath)
	if err != nil {
		res.Error = "no trusted baseline"
		return res, fmt.Errorf("no trusted baseline: %w", err)
	}
	verify, _ := VerifyAgainstTrusted(stateDir, instanceID, upperDir)
	forensics := filepath.Join(base, "forensics", time.Now().UTC().Format("20060102T150405"))
	_ = os.MkdirAll(forensics, 0o700)
	for _, c := range verify.Changes {
		rel := strings.TrimPrefix(c.Path, "/")
		src := filepath.Join(liveRoot, filepath.FromSlash(rel))
		if c.Status == "added" || c.Status == "modified" {
			dst := filepath.Join(forensics, filepath.FromSlash(rel))
			_ = os.MkdirAll(filepath.Dir(dst), 0o700)
			_ = os.Rename(src, dst)
		}
		res.Changes = append(res.Changes, c)
	}
	if err := restoreUpperToInventory(base, upperDir, liveRoot, trusted); err != nil {
		res.Error = err.Error()
		return res, err
	}
	_ = saveInventory(hashesPath, trusted)
	vb, _ := json.MarshalIndent(verify, "", "  ")
	_ = os.WriteFile(filepath.Join(forensics, "drift.json"), vb, 0o600)
	res.FileCount = len(res.Changes)
	return res, nil
}
