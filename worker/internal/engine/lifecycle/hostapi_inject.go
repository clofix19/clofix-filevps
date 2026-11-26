package lifecycle

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/clofix/filevps/worker/internal/hostapi"
)

// HostAPIRegistrar receives per-instance tokens when guests are prepared.
type HostAPIRegistrar interface {
	SetToken(instanceID, token string)
	RemoveToken(instanceID string)
}

var globalHostAPI HostAPIRegistrar

// SetHostAPIRegistrar wires the worker Host API used by guest clofix stateguard.
func SetHostAPIRegistrar(r HostAPIRegistrar) { globalHostAPI = r }

// injectHostAPI writes guest Host API config + token so `clofix stateguard …`
// works inside the VPS (auto on create/start).
func (e *Engine) injectHostAPI(id string) error {
	tok, err := hostapi.EnsureInstanceToken(e.StateDir, id)
	if err != nil {
		return err
	}
	if globalHostAPI != nil {
		globalHostAPI.SetToken(id, tok)
	}

	upper := e.upperDir(id)
	guardDir := filepath.Join(upper, "etc", "clofix", "guard")
	clofixDir := filepath.Join(upper, "etc", "clofix")
	if err := os.MkdirAll(guardDir, 0o755); err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(clofixDir, "instance-id"), []byte(id+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(guardDir, "host-token"), []byte(tok+"\n"), 0o600)

	cfgPath := filepath.Join(guardDir, "config.json")
	cfg := map[string]any{}
	if b, err := os.ReadFile(cfgPath); err == nil {
		_ = json.Unmarshal(b, &cfg)
	} else {
		// Seed from merged/lower if present.
		merged := filepath.Join(e.merged(id), "etc", "clofix", "guard", "config.json")
		if b, err := os.ReadFile(merged); err == nil {
			_ = json.Unmarshal(b, &cfg)
		}
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	if _, ok := cfg["schema_version"]; !ok {
		cfg["schema_version"] = 1
	}
	cfg["host_api"] = map[string]any{
		"enabled":    true,
		"endpoint":   hostapi.DefaultURL,
		"token_path": "/etc/clofix/guard/host-token",
	}
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, append(raw, '\n'), 0o644); err != nil {
		return err
	}

	// Prefer latest clofix CLI from image cache or builtin tarball.
	dstDir := filepath.Join(upper, "usr", "bin")
	_ = os.MkdirAll(dstDir, 0o755)
	dst := filepath.Join(dstDir, "clofix")
	if e.Images != nil {
		src := filepath.Join(e.Images.CacheDir, "clofix-linux", "1.0", "rootfs", "usr", "bin", "clofix")
		if b, err := os.ReadFile(src); err == nil {
			_ = os.WriteFile(dst, b, 0o755)
			return nil
		}
	}
	_ = extractClofixFromBuiltin(dst)
	return nil
}

func extractClofixFromBuiltin(dst string) error {
	candidates := []string{
		"/opt/clofix/builtin/clofix-linux/1.0/rootfs.tar.gz",
		filepath.Join("builtin", "clofix-linux", "1.0", "rootfs.tar.gz"),
	}
	var f *os.File
	var err error
	for _, p := range candidates {
		f, err = os.Open(p)
		if err == nil {
			break
		}
	}
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return os.ErrNotExist
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(hdr.Name)
		if name == "usr/bin/clofix" || name == "./usr/bin/clofix" {
			b, err := io.ReadAll(io.LimitReader(tr, 64<<20))
			if err != nil {
				return err
			}
			return os.WriteFile(dst, b, 0o755)
		}
	}
}
