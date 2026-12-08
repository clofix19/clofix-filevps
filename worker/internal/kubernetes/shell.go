package kubernetes

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PrepareShellKubeconfig writes or resolves a kubeconfig path for an interactive CKS shell.
func (m *Manager) PrepareShellKubeconfig(clusterID string) (path string, display string, lab bool, err error) {
	clusterID = strings.TrimSpace(clusterID)
	if clusterID == "" {
		return "", "", false, fmt.Errorf("cluster id required")
	}
	m.Lock()
	defer m.Unlock()
	rec, ok := m.records[clusterID]
	if !ok {
		for id, item := range m.records {
			if item.Spec.ID == clusterID || item.NodeID == clusterID {
				rec, ok, clusterID = item, true, id
				break
			}
		}
	}
	if !ok && !m.Fake {
		// Production control-plane may still have admin.conf before records refresh.
		if _, statErr := os.Stat("/etc/kubernetes/admin.conf"); statErr == nil {
			return "/etc/kubernetes/admin.conf", clusterID, false, nil
		}
		return "", "", false, fmt.Errorf("cluster not found on this worker")
	}
	dir := filepath.Join(m.Root, "shell", clusterID)
	if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
		return "", "", false, mkErr
	}
	path = filepath.Join(dir, "config")
	body := strings.TrimSpace(rec.Kubeconfig)
	if body == "" && !m.Fake {
		if raw, readErr := os.ReadFile("/etc/kubernetes/admin.conf"); readErr == nil {
			body = string(raw)
		}
	}
	if body == "" {
		if !m.Fake {
			return "", "", false, fmt.Errorf("kubeconfig unavailable for cluster")
		}
		body = fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://127.0.0.1:6443
    insecure-skip-tls-verify: true
  name: %s
contexts:
- context:
    cluster: %s
    user: admin
  name: %s
current-context: %s
users:
- name: admin
  user:
    token: cks-lab-stub.not-a-credential
`, clusterID, clusterID, clusterID, clusterID)
	}
	if writeErr := os.WriteFile(path, []byte(body), 0o600); writeErr != nil {
		return "", "", false, writeErr
	}
	display = clusterID
	if rec.Spec.ID != "" {
		display = rec.Spec.ID
	}
	return path, display, m.Fake, nil
}
