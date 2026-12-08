package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type kubectlRequest struct {
	ClusterID string   `json:"cluster_id"`
	Args      []string `json:"args"`
	Stdin     string   `json:"stdin,omitempty"`
}

type kubectlResponse struct {
	Stdout string `json:"stdout,omitempty"`
	Error  string `json:"error,omitempty"`
}

// StartShellAPI serves lab kubectl over a unix socket for the CKS terminal.
func (m *Manager) StartShellAPI(ctx context.Context) {
	path := m.ShellSockPath()
	_ = os.Remove(path)
	if err := os.MkdirAll(m.Root, 0o700); err != nil {
		return
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return
	}
	_ = os.Chmod(path, 0o660)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/kubectl", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var in kubectlRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&in); err != nil {
			writeKubectlJSON(w, 400, kubectlResponse{Error: "invalid request"})
			return
		}
		out, err := m.Kubectl(in.ClusterID, in.Args, in.Stdin)
		if err != nil {
			writeKubectlJSON(w, 200, kubectlResponse{Stdout: out, Error: err.Error()})
			return
		}
		writeKubectlJSON(w, 200, kubectlResponse{Stdout: out})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
		_ = ln.Close()
		_ = os.Remove(path)
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
}

func writeKubectlJSON(w http.ResponseWriter, code int, body kubectlResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

// DialKubectl sends a kubectl request to the local shell API socket.
func DialKubectl(sock, clusterID string, args []string, stdin string) (string, error) {
	sock = strings.TrimSpace(sock)
	if sock == "" {
		return "", fmt.Errorf("CLOFIX_CKS_SOCK is required")
	}
	client := &http.Client{
		Timeout: 3 * time.Minute,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	payload, _ := json.Marshal(kubectlRequest{ClusterID: clusterID, Args: args, Stdin: stdin})
	req, err := http.NewRequest(http.MethodPost, "http://cks/v1/kubectl", strings.NewReader(string(payload)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("cks shell api: %w (is clofix-worker running?)", err)
	}
	defer resp.Body.Close()
	var out kubectlResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.Error != "" {
		return out.Stdout, fmt.Errorf("%s", out.Error)
	}
	return out.Stdout, nil
}
