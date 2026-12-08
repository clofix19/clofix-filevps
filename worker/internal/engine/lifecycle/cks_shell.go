package lifecycle

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/creack/pty"
)

// CKSShellAttach bridges a relay SSH session into a host bash with KUBECONFIG for a CKS cluster.
func CKSShellAttach(clusterID, kubeconfigPath, displayName, relayURL, relaySSH, hostKeyB64, relaySessionID, shellSock string, lab bool) error {
	clusterID = strings.TrimSpace(clusterID)
	kubeconfigPath = strings.TrimSpace(kubeconfigPath)
	relaySessionID = strings.TrimSpace(relaySessionID)
	if clusterID == "" || relaySessionID == "" {
		return fmt.Errorf("cluster id and relay session required")
	}
	if kubeconfigPath == "" {
		return fmt.Errorf("kubeconfig path required")
	}
	if _, err := os.Stat(kubeconfigPath); err != nil {
		return fmt.Errorf("kubeconfig: %w", err)
	}

	sshAddr := strings.TrimSpace(relaySSH)
	if sshAddr == "" {
		sshAddr = strings.TrimSpace(os.Getenv("CLOFIX_RELAY_SSH"))
	}
	if sshAddr == "" {
		sshAddr = relaySSHFromHTTP(relayURL)
	}
	if hostKeyB64 == "" {
		hostKeyB64 = strings.TrimSpace(os.Getenv("CLOFIX_RELAY_HOST_KEY"))
	}
	stream, closer, err := connectXDialSSH(sshAddr, hostKeyB64, relaySessionID)
	if err != nil {
		return err
	}
	defer closer()

	host := strings.TrimSpace(displayName)
	if host == "" {
		host = clusterID
	}
	host = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, host)
	home := filepath.Dir(kubeconfigPath)
	if home == "" || home == "." {
		home = "/tmp"
	}

	shellBin, err := exec.LookPath("bash")
	if err != nil {
		shellBin = "/bin/sh"
	}
	path := "/usr/local/lib/clofix/cks-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	sock := strings.TrimSpace(shellSock)
	if sock == "" {
		sock = strings.TrimSpace(os.Getenv("CLOFIX_CKS_SOCK"))
	}
	labFlag := "0"
	if lab {
		labFlag = "1"
	}
	cmd := exec.Command(shellBin, "-il")
	cmd.Dir = home
	cmd.Env = []string{
		"PATH=" + path,
		"HOME=" + home,
		"USER=cks",
		"LOGNAME=cks",
		"SHELL=" + shellBin,
		"TERM=xterm-256color",
		"LANG=C.UTF-8",
		"KUBECONFIG=" + kubeconfigPath,
		"CLOFIX_CKS_CLUSTER_ID=" + clusterID,
		"CLOFIX_CKS_SOCK=" + sock,
		"CLOFIX_CKS_LAB=" + labFlag,
		"CLOFIX_KUBERNETES_FAKE=" + labFlag,
		"PS1=cks@" + host + `:\w\$ `,
	}
	ptmx, err := pty.Start(cmd)
	if err != nil {
		return fmt.Errorf("cks pty: %w", err)
	}
	defer ptmx.Close()
	_ = pty.Setsize(ptmx, &pty.Winsize{Rows: 40, Cols: 120})

	errCh := make(chan error, 2)
	go func() {
		_, copyErr := io.Copy(ptmx, stream)
		_ = ptmx.Close()
		_ = stream.Close()
		errCh <- copyErr
	}()
	go func() {
		_, copyErr := io.Copy(stream, ptmx)
		_ = ptmx.Close()
		_ = stream.Close()
		errCh <- copyErr
	}()
	<-errCh
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	_ = cmd.Wait()
	return nil
}
