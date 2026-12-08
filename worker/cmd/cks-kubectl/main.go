package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	wk8s "github.com/clofix/filevps/worker/internal/kubernetes"
)

func main() {
	sock := strings.TrimSpace(os.Getenv("CLOFIX_CKS_SOCK"))
	cluster := strings.TrimSpace(os.Getenv("CLOFIX_CKS_CLUSTER_ID"))
	if sock == "" {
		sock = strings.TrimSpace(os.Getenv("CLOFIX_STATE_DIR")) + "/kubernetes/shell.sock"
		if strings.HasPrefix(sock, "/kubernetes/") {
			sock = "/var/lib/clofix-filevps/kubernetes/shell.sock"
		}
	}
	if cluster == "" {
		fmt.Fprintln(os.Stderr, "CLOFIX_CKS_CLUSTER_ID is not set; open the CKS Terminal from the console")
		os.Exit(1)
	}
	args := os.Args[1:]
	stdin := ""
	needsStdin := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-f" || a == "--filename" {
			if i+1 < len(args) && args[i+1] == "-" {
				needsStdin = true
			}
		}
		if strings.HasPrefix(a, "-f=-") || strings.HasPrefix(a, "--filename=-") || a == "-f=-" {
			needsStdin = true
		}
	}
	if needsStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 2<<20))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		stdin = string(raw)
	}
	out, err := wk8s.DialKubectl(sock, cluster, args, stdin)
	if out != "" {
		fmt.Fprint(os.Stdout, out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
