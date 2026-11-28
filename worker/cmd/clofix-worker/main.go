// clofix-worker is one binary: worker agent + clofix-fx engine + scheduler logic.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/clofix/filevps/worker/internal/agent"
	"github.com/clofix/filevps/worker/internal/config"
	"github.com/clofix/filevps/worker/internal/engine/lifecycle"
	"github.com/clofix/filevps/worker/internal/engine/namespaces"
	"github.com/clofix/filevps/worker/internal/engine/stateguard"
	"github.com/clofix/filevps/worker/internal/hostapi"
	"github.com/clofix/filevps/worker/internal/hostcheck"
	"github.com/clofix/filevps/worker/internal/swap"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage: clofix-worker <command>
  run                 start the worker daemon (agent + fx engine + scheduler admission)
  enroll              enroll with a controller: --controller URL --ca ca.pem (token read from a secure prompt)
  check               validate host kernel features
  status              list local instances
  fx                  guest-engine CLI: create|start|exec|delete
  stateguard          StateGuard host ops: init|status|diff|capture|activate|verify|heal <instance-id> [commit-id]
  version`)
	os.Exit(2)
}

func main() {
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "fx-init": // internal: executed inside the new namespaces by the engine
		if err := namespaces.RunInit(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "fx-init:", err)
			os.Exit(1)
		}
	case "fx-confine": // internal: apply guest seccomp, then exec (used by fx exec)
		if err := namespaces.RunConfined(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "fx-confine:", err)
			os.Exit(1)
		}
	case "version":
		fmt.Println("clofix-worker", agent.Version)
	case "check":
		bad := 0
		for _, r := range hostcheck.Run() {
			mark := "ok  "
			if !r.OK {
				mark = "FAIL"
				if r.Required {
					bad++
				}
			}
			fmt.Printf("[%s] %s %s\n", mark, r.Name, r.Detail)
		}
		if bad > 0 {
			os.Exit(1)
		}
	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		url := fs.String("controller", "", "controller worker-API URL, e.g. https://controller:8443")
		ca := fs.String("ca", "", "path to the controller CA certificate")
		install := fs.String("installation-id", "", "controller Installation ID (ctl-…); defaults to CLOFIX_INSTALLATION_ID / baked build ID")
		fs.Parse(os.Args[2:])
		if *url == "" || *ca == "" {
			fs.Usage()
			os.Exit(2)
		}
		tok, err := agent.ReadSecret("Enrollment token: ")
		if err != nil {
			log.Fatal(err)
		}
		cfg, _ := config.Load()
		if id := strings.TrimSpace(*install); id != "" {
			cfg.InstallationID = id
		}
		cfg, err = agent.Enroll(*url, *ca, tok, cfg)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("enrolled as", cfg.WorkerID, "installation", cfg.InstallationID)
	case "status":
		cfg, _ := config.Load()
		eng := lifecycle.New(cfg)
		eng.Load()
		for _, s := range eng.Statuses() {
			fmt.Printf("%-24s %-12s pid=%d %s\n", s.ID, s.State, s.Pid, s.Error)
		}
	case "fx":
		if err := runFX(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "stateguard":
		if err := runStateGuard(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "run":
		run()
	default:
		usage()
	}
}

func runStateGuard(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: clofix-worker stateguard <init|status|diff|capture|activate|verify|heal> <instance-id> [commit-id]")
	}
	cmd, id := args[0], args[1]
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	eng := lifecycle.New(cfg)
	if err := eng.Load(); err != nil {
		return err
	}
	switch cmd {
	case "init":
		out, err := eng.StateGuardInit(id)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	case "capture", "diff":
		out, err := eng.StateGuardCapture(id)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	case "activate":
		commitID := ""
		if len(args) > 2 {
			commitID = args[2]
		}
		out, err := eng.StateGuardActivate(id, commitID)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	case "verify":
		out, err := eng.StateGuardVerify(id)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	case "heal":
		out, err := eng.StateGuardHeal(id)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	case "status":
		path := filepath.Join(config.StateDir(), "instances", id, "stateguard", "last-capture.json")
		b, err := os.ReadFile(path)
		if err != nil {
			_, initErr := stateguard.InitRepo(config.StateDir(), id)
			if initErr != nil {
				return fmt.Errorf("no capture yet (%v); init: %w", err, initErr)
			}
			fmt.Println(`{"instance_id":"` + id + `","message":"repo ready, no capture yet"}`)
			return nil
		}
		fmt.Println(string(b))
	default:
		return fmt.Errorf("unknown stateguard command %q", cmd)
	}
	return nil
}

func run() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	if strings.TrimSpace(cfg.InstallationID) == "" {
		log.Fatal("installation_id missing: rebuild/enroll this worker with the admin Installation ID (Settings → License / CLOFIX_INSTALLATION_ID)")
	}
	if cfg.ZRAMMB > 0 {
		if err := swap.EnsureZRAM(cfg.ZRAMMB); err != nil {
			log.Printf("WARNING: configured ZRAM unavailable: %v", err)
		}
	}
	if bad := hostcheck.Failed(hostcheck.Run()); len(bad) > 0 && os.Getenv("CLOFIX_SKIP_HOSTCHECK") != "1" {
		for _, b := range bad {
			log.Printf("host check failed: %s %s", b.Name, b.Detail)
		}
		log.Fatal("host does not meet requirements (CLOFIX_SKIP_HOSTCHECK=1 to override for development)")
	}
	eng := lifecycle.New(cfg)
	if err := eng.Load(); err != nil {
		log.Printf("engine load: %v", err)
	}
	hostAPI := hostapi.New(eng)
	lifecycle.SetHostAPIRegistrar(hostAPI)
	// Re-register tokens for existing instances so guest proxies work after restart.
	for _, st := range eng.Statuses() {
		if tok, err := hostapi.EnsureInstanceToken(eng.StateDir, st.ID); err == nil {
			hostAPI.SetToken(st.ID, tok)
		}
	}
	go func() {
		if err := hostAPI.ListenAndServe(); err != nil {
			log.Printf("host API: %v", err)
		}
	}()
	go eng.Reconcile()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if eng.VRE != nil {
		eng.VRE.StartOptimizer(ctx)
	}
	var ag *agent.Agent
	for {
		cfg, _ = config.Load() // pick up enrollment done while we wait
		if ag, err = agent.New(cfg, eng); err == nil {
			break
		}
		log.Printf("waiting for enrollment: %v", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
	hostAPI.SetResultSink(ag)
	log.Printf("clofix-worker %s running as %s", agent.Version, cfg.WorkerID)
	ag.Run(ctx) // instances are intentionally left running on worker shutdown
	log.Println("clofix-worker stopped")
}
