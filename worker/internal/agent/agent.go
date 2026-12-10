// Package agent is the worker's control loop: mTLS heartbeat, capacity reporting, operation execution.
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	database "github.com/clofix/filevps/worker/internal/database"
	wdocker "github.com/clofix/filevps/worker/internal/docker"
	"github.com/clofix/filevps/worker/internal/execution"
	wk8s "github.com/clofix/filevps/worker/internal/kubernetes"
	"github.com/clofix/filevps/worker/internal/managed"
	db "github.com/clofix/filevps/worker/pkg/database"
	dock "github.com/clofix/filevps/worker/pkg/docker"
	k8s "github.com/clofix/filevps/worker/pkg/kubernetes"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clofix/filevps/worker/internal/capacity"
	"github.com/clofix/filevps/worker/internal/config"
	"github.com/clofix/filevps/worker/internal/engine/layerguard"
	"github.com/clofix/filevps/worker/internal/engine/lifecycle"
	"github.com/clofix/filevps/worker/internal/s3pool"
	"github.com/clofix/filevps/worker/internal/sshgateway"
	"github.com/clofix/filevps/worker/internal/vresource"
	"github.com/clofix/filevps/worker/pkg/proto"
	"github.com/clofix/filevps/worker/pkg/scheduler"
)

type Agent struct {
	Database         *database.Manager
	databaseSlot     chan struct{}
	databaseStatuses []db.Status
	databaseEngines  map[string]string
	databaseProjects []string
	Kubernetes       *wk8s.Manager
	kubernetesSlot   chan struct{}
	Docker           *wdocker.Manager
	dockerSlot       chan struct{}
	dockerStatus     dock.Status
	Managed          *managed.Manager
	Cfg              config.Config
	Engine           *lifecycle.Engine
	Col              *capacity.Collector
	S3Pool           *s3pool.Volume

	hc                  *http.Client
	mu                  sync.Mutex
	executionCancel     context.CancelFunc
	executionOpID       string
	cancelledExecutions map[string]bool
	executionProgress   map[string]proto.ExecutionProgress
	runningExecution    *proto.Execution
	results             []proto.OpResult
	seen                map[string]bool
	ops                 chan proto.Operation
	fileWake            chan struct{}
	logSources          []proto.LogSourceSpec
}

func New(cfg config.Config, eng *lifecycle.Engine) (*Agent, error) {
	sec := config.SecurityDir()
	pair, err := tls.LoadX509KeyPair(filepath.Join(sec, "worker.crt"), filepath.Join(sec, "worker.key"))
	if err != nil {
		return nil, fmt.Errorf("worker is not enrolled (run: clofix-worker enroll): %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(sec, "ca.pem"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	manager := managed.New(config.StateDir())
	if err := manager.Load(); err != nil {
		return nil, fmt.Errorf("managed apps: %w", err)
	}
	databases, err := database.New(config.StateDir())
	if err != nil {
		return nil, fmt.Errorf("databases: %w", err)
	}
	kube, err := wk8s.New(config.StateDir())
	if err != nil {
		return nil, fmt.Errorf("kubernetes: %w", err)
	}
	engines, projects := databases.Inventory()
	dockerMgr := wdocker.New(config.StateDir())
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{pair}, RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	agent := &Agent{Database: databases, databaseSlot: make(chan struct{}, 1), databaseEngines: engines, databaseProjects: projects, Kubernetes: kube, kubernetesSlot: make(chan struct{}, 1), Docker: dockerMgr, dockerSlot: make(chan struct{}, 1), Managed: manager,
		Cfg: cfg, Engine: eng,
		S3Pool: s3pool.New(cfg),
		Col:    &capacity.Collector{StateDir: config.StateDir(), HostReserve: uint64(cfg.HostReserveMB) << 20, UserNS: cfg.UserNS},
		hc:     hc,
		seen: map[string]bool{}, ops: make(chan proto.Operation, 64), fileWake: make(chan struct{}, 1),
	}
	dockerMgr.OnWAFEdgeHold = func(targetID string, hold bool) error {
		if agent.Managed == nil || !strings.HasPrefix(targetID, "ma-") {
			return nil
		}
		if hold {
			return agent.Managed.HoldGateway(targetID)
		}
		return agent.Managed.ReleaseGateway(targetID)
	}
	databases.Transfer = agent.databaseTransfer
	guard := layerguard.New(config.StateDir())
	gw, err := sshgateway.NewManager(config.StateDir(), cfg.ControllerURL, hc, guard, eng.SSHInstanceInfo)
	if err != nil {
		return nil, fmt.Errorf("ssh gateway: %w", err)
	}
	lifecycle.SetSSHGateway(gw)
	return agent, nil
}

func (a *Agent) capacity() scheduler.Capacity {
	// A local database daemon may become ready after the worker process starts
	// (notably in the development Compose stack). Retry discovery until at least
	// one trusted engine is available instead of caching an empty startup probe.
	a.mu.Lock()
	databaseDiscoveryPending := len(a.databaseEngines) == 0
	a.mu.Unlock()
	if databaseDiscoveryPending && a.Database != nil {
		engines, projects := a.Database.Inventory()
		if len(engines) > 0 {
			a.mu.Lock()
			a.databaseEngines = engines
			a.databaseProjects = projects
			a.mu.Unlock()
		}
	}
	ram, swap, cpu, disk := a.Engine.Committed()
	managedRAM, managedCPU, managedDisk := a.Managed.Reserved()
	if a.Database != nil {
		databaseRAM, databaseCPU, databaseDisk := a.Database.Reserved()
		managedRAM += databaseRAM
		managedCPU += databaseCPU
		managedDisk += databaseDisk
	}
	if a.Kubernetes != nil {
		kRAM, kCPU, kDisk := a.Kubernetes.Reserved()
		managedRAM += kRAM
		managedCPU += kCPU
		managedDisk += kDisk
	}
	ram += managedRAM
	cpu += managedCPU
	disk += managedDisk
	a.mu.Lock()
	if a.runningExecution != nil {
		ram += uint64(a.runningExecution.RAMMB) << 20
		cpu += a.runningExecution.CPU
	}
	a.mu.Unlock()
	cp := a.Col.Collect(ram, cpu, disk)
	runtimeDir := execution.RuntimeDirectory()
	for _, name := range proto.ExecutionRuntimes {
		if execution.RuntimeReady(filepath.Join(runtimeDir, name), name) {
			cp.ServerlessRuntimes = append(cp.ServerlessRuntimes, name)
		}
	}
	cp.Serverless = len(cp.ServerlessRuntimes) > 0
	cp.ManagedTemplates = a.Managed.ReadyTemplates()
	cp.ManagedPublicHost = os.Getenv("CLOFIX_APP_PUBLIC_HOST")
	a.mu.Lock()
	cp.DatabaseEngines = a.databaseEngines
	cp.DatabaseProjects = append([]string{}, a.databaseProjects...)
	a.mu.Unlock()
	cp.DatabasePublicHost = os.Getenv("CLOFIX_DATABASE_PUBLIC_HOST")
	if a.Kubernetes != nil {
		ready, versions, nodes, host := a.Kubernetes.Inventory()
		cp.KubernetesReady = ready
		cp.KubernetesFake = a.Kubernetes.Fake
		cp.KubernetesVersions = versions
		cp.KubernetesNodes = nodes
		cp.KubernetesPublicHost = host
	}
	if a.Docker != nil {
		a.mu.Lock()
		st := a.dockerStatus
		a.mu.Unlock()
		cp.DockerReady = st.Engine.Ready
		cp.DockerVersion = st.Engine.Version
		cp.DockerHost = st.Engine.Host
		if !cp.DockerReady {
			// cheap probe if monitor has not filled yet
			eng := a.Docker.EngineInfo(context.Background())
			cp.DockerReady = eng.Ready
			cp.DockerVersion = eng.Version
			cp.DockerHost = eng.Host
		}
		cp.WAFReady, cp.WAFVersion, cp.WAFError = a.Docker.WAFEngineStatus()
		if st := a.Docker.WAFEnginesStatus(); len(st) > 0 {
			cp.WAFEngines = make(map[string]scheduler.WAFEngineCap, len(st))
			for id, eng := range st {
				cp.WAFEngines[id] = scheduler.WAFEngineCap{Ready: eng.Ready, Image: eng.Image, Error: eng.Err}
			}
		}
	}
	cp.SwapCommitted = swap
	if pool := a.S3Pool.Capacity(); pool.S3Node {
		cp.S3Node, cp.S3DiskTotal, cp.S3DiskFree = pool.S3Node, pool.S3DiskTotal, pool.S3DiskFree
	}
	if a.Engine != nil {
		// Keep guest /proc+/sys views current from live cgroup stats.
		a.Engine.RefreshGuestVisibility()
	}
	if a.Engine != nil && a.Engine.VRE != nil && a.Engine.VRE.Active() {
		// Refresh cgroup actuals before snapshot so the dashboard shows live consumption.
		a.Engine.VRE.RefreshStats()
		snap := a.Engine.VRE.Pool().Snapshot()
		cp.VREEnabled = true
		cp.VREVirtualRAM = snap.VirtualRAM
		cp.VREVirtualCPU = snap.VirtualCPU
		cp.VREAllocRAM = snap.AllocatedRAM
		cp.VREAllocCPU = snap.AllocatedCPU
		cp.VREActualRAM = snap.ActualRAM
		cp.VREReclaimableRAM = snap.ReclaimableRAM
		if opt := a.Engine.VRE.Optimizer(); opt != nil {
			st := opt.Status()
			cp.VREOptStatus = st.Status
			cp.VREOptMode = st.Mode
			cp.VREOptSuccess = st.Success
			cp.VREOptFailed = st.Failed
			cp.VREOptSkipped = st.Skipped
			cp.VREReclaimedBytes = st.ReclaimedBytes
			cp.VREZRAMSaved = st.EffectiveZRAMSaved
			cp.VREOptOverheadMs = st.OverheadMs
			cp.VREOptEngineRSS = st.EngineRSSBytes
			if !st.LastRun.IsZero() {
				cp.VRELastOptUnix = st.LastRun.Unix()
			}
			adv := st.Advanced
			cp.VREAdvEnabled = adv.Enabled
			cp.VREAdvEfficiencyScore = adv.EfficiencyScore
			cp.VREAdvSupportedCaps = adv.SupportedCount
			cp.VREAdvEnabledCaps = adv.EnabledCount
			cp.VREAdvUnsupportedCaps = adv.UnsupportedCount
			cp.VREAdvPhysicalRAMSaved = adv.PhysicalRAMSaved
			cp.VREAdvWorkloadProfile = adv.WorkloadProfile
		}
	}
	return cp
}

// Run heartbeats until ctx is cancelled. Operations execute serially in a separate goroutine so a slow
// image pull never blocks heartbeats. The controller being unreachable never stops running instances.
func (a *Agent) Run(ctx context.Context) {
	if a.Kubernetes != nil {
		a.Kubernetes.StartShellAPI(ctx)
	}
	a.S3Pool.Start(ctx)
	if a.Managed != nil {
		a.Managed.PrepareMissingInBackground(ctx)
	}
	if a.Docker != nil {
		go a.Docker.PrepareWAFEngineLoop(ctx)
	}
	go a.databaseMonitor(ctx)
	go a.dockerMonitor(ctx)
	go a.executor(ctx)
	seconds := a.Cfg.HeartbeatSeconds
	if seconds < 1 {
		seconds = 10
	}
	t := time.NewTicker(time.Duration(seconds) * time.Second)
	defer t.Stop()
	var wake <-chan struct{}
	if a.Database != nil {
		wake = a.Database.Wake()
	}
	for {
		a.Managed.Reconcile()
		if err := a.beat(ctx); err != nil {
			log.Printf("heartbeat: %v (instances keep running)", err)
		}
		// After a database or file explorer job finishes, beat again immediately
		// so list/upload results reach the UI without waiting a full interval.
		if a.Database != nil {
			select {
			case <-a.Database.Wake():
				continue
			default:
			}
		}
		select {
		case <-a.fileWake:
			continue
		default:
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-wake:
		case <-a.fileWake:
		}
	}
}

func (a *Agent) beat(ctx context.Context) error {
	a.mu.Lock()
	progress := []proto.ExecutionProgress{}
	for _, p := range a.executionProgress {
		progress = append(progress, p)
	}
	statuses := append([]db.Status{}, a.databaseStatuses...)
	res := a.results
	a.results = nil
	a.mu.Unlock()
	kubeResults := []k8s.Result{}
	kubeStatuses := []k8s.Status{}
	if a.Kubernetes != nil {
		kubeResults = a.Kubernetes.Results()
		kubeStatuses = a.Kubernetes.Statuses()
	}
	var dockerResults, dockerStatus json.RawMessage
	if a.Docker != nil {
		dockerResults, _ = json.Marshal(a.Docker.Results())
		a.mu.Lock()
		dockerStatus, _ = json.Marshal(a.dockerStatus)
		a.mu.Unlock()
	}
	body, _ := json.Marshal(proto.Heartbeat{DatabaseResults: a.Database.Results(), DatabaseStatuses: statuses, KubernetesResults: kubeResults, KubernetesStatuses: kubeStatuses, DockerResults: dockerResults, DockerStatus: dockerStatus, ManagedApps: a.Managed.Statuses(), ExecutionProgress: progress, Version: Version, InstallationID: a.Cfg.InstallationID, Capacity: a.capacity(), Instances: a.Engine.Statuses(), Volumes: a.Engine.VolumeStatuses(), Backups: a.Engine.BackupStatuses(), LogTails: a.collectLogTails(), Results: res})
	resp, err := a.hc.Post(a.Cfg.ControllerURL+"/v1/heartbeat", "application/json", bytes.NewReader(body))
	if err != nil {
		a.requeue(res)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		a.requeue(res)
		if resp.StatusCode == 403 {
			return fmt.Errorf("controller returned 403 (Installation ID mismatch or worker revoked)")
		}
		return fmt.Errorf("controller returned %d", resp.StatusCode)
	}
	var hr proto.HeartbeatResponse
	if err := json.NewDecoder(resp.Body).Decode(&hr); err != nil {
		return err
	}
	a.Engine.SetDNSHosts(hr.DNSHosts)
	a.Engine.SetDNSResolver(guestResolverAddr(hr.DNSResolver, a.Cfg.ControllerURL))
	a.setLogSources(hr.LogSources)
	a.Engine.ApplyFirewalls(hr.Firewalls)
	a.Engine.ApplyEFSShares(hr.EFSShares)
	if len(hr.VRE) > 0 && a.Engine != nil && a.Engine.VRE != nil && vresource.Enabled() {
		if cfg, err := vresource.ParseConfigJSON(hr.VRE); err == nil {
			if err := a.Engine.VRE.ApplyConfig(cfg); err != nil {
				log.Printf("vre apply config: %v", err)
			}
		}
	}
	if hr.S3MasterAddress != "" && a.Cfg.S3MasterAddress == "" {
		a.Cfg.S3MasterAddress = hr.S3MasterAddress
		if a.Cfg.S3DataDir == "" {
			a.Cfg.S3DataDir = filepath.Join(config.StateDir(), "s3-volume")
		}
		if err := a.Cfg.Save(); err != nil {
			log.Printf("S3 pool: save worker configuration: %v", err)
		} else {
			a.S3Pool = s3pool.New(a.Cfg)
			a.S3Pool.Start(ctx)
		}
	}
	a.Database.Acknowledge(hr.DatabaseAcknowledged)
	if a.Kubernetes != nil {
		a.Kubernetes.Acknowledge(hr.KubernetesAcknowledged)
	}
	if a.Docker != nil {
		a.Docker.Ack(hr.DockerAcknowledged)
	}
	for _, op := range hr.Operations {
		if op.Action == "database-job" || op.Action == "cancel-database" {
			a.runDatabaseOperation(ctx, op)
			continue
		}
		if op.Action == "docker-job" || op.Action == "cancel-docker" {
			a.runDockerOperation(ctx, op)
			continue
		}
		if op.Action == proto.ActionKubernetesJob {
			a.runKubernetesOperation(ctx, op)
			continue
		}
		if op.Action == proto.ActionCKSShell {
			a.runCKSShell(op)
			continue
		}
		if op.Action == "cancel-execution" {
			a.mu.Lock()
			if a.cancelledExecutions == nil {
				a.cancelledExecutions = map[string]bool{}
			}
			if a.executionOpID == op.InstanceID && a.executionCancel != nil {
				a.executionCancel()
			} else {
				a.cancelledExecutions[op.InstanceID] = true
			}
			a.mu.Unlock()
			a.addResult(proto.OpResult{OpID: op.ID, OK: true})
			continue
		}
		// File explorer ops run inline so they are not stuck behind image pulls /
		// StateGuard work on the serial executor, then wake an immediate heartbeat.
		if op.VolumeFile != nil || op.InstanceFile != nil || op.Action == "volume-file" || op.Action == "instance-file" || op.Action == "cks-file" {
			a.runFileOperation(op)
			continue
		}
		select {
		case a.ops <- op:
		default:
			a.addResult(proto.OpResult{OpID: op.ID, Error: "worker operation queue full"})
		}
	}
	return nil
}

func (a *Agent) runFileOperation(op proto.Operation) {
	var volumeFile *proto.VolumeFileResult
	var err error
	if op.VolumeFile != nil {
		result, fileErr := a.Engine.ManageVolumeFile(*op.VolumeFile)
		volumeFile, err = &result, fileErr
	} else if op.Action == "cks-file" && op.InstanceFile != nil {
		result, fileErr := lifecycle.ManageHostFile(*op.InstanceFile)
		volumeFile, err = &result, fileErr
	} else if op.InstanceFile != nil {
		result, fileErr := a.Engine.ManageInstanceFile(*op.InstanceFile)
		volumeFile, err = &result, fileErr
	} else {
		err = fmt.Errorf("missing file request")
	}
	r := proto.OpResult{OpID: op.ID, OK: err == nil, VolumeFile: volumeFile}
	if err != nil {
		r.Error = err.Error()
		log.Printf("op %s %s: %v", op.ID, op.Action, err)
	}
	a.addResult(r)
}

func (a *Agent) runCKSShell(op proto.Operation) {
	// Ack immediately so the serial op queue stays free while the PTY session runs.
	a.addResult(proto.OpResult{OpID: op.ID, OK: true})
	go func(op proto.Operation) {
		if a.Kubernetes == nil {
			log.Printf("cks-shell %s: kubernetes manager unavailable", op.ID)
			return
		}
		clusterID := strings.TrimSpace(op.InstanceID)
		if clusterID == "" {
			log.Printf("cks-shell %s: missing cluster id", op.ID)
			return
		}
		kc, display, lab, err := a.Kubernetes.PrepareShellKubeconfig(clusterID)
		if err != nil {
			log.Printf("cks-shell %s: %v", op.ID, err)
			return
		}
		if name := strings.TrimSpace(op.Username); name != "" {
			display = name
		}
		if err := lifecycle.CKSShellAttach(clusterID, kc, display, op.ConnectXRelayURL, op.ConnectXRelaySSH, op.ConnectXHostKey, op.ConnectXRelaySID, a.Kubernetes.ShellSockPath(), lab); err != nil {
			log.Printf("cks-shell %s attach: %v", op.ID, err)
		}
	}(op)
}

func (a *Agent) requeue(r []proto.OpResult) {
	a.mu.Lock()
	a.results = append(r, a.results...)
	a.mu.Unlock()
}

func (a *Agent) addResult(r proto.OpResult) {
	a.mu.Lock()
	a.results = append(a.results, r)
	a.mu.Unlock()
	if strings.HasPrefix(r.OpID, "fileop/") || strings.HasPrefix(r.OpID, "ifileop/") || strings.HasPrefix(r.OpID, "cksfileop/") {
		a.signalFileWake()
	}
}

func (a *Agent) signalFileWake() {
	if a.fileWake == nil {
		return
	}
	select {
	case a.fileWake <- struct{}{}:
	default:
	}
}

// ReportStateGuard publishes a guest/host-API StateGuard result on the next heartbeat.
func (a *Agent) ReportStateGuard(r proto.OpResult) {
	if r.StateGuard == nil {
		return
	}
	a.addResult(r)
}

func (a *Agent) executor(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case op := <-a.ops:
			a.mu.Lock()
			dup := a.seen[op.ID]
			a.seen[op.ID] = true // replay protection / idempotency by operation id
			a.mu.Unlock()
			if dup {
				a.addResult(proto.OpResult{OpID: op.ID, OK: true})
				continue
			}
			if op.Action == "managed-app" {
				if op.Managed != nil && (op.ServiceAction == "deploy" || op.ServiceAction == "start" || op.ServiceAction == "restart") && a.Managed.NeedsReservation(op.Managed.ID) && !a.Kubernetes.Fake {
					cp := a.capacity()
					_, err := scheduler.Place([]scheduler.Candidate{{ID: "self", Active: true, LastHeartbeat: time.Now(), Capacity: cp}}, scheduler.Request{RAM: uint64(op.Managed.RAMMB) << 20, CPU: op.Managed.CPU}, scheduler.DefaultConfig(), time.Now())
					if err != nil {
						a.addResult(proto.OpResult{OpID: op.ID, Error: "managed application admission: insufficient capacity"})
						continue
					}
				}
				err := a.Managed.Apply(op)
				result := proto.OpResult{OpID: op.ID, OK: err == nil}
				if err != nil {
					result.Error = err.Error()
				}
				a.addResult(result)
				continue
			}
			if op.Action == "execute" && op.Execution != nil {
				cp := a.capacity()
				_, admissionErr := scheduler.Place([]scheduler.Candidate{{ID: "self", Active: true, LastHeartbeat: time.Now(), Capacity: cp}}, scheduler.Request{RAM: uint64(op.Execution.RAMMB) << 20, CPU: op.Execution.CPU}, scheduler.DefaultConfig(), time.Now())
				if admissionErr != nil {
					a.addResult(proto.OpResult{OpID: op.ID, Error: "insufficient execution capacity: " + admissionErr.Error()})
					continue
				}
				a.mu.Lock()
				a.runningExecution = op.Execution
				runCtx, cancelRun := context.WithCancel(ctx)
				a.executionCancel = cancelRun
				a.executionOpID = op.ID
				if a.cancelledExecutions[op.ID] {
					cancelRun()
					delete(a.cancelledExecutions, op.ID)
				}
				a.mu.Unlock()
				result, runErr := execution.RunWithProgress(runCtx, *op.Execution, func(p proto.ExecutionProgress) {
					p.OpID = op.ID
					a.mu.Lock()
					if a.executionProgress == nil {
						a.executionProgress = map[string]proto.ExecutionProgress{}
					}
					a.executionProgress[op.ID] = p
					a.mu.Unlock()
				})
				cancelRun()
				a.mu.Lock()
				delete(a.executionProgress, op.ID)
				a.runningExecution = nil
				a.executionCancel = nil
				a.executionOpID = ""
				a.mu.Unlock()
				r := proto.OpResult{OpID: op.ID, OK: runErr == nil, Execution: &result}
				if runErr != nil {
					r.Error = runErr.Error()
				}
				a.addResult(r)
				continue
			}
			err := a.admit(op)
			var volumeFile *proto.VolumeFileResult
			var backupArtifact []byte
			if err == nil && op.VolumeFile != nil {
				result, fileErr := a.Engine.ManageVolumeFile(*op.VolumeFile)
				volumeFile, err = &result, fileErr
			} else if err == nil && op.Action == "cks-file" && op.InstanceFile != nil {
				result, fileErr := lifecycle.ManageHostFile(*op.InstanceFile)
				volumeFile, err = &result, fileErr
			} else if err == nil && op.InstanceFile != nil {
				result, fileErr := a.Engine.ManageInstanceFile(*op.InstanceFile)
				volumeFile, err = &result, fileErr
			} else if err == nil && op.Action == proto.ActionExportBackup {
				backupArtifact, err = a.Engine.ExportBackupArchive(op.BackupID)
			} else if err == nil && op.Action == proto.ActionImportBackup {
				err = a.Engine.ImportBackupArchive(op.BackupID, op.BackupArtifact)
			} else if err == nil && op.Action == proto.ActionStateGuardInit {
				sg, sgErr := a.Engine.StateGuardInit(op.InstanceID)
				err = sgErr
				r := proto.OpResult{OpID: op.ID, OK: err == nil, StateGuard: &sg}
				if err != nil {
					r.Error = err.Error()
					log.Printf("op %s %s: %v", op.ID, op.Action, err)
				}
				a.addResult(r)
				continue
			} else if err == nil && op.Action == proto.ActionStateGuardCapture {
				sg, sgErr := a.Engine.StateGuardCapture(op.InstanceID)
				err = sgErr
				r := proto.OpResult{OpID: op.ID, OK: err == nil, StateGuard: &sg}
				if err != nil {
					r.Error = err.Error()
					log.Printf("op %s %s: %v", op.ID, op.Action, err)
				}
				a.addResult(r)
				continue
			} else if err == nil && op.Action == proto.ActionStateGuardActivate {
				sg, sgErr := a.Engine.StateGuardActivateRestore(op.InstanceID, op.StateGuardCommitID, op.StateGuardRestoreFrom)
				err = sgErr
				r := proto.OpResult{OpID: op.ID, OK: err == nil, StateGuard: &sg}
				if err != nil {
					r.Error = err.Error()
					log.Printf("op %s %s: %v", op.ID, op.Action, err)
				}
				a.addResult(r)
				continue
			} else if err == nil && op.Action == proto.ActionStateGuardVerify {
				sg, sgErr := a.Engine.StateGuardVerify(op.InstanceID)
				err = sgErr
				r := proto.OpResult{OpID: op.ID, OK: err == nil, StateGuard: &sg}
				if err != nil {
					r.Error = err.Error()
					log.Printf("op %s %s: %v", op.ID, op.Action, err)
				}
				a.addResult(r)
				continue
			} else if err == nil && op.Action == proto.ActionStateGuardHeal {
				sg, sgErr := a.Engine.StateGuardHeal(op.InstanceID)
				err = sgErr
				r := proto.OpResult{OpID: op.ID, OK: err == nil, StateGuard: &sg}
				if err != nil {
					r.Error = err.Error()
					log.Printf("op %s %s: %v", op.ID, op.Action, err)
				}
				a.addResult(r)
				continue
			} else if err == nil {
				err = a.Engine.Apply(op)
			}
			r := proto.OpResult{OpID: op.ID, OK: err == nil}
			r.VolumeFile = volumeFile
			r.BackupArtifact = backupArtifact
			if err != nil {
				r.Error = err.Error()
				log.Printf("op %s %s: %v", op.ID, op.Action, err)
			}
			a.addResult(r)
		}
	}
}

// admit re-checks hard capacity constraints locally before creating an instance, using the same
// scheduler logic as the controller, so a stale placement decision can never overcommit this worker.
func (a *Agent) admit(op proto.Operation) error {
	if op.Action != proto.ActionCreate || op.Spec == nil {
		return nil
	}
	cp := a.capacity()
	cfg := scheduler.DefaultConfig()
	if a.Engine != nil && a.Engine.VRE != nil && a.Engine.VRE.Active() {
		cfg.VREMode = true
		cfg.MaxPSIMem = a.Engine.VRE.Config().MaxPSIMem
		if err := a.Engine.VRE.CanAdmit(op.InstanceID, uint64(op.Spec.RAMMB)<<20, op.Spec.CPU); err != nil {
			return fmt.Errorf("worker VRE admission: %w", err)
		}
	}
	// the controller already reserved this request in its view; our own numbers do not yet include it
	_, err := scheduler.Place([]scheduler.Candidate{{ID: "self", Active: true, LastHeartbeat: time.Now(), Capacity: cp}},
		scheduler.Request{RAM: uint64(op.Spec.RAMMB) << 20, Swap: uint64(proto.SwapLimitMB(*op.Spec)) << 20, Disk: uint64(op.Spec.DiskMB) << 20, CPU: op.Spec.CPU},
		cfg, time.Now())
	if errors.Is(err, scheduler.ErrNoCapacity) {
		return errors.New("worker admission check failed: insufficient safe capacity")
	}
	return err
}
